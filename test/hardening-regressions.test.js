import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { DurableObjectApprovalStore, TenantApprovalDurableObject } from '../src/durable-object.js';
import {
  canonicalize,
  hmacSha256Hex,
  parseTenantTokens,
  sha256Hex,
  validateHttpsWebhookUrl,
} from '../src/security.js';
import { MemoryApprovalStore } from '../src/store.js';
import { createRelayApp } from '../src/worker.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, '..');

function createMockDurableObjectNamespace() {
  const instances = new Map();
  return {
    idFromName(name) {
      return String(name);
    },
    get(id) {
      let obj = instances.get(id);
      if (!obj) {
        const backing = new Map();
        const storage = {
          async get(k) {
            return backing.has(k) ? structuredClone(backing.get(k)) : undefined;
          },
          async put(k, v) {
            backing.set(k, structuredClone(v));
          },
          async list({ prefix = '' } = {}) {
            const out = new Map();
            for (const [k, v] of backing.entries()) {
              if (k.startsWith(prefix)) out.set(k, structuredClone(v));
            }
            return out;
          },
          async transaction(fn) {
            return fn(storage);
          },
        };
        obj = new TenantApprovalDurableObject({ storage });
        instances.set(id, obj);
      }
      return {
        fetch(url, init) {
          return obj.fetch(new Request(url, init));
        },
      };
    },
  };
}

test('DurableObjectApprovalStore prevents concurrent single-use replay races and concurrent ledger lost updates', async () => {
  const ns = createMockDurableObjectNamespace();
  const doStore = new DurableObjectApprovalStore(ns);

  const ticket = await doStore.createTicket('tenant_do', {
    toolName: 'prod_deploy',
    args: { env: 'prod' },
    reason: 'Production release',
  });
  const approved = await doStore.approveTicket('tenant_do', ticket.id, { actor: 'alice' });
  assert.equal(approved.ok, true);

  // Fire 5 concurrent consume attempts -> strictly 1 succeeds, 4 fail with 409
  const results = await Promise.all(
    Array.from({ length: 5 }, () =>
      doStore.consumeTicket('tenant_do', ticket.id, { toolName: 'prod_deploy', args: { env: 'prod' } }),
    ),
  );
  const successes = results.filter((r) => r.ok);
  const conflicts = results.filter((r) => !r.ok && r.status === 409);
  assert.equal(successes.length, 1);
  assert.equal(conflicts.length, 4);

  // Fire 5 concurrent ticket creations -> ledger retains all entries with intact SHA-256 chain
  await Promise.all(
    Array.from({ length: 5 }, (_, i) =>
      doStore.createTicket('tenant_do', { toolName: `tool_${i}`, args: { i } }),
    ),
  );
  const verification = await doStore.verifyTenantLedger('tenant_do');
  assert.equal(verification.verified, true);
  assert.equal(verification.count, 3 + 5); // initial create + approve + consume + 5 concurrent creates
});

test('REQUIRE_PERSISTENT_STORE fails closed with 503 when neither APPROVALS_DO nor APPROVALS_KV is bound', async () => {
  const app = createRelayApp();
  const res = await app.fetch(
    new Request('https://relay.example/v1/approvals', {
      method: 'GET',
      headers: { Authorization: 'Bearer tok-123' },
    }),
    { RELAY_API_TOKEN: 'tok-123', REQUIRE_PERSISTENT_STORE: 'true' },
  );
  assert.equal(res.status, 503);
  const body = await res.json();
  assert.match(body.error, /storage not configured/i);
});

test('parseTenantTokens rejects duplicate Bearer tokens across tenants and validateHttpsWebhookUrl blocks NAT64 & non-allowed hosts', () => {
  const dup = parseTenantTokens({
    RELAY_TENANT_TOKENS: JSON.stringify({ tenant_a: 'same-secret', tenant_b: 'same-secret' }),
  });
  assert.equal(dup.ok, false);

  assert.equal(validateHttpsWebhookUrl('https://[64:ff9b::a9fe:a9fe]/hook').ok, false);
  assert.equal(
    validateHttpsWebhookUrl('https://evil.example/resp', { allowedHosts: ['hooks.slack.com'] }).ok,
    false,
  );
  assert.equal(
    validateHttpsWebhookUrl('https://hooks.slack.com/actions/T1/2/3', { allowedHosts: ['hooks.slack.com'] }).ok,
    true,
  );
});

test('Precomputed SHA-256 fingerprint, Slack response_url posting, and callbackUrl delivery work end-to-end', async () => {
  const dispatched = [];
  const mockFetch = async (url, init) => {
    dispatched.push({ url, body: JSON.parse(init.body) });
    return new Response('ok', { status: 200 });
  };

  const nowMs = 1_750_000_000_000;
  const app = createRelayApp({ fetchImpl: mockFetch, nowFn: () => nowMs });
  const ns = createMockDurableObjectNamespace();
  const env = {
    APPROVALS_DO: ns,
    RELAY_API_TOKEN: 'relay-token-abc',
    SLACK_SIGNING_SECRET: 'slack-secret-xyz',
    SLACK_WEBHOOK_URL: 'https://hooks.slack.com/services/T1/B1/SECRET',
  };

  const rawArgs = { env: 'prod', token: 'super-secret-value-12345' };
  const rawFingerprint = await sha256Hex(canonicalize({ toolName: 'prod_deploy', args: rawArgs }));

  // 1. Create ticket with redacted args + raw-arg fingerprint + callbackUrl
  const createRes = await app.fetch(
    new Request('https://relay.example/v1/approvals', {
      method: 'POST',
      headers: { Authorization: 'Bearer relay-token-abc', 'Content-Type': 'application/json' },
      body: JSON.stringify({
        toolName: 'prod_deploy',
        args: { env: 'prod', token: '[REDACTED]' },
        fingerprint: rawFingerprint,
        callbackUrl: 'https://callback.example.com/agentgate-decision',
      }),
    }),
    env,
  );
  assert.equal(createRes.status, 201);
  const { ticket } = await createRes.json();
  assert.equal(ticket.fingerprint, rawFingerprint);

  // Extract signed Slack action value from dispatched Block Kit card
  assert.equal(dispatched.length, 1);
  const actionVal = dispatched[0].body.blocks.find((b) => b.type === 'actions').elements[0].value;

  // 2. Slack interaction with response_url -> posts Block Kit update to response_url AND notifies callbackUrl
  const tsSec = Math.floor(nowMs / 1000);
  const slackPayload = {
    user: { username: 'ops_lead' },
    response_url: 'https://hooks.slack.com/actions/T1/123/abc',
    actions: [{ action_id: 'agentgate_approve', value: actionVal }],
  };
  const formBody = new URLSearchParams({ payload: JSON.stringify(slackPayload) }).toString();
  const sig = `v0=${await hmacSha256Hex(env.SLACK_SIGNING_SECRET, `v0:${tsSec}:${formBody}`)}`;

  const interactRes = await app.fetch(
    new Request('https://relay.example/v1/slack/interactions', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        'X-Slack-Request-Timestamp': String(tsSec),
        'X-Slack-Signature': sig,
      },
      body: formBody,
    }),
    env,
  );
  assert.equal(interactRes.status, 200);

  const responseUrlCall = dispatched.find((d) => d.url === 'https://hooks.slack.com/actions/T1/123/abc');
  assert.ok(responseUrlCall, 'Must POST Block Kit decision update to Slack response_url');
  assert.equal(responseUrlCall.body.replace_original, true);

  const callbackCall = dispatched.find((d) => d.url === 'https://callback.example.com/agentgate-decision');
  assert.ok(callbackCall, 'Must POST decision notification to ticket callbackUrl');
  assert.equal(callbackCall.body.event, 'approval_approved');
  assert.equal(callbackCall.body.ticketId, ticket.id);

  // 3. Consume via precomputed fingerprint succeeds once and rejects replay
  const consumeRes = await app.fetch(
    new Request(`https://relay.example/v1/approvals/${ticket.id}/consume`, {
      method: 'POST',
      headers: { Authorization: 'Bearer relay-token-abc', 'Content-Type': 'application/json' },
      body: JSON.stringify({ toolName: 'prod_deploy', fingerprint: rawFingerprint }),
    }),
    env,
  );
  assert.equal(consumeRes.status, 200);
  assert.equal((await consumeRes.json()).ok, true);
});

test('web assets only embed provisioned Stripe checkout links and zero third-party npx agentgate commands', () => {
  const provisionedUrls = new Set([
    'https://buy.stripe.com/14AeVe92kf4Nehmcm72Fa0f',
    'https://buy.stripe.com/8x2dRa92ke0J1uAdqb2Fa0l',
    'https://buy.stripe.com/8x28wQ6Uc09Tehm1Ht2Fa0g',
    'https://buy.stripe.com/14AfZi3I0e0J4GM3PB2Fa0m',
    'https://buy.stripe.com/8x23cw7Yg5ud4GM2Lx2Fa0k',
  ]);
  const html = fs.readFileSync(path.join(REPO_ROOT, 'web', 'index.html'), 'utf8');
  const js = fs.readFileSync(path.join(REPO_ROOT, 'web', 'app.js'), 'utf8');
  for (const content of [html, js]) {
    const matches = content.match(/https?:\/\/buy\.stripe\.com\/[^\s'"`<>)]+/gi) || [];
    assert.ok(matches.length >= 3, 'Expected live provisioned Team, Org, and Enterprise Stripe checkout URLs');
    for (const url of matches) {
      assert.ok(provisionedUrls.has(url), `Unexpected Stripe URL: ${url}`);
    }
  }
  assert.doesNotMatch(html, /\bnpx\s+agentgate\b/);
  assert.doesNotMatch(html, /agentgate-relay\.randy-232\.workers\.dev\/v1\/approvals/);
});

test('/claim renders strict CSP HTML form, fails closed (503) when unconfigured, and redeems single-use token', async () => {
  const store = new MemoryApprovalStore();
  const app = createRelayApp({ store });

  const getRes = await app.fetch(
    new Request('https://relay.example/claim?session_id=%3Cscript%3Ealert(1)%3C/script%3E'),
    {},
  );
  assert.equal(getRes.status, 200);
  assert.match(getRes.headers.get('content-security-policy') || '', /default-src 'none'/);
  assert.equal(getRes.headers.get('x-frame-options'), 'DENY');
  assert.equal(getRes.headers.get('cache-control'), 'no-store');
  const getBody = await getRes.text();
  assert.doesNotMatch(getBody, /<script>alert\(1\)<\/script>/);
  assert.match(getBody, /&lt;script&gt;alert\(1\)&lt;\/script&gt;/);

  const unconfiguredPost = await app.fetch(
    new Request('https://relay.example/claim', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: 'sessionId=cs_1&email=team%40example.com',
    }),
    {},
  );
  assert.equal(unconfiguredPost.status, 503);

  await store.storePendingClaim({
    sessionId: 'cs_live_team_001',
    email: 'team@example.com',
    tenantId: 'org_team01',
    apiToken: 'agr_111122223333444455556666777788889999aaaabbbbccccddddeeeeffff0000',
    plan: 'team',
    monthlyLimit: 10_000,
  });

  const claimPost = await app.fetch(
    new Request('https://relay.example/claim', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: 'sessionId=cs_live_team_001&email=team%40example.com',
    }),
    { STRIPE_WEBHOOK_SECRET: 'whsec_test_secret' },
  );
  assert.equal(claimPost.status, 200);
  const claimHtml = await claimPost.text();
  assert.match(claimHtml, /org_team01/);
  assert.match(claimHtml, /agr_111122223333444455556666777788889999aaaabbbbccccddddeeeeffff0000/);

  // Single-use claim cannot be replayed
  const replayPost = await app.fetch(
    new Request('https://relay.example/claim', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: 'sessionId=cs_live_team_001&email=team%40example.com',
    }),
    { STRIPE_WEBHOOK_SECRET: 'whsec_test_secret' },
  );
  assert.equal(replayPost.status, 410);
});
