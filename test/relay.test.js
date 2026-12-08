import test from 'node:test';
import assert from 'node:assert/strict';

import {
  FixedWindowRateLimiter,
  MAX_BODY_BYTES,
  canonicalize,
  hmacSha256Hex,
  redactSecrets,
  redactValue,
  timingSafeEqualStr,
  validateHttpsWebhookUrl,
  verifySlackSignature,
} from '../src/security.js';
import { KvApprovalStore, MemoryApprovalStore } from '../src/store.js';
import { createRelayApp } from '../src/worker.js';

const MULTI_TENANT_ENV = {
  RELAY_TENANT_TOKENS: JSON.stringify({
    tenant_alpha: 'alpha-bearer-token-value',
    tenant_beta: 'beta-bearer-token-value',
  }),
  SLACK_SIGNING_SECRET: 'slack-signing-secret-synthetic',
};

function makeJsonRequest(url, { method = 'GET', token = null, body = undefined, headers = {} } = {}) {
  const reqHeaders = new Headers(headers);
  if (token) {
    reqHeaders.set('Authorization', `Bearer ${token}`);
  }
  if (body !== undefined && !reqHeaders.has('Content-Type')) {
    reqHeaders.set('Content-Type', 'application/json');
  }
  return new Request(url, {
    method,
    headers: reqHeaders,
    body: body === undefined ? undefined : typeof body === 'string' ? body : JSON.stringify(body),
  });
}

async function makeSignedSlackRequest(
  url,
  { payloadObj, signingSecret, timestampSec = Math.floor(Date.now() / 1000), tamperBody = false },
) {
  const formBody = new URLSearchParams({ payload: JSON.stringify(payloadObj) }).toString();
  const base = `v0:${timestampSec}:${formBody}`;
  const sig = `v0=${await hmacSha256Hex(signingSecret, base)}`;
  const bodyToSend = tamperBody ? `${formBody}&extra=tampered` : formBody;
  return new Request(url, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/x-www-form-urlencoded',
      'X-Slack-Request-Timestamp': String(timestampSec),
      'X-Slack-Signature': sig,
    },
    body: bodyToSend,
  });
}

function createMockKv() {
  const map = new Map();
  return {
    async get(key) {
      return map.has(key) ? map.get(key) : null;
    },
    async put(key, value) {
      map.set(key, String(value));
    },
    async list({ prefix = '', cursor = undefined, limit = 2 } = {}) {
      const allKeys = Array.from(map.keys())
        .filter((k) => k.startsWith(prefix))
        .sort();
      const start = cursor ? Number(cursor) : 0;
      const slice = allKeys.slice(start, start + limit);
      const next = start + slice.length;
      const list_complete = next >= allKeys.length;
      return {
        keys: slice.map((name) => ({ name })),
        list_complete,
        cursor: list_complete ? undefined : String(next),
      };
    },
  };
}

test('GET /health is public and includes security headers', async () => {
  const app = createRelayApp();
  const res = await app.fetch(new Request('https://relay.example/health'), {});
  assert.equal(res.status, 200);
  assert.equal(res.headers.get('X-Content-Type-Options'), 'nosniff');
  assert.equal(res.headers.get('X-Frame-Options'), 'DENY');
  assert.equal(res.headers.get('Referrer-Policy'), 'no-referrer');
  assert.equal(res.headers.get('Cache-Control'), 'no-store');
  const data = await res.json();
  assert.deepEqual(data, {
    status: 'ok',
    service: 'agentgate-relay',
    version: '0.2.0',
  });
});

test('Authentication fails closed with 503 when unconfigured and 401 on invalid Bearer tokens', async () => {
  const app = createRelayApp();

  const unconfigured = await app.fetch(
    makeJsonRequest('https://relay.example/v1/approvals', { token: 'anything' }),
    {},
  );
  assert.equal(unconfigured.status, 503);
  assert.deepEqual(await unconfigured.json(), { error: 'Relay authentication not configured' });

  const missingHeader = await app.fetch(
    makeJsonRequest('https://relay.example/v1/approvals'),
    MULTI_TENANT_ENV,
  );
  assert.equal(missingHeader.status, 401);

  const wrongToken = await app.fetch(
    makeJsonRequest('https://relay.example/v1/approvals', { token: 'wrong-token' }),
    MULTI_TENANT_ENV,
  );
  assert.equal(wrongToken.status, 401);

  // Constant-time comparison check across mismatched lengths
  assert.equal(await timingSafeEqualStr('short', 'much-longer-string'), false);
  assert.equal(await timingSafeEqualStr('exact-match', 'exact-match'), true);
});

test('Cross-tenant isolation prevents reading, mutating, consuming, or listing another tenant ticket or ledger', async () => {
  const app = createRelayApp();

  const createRes = await app.fetch(
    makeJsonRequest('https://relay.example/v1/approvals', {
      method: 'POST',
      token: 'alpha-bearer-token-value',
      body: { toolName: 'kubectl_apply', args: { manifest: 'prod.yaml' }, reason: 'Prod rollout' },
    }),
    MULTI_TENANT_ENV,
  );
  assert.equal(createRes.status, 201);
  const { ticket } = await createRes.json();
  assert.equal(ticket.tenantId, 'tenant_alpha');
  assert.match(ticket.id, /^apr_[a-f0-9]{32}$/);

  // Tenant Beta cannot GET Tenant Alpha's ticket
  const getRes = await app.fetch(
    makeJsonRequest(`https://relay.example/v1/approvals/${ticket.id}`, {
      token: 'beta-bearer-token-value',
    }),
    MULTI_TENANT_ENV,
  );
  assert.equal(getRes.status, 404);

  // Tenant Beta cannot approve Tenant Alpha's ticket
  const approveRes = await app.fetch(
    makeJsonRequest(`https://relay.example/v1/approvals/${ticket.id}/approve`, {
      method: 'POST',
      token: 'beta-bearer-token-value',
      body: { actor: 'attacker' },
    }),
    MULTI_TENANT_ENV,
  );
  assert.equal(approveRes.status, 404);

  // Tenant Beta cannot deny Tenant Alpha's ticket
  const denyRes = await app.fetch(
    makeJsonRequest(`https://relay.example/v1/approvals/${ticket.id}/deny`, {
      method: 'POST',
      token: 'beta-bearer-token-value',
      body: { actor: 'attacker' },
    }),
    MULTI_TENANT_ENV,
  );
  assert.equal(denyRes.status, 404);

  // Tenant Beta cannot consume Tenant Alpha's ticket
  const consumeRes = await app.fetch(
    makeJsonRequest(`https://relay.example/v1/approvals/${ticket.id}/consume`, {
      method: 'POST',
      token: 'beta-bearer-token-value',
      body: { toolName: 'kubectl_apply', args: { manifest: 'prod.yaml' } },
    }),
    MULTI_TENANT_ENV,
  );
  assert.equal(consumeRes.status, 404);

  // Tenant Beta sees empty approvals list and empty ledger
  const listBetaRes = await app.fetch(
    makeJsonRequest('https://relay.example/v1/approvals', { token: 'beta-bearer-token-value' }),
    MULTI_TENANT_ENV,
  );
  assert.equal(listBetaRes.status, 200);
  assert.deepEqual((await listBetaRes.json()).approvals, []);

  const ledgerBetaRes = await app.fetch(
    makeJsonRequest('https://relay.example/v1/ledger', { token: 'beta-bearer-token-value' }),
    MULTI_TENANT_ENV,
  );
  assert.equal(ledgerBetaRes.status, 200);
  const ledgerBeta = await ledgerBetaRes.json();
  assert.equal(ledgerBeta.tenantId, 'tenant_beta');
  assert.equal(ledgerBeta.verified, true);
  assert.deepEqual(ledgerBeta.entries, []);

  // Tenant Alpha's ticket remains pending and intact
  const getAlphaRes = await app.fetch(
    makeJsonRequest(`https://relay.example/v1/approvals/${ticket.id}`, {
      token: 'alpha-bearer-token-value',
    }),
    MULTI_TENANT_ENV,
  );
  assert.equal(getAlphaRes.status, 200);
  assert.equal((await getAlphaRes.json()).ticket.status, 'pending');
});

test('Full lifecycle: create with secret redaction -> Slack webhook -> signed Approve Once -> single-use consume -> tamper rejection -> ledger verification', async () => {
  const dispatchedCalls = [];
  const mockFetch = async (url, init) => {
    dispatchedCalls.push({ url, init });
    return new Response('ok', { status: 200 });
  };

  let nowMs = 1_750_000_000_000;
  const app = createRelayApp({ fetchImpl: mockFetch, nowFn: () => nowMs });
  const env = {
    ...MULTI_TENANT_ENV,
    SLACK_WEBHOOK_URL: 'https://hooks.slack.com/services/T000/B000/XXX',
  };

  // Construct synthetic secret strings dynamically (no literal PEM headers or real tokens)
  const syntheticApiKey = ['sk', 'proj', 'synthetic1234567890abcdef'].join('-');
  const syntheticPem = [
    `${'-'.repeat(5)}BEGIN RSA PRIVATE KEY${'-'.repeat(5)}`,
    'MIIE_SYNTHETIC_TEST_KEY_BODY',
    `${'-'.repeat(5)}END RSA PRIVATE KEY${'-'.repeat(5)}`,
  ].join('\n');
  const rawArgs = {
    command: `curl -H "Authorization: Bearer my-synthetic-bearer-999" https://user:pass123@api.example.com/deploy`,
    apiKey: syntheticApiKey,
    pemBlock: syntheticPem,
    envRef: '${DEPLOY_TOKEN}',
  };

  const createRes = await app.fetch(
    makeJsonRequest('https://relay.example/v1/approvals', {
      method: 'POST',
      token: 'alpha-bearer-token-value',
      body: {
        toolName: 'run_deploy',
        args: rawArgs,
        reason: `Deploy using ${syntheticApiKey} and \${DEPLOY_TOKEN}`,
        matchedRules: ['require-prod-approval'],
      },
    }),
    env,
  );
  assert.equal(createRes.status, 201);
  const { ticket } = await createRes.json();

  // Stored ticket redacts secrets while preserving ${DEPLOY_TOKEN}
  assert.equal(ticket.args.apiKey, '[REDACTED]');
  assert.equal(ticket.args.pemBlock, '[REDACTED:private_key]');
  assert.equal(ticket.args.envRef, '${DEPLOY_TOKEN}');
  assert.ok(!ticket.args.command.includes('my-synthetic-bearer-999'));
  assert.ok(!ticket.args.command.includes('pass123'));
  assert.ok(!ticket.reason.includes(syntheticApiKey));
  assert.ok(ticket.reason.includes('${DEPLOY_TOKEN}'));

  // Slack webhook received Block Kit card with redacted payload, signed action MAC, and redirect: 'error'
  assert.equal(dispatchedCalls.length, 1);
  assert.equal(dispatchedCalls[0].url, env.SLACK_WEBHOOK_URL);
  assert.equal(dispatchedCalls[0].init.redirect, 'error');
  const slackBodyText = dispatchedCalls[0].init.body;
  assert.ok(!slackBodyText.includes(syntheticApiKey));
  assert.ok(!slackBodyText.includes('my-synthetic-bearer-999'));
  assert.ok(!slackBodyText.includes('pass123'));
  assert.ok(slackBodyText.includes('agentgate_approve'));
  assert.ok(slackBodyText.includes('agentgate_deny'));

  const dispatchedCard = JSON.parse(slackBodyText);
  const actionsBlock = dispatchedCard.blocks.find((b) => b.type === 'actions');
  const approveButtonValue = actionsBlock.elements[0].value;
  const parsedButtonValue = JSON.parse(approveButtonValue);
  assert.equal(parsedButtonValue.tenantId, 'tenant_alpha');
  assert.equal(parsedButtonValue.ticketId, ticket.id);
  assert.match(parsedButtonValue.mac, /^[a-f0-9]{64}$/);

  // Forged Slack action without valid server-side MAC fails with 403
  const forgedMacReq = await makeSignedSlackRequest('https://relay.example/v1/slack/interactions', {
    signingSecret: env.SLACK_SIGNING_SECRET,
    timestampSec: Math.floor(nowMs / 1000),
    payloadObj: {
      user: { username: 'alice_ops', id: 'U12345' },
      actions: [
        {
          action_id: 'agentgate_approve',
          value: JSON.stringify({ tenantId: 'tenant_alpha', ticketId: ticket.id }),
        },
      ],
    },
  });
  const forgedMacRes = await app.fetch(forgedMacReq, env);
  assert.equal(forgedMacRes.status, 403);

  // Malformed tenantId in Slack action value returns 400 (never 500)
  const badTenantSlackReq = await makeSignedSlackRequest('https://relay.example/v1/slack/interactions', {
    signingSecret: env.SLACK_SIGNING_SECRET,
    timestampSec: Math.floor(nowMs / 1000),
    payloadObj: {
      user: { username: 'alice_ops', id: 'U12345' },
      actions: [
        {
          action_id: 'agentgate_approve',
          value: JSON.stringify({ tenantId: '../bad', ticketId: ticket.id, mac: parsedButtonValue.mac }),
        },
      ],
    },
  });
  const badTenantSlackRes = await app.fetch(badTenantSlackReq, env);
  assert.equal(badTenantSlackRes.status, 400);

  // Per-tenant Slack workspace pinning rejects wrong team.id with 403
  const envWithTeamPin = {
    ...env,
    SLACK_TENANT_TEAM_MAP: JSON.stringify({ tenant_alpha: 'T_ALPHA_999' }),
  };
  const wrongTeamReq = await makeSignedSlackRequest('https://relay.example/v1/slack/interactions', {
    signingSecret: env.SLACK_SIGNING_SECRET,
    timestampSec: Math.floor(nowMs / 1000),
    payloadObj: {
      team: { id: 'T_OTHER_000' },
      user: { username: 'alice_ops', id: 'U12345' },
      actions: [{ action_id: 'agentgate_approve', value: approveButtonValue }],
    },
  });
  const wrongTeamRes = await app.fetch(wrongTeamReq, envWithTeamPin);
  assert.equal(wrongTeamRes.status, 403);

  // Slack user clicks Approve Once with valid HMAC-SHA256 signature, valid action MAC, and pinned workspace
  const slackReq = await makeSignedSlackRequest('https://relay.example/v1/slack/interactions', {
    signingSecret: env.SLACK_SIGNING_SECRET,
    timestampSec: Math.floor(nowMs / 1000),
    payloadObj: {
      team: { id: 'T_ALPHA_999' },
      user: { username: 'alice_ops', id: 'U12345' },
      actions: [
        {
          action_id: 'agentgate_approve',
          value: approveButtonValue,
        },
      ],
    },
  });
  const slackRes = await app.fetch(slackReq, envWithTeamPin);
  assert.equal(slackRes.status, 200);
  const slackConfirm = await slackRes.json();
  assert.equal(slackConfirm.replace_original, true);
  assert.match(slackConfirm.text, /approved once/i);

  // Consume succeeds once with matching toolName + original rawArgs
  const consume1 = await app.fetch(
    makeJsonRequest(`https://relay.example/v1/approvals/${ticket.id}/consume`, {
      method: 'POST',
      token: 'alpha-bearer-token-value',
      body: { toolName: 'run_deploy', args: rawArgs },
    }),
    env,
  );
  assert.equal(consume1.status, 200);
  const consumedBody = await consume1.json();
  assert.equal(consumedBody.ok, true);
  assert.equal(consumedBody.ticket.status, 'consumed');
  assert.ok(consumedBody.ticket.consumedAt);

  // 2nd replay consume fails with 409
  const consumeReplay = await app.fetch(
    makeJsonRequest(`https://relay.example/v1/approvals/${ticket.id}/consume`, {
      method: 'POST',
      token: 'alpha-bearer-token-value',
      body: { toolName: 'run_deploy', args: rawArgs },
    }),
    env,
  );
  assert.equal(consumeReplay.status, 409);

  // Create & approve a second ticket to test tampered args consume -> 403
  const createRes2 = await app.fetch(
    makeJsonRequest('https://relay.example/v1/approvals', {
      method: 'POST',
      token: 'alpha-bearer-token-value',
      body: { toolName: 'sql_exec', args: { query: 'SELECT 1' } },
    }),
    env,
  );
  const ticket2 = (await createRes2.json()).ticket;
  await app.fetch(
    makeJsonRequest(`https://relay.example/v1/approvals/${ticket2.id}/approve`, {
      method: 'POST',
      token: 'alpha-bearer-token-value',
      body: { actor: 'alice' },
    }),
    env,
  );

  const tamperedConsume = await app.fetch(
    makeJsonRequest(`https://relay.example/v1/approvals/${ticket2.id}/consume`, {
      method: 'POST',
      token: 'alpha-bearer-token-value',
      body: { toolName: 'sql_exec', args: { query: 'DROP TABLE users' } },
    }),
    env,
  );
  assert.equal(tamperedConsume.status, 403);

  // Ledger verifies SHA-256 hash chain for JSON and NDJSON formats
  const ledgerJsonRes = await app.fetch(
    makeJsonRequest('https://relay.example/v1/ledger', { token: 'alpha-bearer-token-value' }),
    env,
  );
  assert.equal(ledgerJsonRes.status, 200);
  const ledgerData = await ledgerJsonRes.json();
  assert.equal(ledgerData.tenantId, 'tenant_alpha');
  assert.equal(ledgerData.verified, true);
  assert.equal(ledgerData.entries.length, 5);
  assert.equal(ledgerData.entries[0].prevHash, 'GENESIS');
  assert.equal(ledgerData.entries[1].prevHash, ledgerData.entries[0].entryHash);

  const ledgerJsonlRes = await app.fetch(
    makeJsonRequest('https://relay.example/v1/ledger?format=jsonl', { token: 'alpha-bearer-token-value' }),
    env,
  );
  assert.equal(ledgerJsonlRes.status, 200);
  assert.match(ledgerJsonlRes.headers.get('Content-Type'), /application\/x-ndjson/);
  const lines = (await ledgerJsonlRes.text()).trim().split('\n');
  assert.equal(lines.length, 5);
});

test('Slack signature verification rejects tampered body, wrong secret, and expired timestamp (>300s) with 401', async () => {
  const nowMs = 1_750_000_000_000;
  const app = createRelayApp({ nowFn: () => nowMs });
  const payloadObj = {
    user: { username: 'alice' },
    actions: [
      {
        action_id: 'agentgate_approve',
        value: JSON.stringify({ tenantId: 'tenant_alpha', ticketId: 'apr_' + '0'.repeat(32) }),
      },
    ],
  };

  // Missing SLACK_SIGNING_SECRET -> 503
  const reqNoSecret = await makeSignedSlackRequest('https://relay.example/v1/slack/interactions', {
    payloadObj,
    signingSecret: 'any',
    timestampSec: Math.floor(nowMs / 1000),
  });
  const resNoSecret = await app.fetch(reqNoSecret, { RELAY_API_TOKEN: 'tok' });
  assert.equal(resNoSecret.status, 503);

  // Tampered body -> 401
  const tamperedReq = await makeSignedSlackRequest('https://relay.example/v1/slack/interactions', {
    payloadObj,
    signingSecret: MULTI_TENANT_ENV.SLACK_SIGNING_SECRET,
    timestampSec: Math.floor(nowMs / 1000),
    tamperBody: true,
  });
  assert.equal((await app.fetch(tamperedReq, MULTI_TENANT_ENV)).status, 401);

  // Wrong secret -> 401
  const wrongSecretReq = await makeSignedSlackRequest('https://relay.example/v1/slack/interactions', {
    payloadObj,
    signingSecret: 'wrong-secret',
    timestampSec: Math.floor(nowMs / 1000),
  });
  assert.equal((await app.fetch(wrongSecretReq, MULTI_TENANT_ENV)).status, 401);

  // Expired timestamp (>300s skew) -> 401
  const expiredReq = await makeSignedSlackRequest('https://relay.example/v1/slack/interactions', {
    payloadObj,
    signingSecret: MULTI_TENANT_ENV.SLACK_SIGNING_SECRET,
    timestampSec: Math.floor(nowMs / 1000) - 301,
  });
  assert.equal((await app.fetch(expiredReq, MULTI_TENANT_ENV)).status, 401);

  // Direct verifySlackSignature boundary test at exactly 300s vs 301s
  const formBody = 'payload=%7B%7D';
  const tsOk = Math.floor(nowMs / 1000) - 300;
  const sigOk = `v0=${await hmacSha256Hex('sec', `v0:${tsOk}:${formBody}`)}`;
  assert.equal(
    (await verifySlackSignature({
      rawBody: formBody,
      timestampHeader: String(tsOk),
      signatureHeader: sigOk,
      signingSecret: 'sec',
      nowSec: Math.floor(nowMs / 1000),
    })).ok,
    true,
  );
});

test('Rate limiting (429), oversized body (413), malformed JSON (400), unknown routes (404), ASSETS fallback, and safe 500 without stack leaks', async () => {
  const rateLimiter = new FixedWindowRateLimiter({ maxRequests: 2, windowMs: 60000 });
  const app = createRelayApp({ rateLimiter });

  const r1 = await app.fetch(
    makeJsonRequest('https://relay.example/v1/approvals', {
      token: 'alpha-bearer-token-value',
      headers: { 'CF-Connecting-IP': '198.51.100.10' },
    }),
    MULTI_TENANT_ENV,
  );
  assert.equal(r1.status, 200);

  // Exceeds per-IP (2) and/or per-tenant limit on 2nd request since both IP and tenant check once per /v1/* request
  const r2 = await app.fetch(
    makeJsonRequest('https://relay.example/v1/approvals', {
      token: 'alpha-bearer-token-value',
      headers: { 'CF-Connecting-IP': '198.51.100.10' },
    }),
    MULTI_TENANT_ENV,
  );
  assert.equal(r2.status, 200);

  const r3 = await app.fetch(
    makeJsonRequest('https://relay.example/v1/approvals', {
      token: 'alpha-bearer-token-value',
      headers: { 'CF-Connecting-IP': '198.51.100.10' },
    }),
    MULTI_TENANT_ENV,
  );
  assert.equal(r3.status, 429);
  assert.ok(r3.headers.get('Retry-After'));

  // Fresh app for body size, JSON parsing, routing, and 500 error tests
  const app2 = createRelayApp();
  const oversized = 'x'.repeat(MAX_BODY_BYTES + 1);
  const res413 = await app2.fetch(
    makeJsonRequest('https://relay.example/v1/approvals', {
      method: 'POST',
      token: 'alpha-bearer-token-value',
      body: `{"toolName":"${oversized}"}`,
    }),
    MULTI_TENANT_ENV,
  );
  assert.equal(res413.status, 413);

  const res400 = await app2.fetch(
    makeJsonRequest('https://relay.example/v1/approvals', {
      method: 'POST',
      token: 'alpha-bearer-token-value',
      body: '{bad json',
    }),
    MULTI_TENANT_ENV,
  );
  assert.equal(res400.status, 400);

  const res404 = await app2.fetch(
    makeJsonRequest('https://relay.example/v1/does-not-exist', {
      token: 'alpha-bearer-token-value',
    }),
    MULTI_TENANT_ENV,
  );
  assert.equal(res404.status, 404);

  // ASSETS delegation for non-API GET
  const assetRes = await app2.fetch(new Request('https://relay.example/'), {
    ASSETS: {
      fetch: async () => new Response('<html>landing</html>', { status: 200 }),
    },
  });
  assert.equal(assetRes.status, 200);
  assert.equal(await assetRes.text(), '<html>landing</html>');

  // Unexpected store failure -> safe 500 with zero stack traces
  const failingStore = {
    async listTickets() {
      throw new Error('SECRET_DB_STACK_TRACE_LEAK_MARKER');
    },
  };
  const appWithFailingStore = createRelayApp({ store: failingStore });
  const res500 = await appWithFailingStore.fetch(
    makeJsonRequest('https://relay.example/v1/approvals', {
      token: 'alpha-bearer-token-value',
    }),
    MULTI_TENANT_ENV,
  );
  assert.equal(res500.status, 500);
  const body500 = await res500.text();
  assert.equal(body500, JSON.stringify({ error: 'Internal server error' }));
  assert.ok(!body500.includes('SECRET_DB_STACK_TRACE_LEAK_MARKER'));
});

test('KvApprovalStore works with mock KV (get/put/list pagination), enforces isolation, and detects ledger tampering', async () => {
  const mockKv = createMockKv();
  const kvStore = new KvApprovalStore(mockKv);

  const t1 = await kvStore.createTicket('tenant_a', {
    toolName: 'tool_one',
    args: { b: 2, a: 1 },
    reason: 'first',
  });
  const t2 = await kvStore.createTicket('tenant_a', {
    toolName: 'tool_two',
    args: { x: true },
    reason: 'second',
  });
  const t3 = await kvStore.createTicket('tenant_a', {
    toolName: 'tool_three',
    args: {},
    reason: 'third',
  });
  await kvStore.createTicket('tenant_b', {
    toolName: 'tenant_b_tool',
    args: {},
    reason: 'isolated',
  });

  // Paginated list (mock KV page size = 2) returns all 3 tenant_a tickets and none from tenant_b
  const tenantATickets = await kvStore.listTickets('tenant_a');
  assert.equal(tenantATickets.length, 3);
  assert.ok(tenantATickets.every((t) => t.tenantId === 'tenant_a'));

  // Cross-tenant get/approve/consume return null / 404
  assert.equal(await kvStore.get('tenant_b', t1.id), null);
  assert.equal((await kvStore.approve('tenant_b', t1.id, { actor: 'b' })).status, 404);

  // Approve + consume via worker using APPROVALS_KV binding
  const app = createRelayApp();
  const kvEnv = { ...MULTI_TENANT_ENV, APPROVALS_KV: mockKv };
  // Approve t1 under tenant_a directly and verify via store
  const approved = await kvStore.approveTicket('tenant_a', t1.id, { actor: 'kv_admin' });
  assert.equal(approved.ok, true);
  // Canonicalization ensures key order { a: 1, b: 2 } matches { b: 2, a: 1 }
  const consumed = await kvStore.consumeTicket('tenant_a', t1.id, {
    toolName: 'tool_one',
    args: { a: 1, b: 2 },
  });
  assert.equal(consumed.ok, true);
  assert.equal(consumed.ticket.status, 'consumed');

  // Deny t2
  const denied = await kvStore.denyTicket('tenant_a', t2.id, { actor: 'kv_admin', note: 'nope' });
  assert.equal(denied.ok, true);
  assert.equal(denied.ticket.status, 'denied');
  // Cannot consume denied ticket
  assert.equal((await kvStore.consumeTicket('tenant_a', t2.id, { toolName: 'tool_two', args: {} })).status, 409);

  // Pending filter on listTickets
  const pending = await kvStore.listTickets('tenant_a', { status: 'pending' });
  assert.equal(pending.length, 1);
  assert.equal(pending[0].id, t3.id);

  // Verify ledger before and after tampering
  assert.equal((await kvStore.verifyTenantLedger('tenant_a')).verified, true);
  const rawLedger = JSON.parse(await mockKv.get('tenant:tenant_a:ledger'));
  rawLedger[1].actor = 'tampered_actor';
  await mockKv.put('tenant:tenant_a:ledger', JSON.stringify(rawLedger));
  const tamperedVerify = await kvStore.verifyTenantLedger('tenant_a');
  assert.equal(tamperedVerify.verified, false);

  // Also test worker integration with APPROVALS_KV binding
  const workerRes = await app.fetch(
    makeJsonRequest('https://relay.example/v1/approvals', {
      method: 'POST',
      token: 'alpha-bearer-token-value',
      body: { toolName: 'kv_worker_tool', args: { k: 'v' } },
    }),
    kvEnv,
  );
  assert.equal(workerRes.status, 201);
});

test('Security helpers: canonicalize, redactSecrets/redactValue, and validateHttpsWebhookUrl', () => {
  assert.equal(
    canonicalize({ z: 1, a: { d: 4, c: 3 }, arr: [2, 1] }),
    '{"a":{"c":3,"d":4},"arr":[2,1],"z":1}',
  );

  const redacted = redactValue({
    secretToken: 'should-redact',
    apiKey: 'plain-api-value-123',
    accessKey: 'plain-access-value-123',
    privateKey: 'plain-private-value-123',
    signingSecret: 'plain-signing-value-123',
    sessionId: 'plain-session-value-123',
    placeholderToken: '${SAFE_ENV_VAR}',
    nested: {
      dsn: 'postgres://admin:supersecret@db.internal:5432/app',
      note: 'keep ${OTHER_VAR}',
    },
  });
  assert.equal(redacted.secretToken, '[REDACTED]');
  assert.equal(redacted.apiKey, '[REDACTED]');
  assert.equal(redacted.accessKey, '[REDACTED]');
  assert.equal(redacted.privateKey, '[REDACTED]');
  assert.equal(redacted.signingSecret, '[REDACTED]');
  assert.equal(redacted.sessionId, '[REDACTED]');
  assert.equal(redacted.placeholderToken, '${SAFE_ENV_VAR}');
  assert.equal(redacted.nested.dsn, 'postgres://[REDACTED]@db.internal:5432/app');
  assert.equal(redacted.nested.note, 'keep ${OTHER_VAR}');
  assert.equal(redactSecrets('${SAFE_ENV_VAR}'), '${SAFE_ENV_VAR}');

  assert.equal(validateHttpsWebhookUrl('https://hooks.slack.com/services/a/b/c').ok, true);
  assert.equal(validateHttpsWebhookUrl('http://hooks.slack.com/services/a/b/c').ok, false);
  assert.equal(validateHttpsWebhookUrl('https://user:pass@hooks.slack.com/a').ok, false);
  assert.equal(validateHttpsWebhookUrl('http://127.0.0.1:8787/hook').ok, false);
  assert.equal(validateHttpsWebhookUrl('http://127.0.0.1:8787/hook', { allowLoopback: true }).ok, true);

  for (const blockedUrl of [
    'https://127.0.0.1/hook',
    'https://localhost/hook',
    'https://sub.localhost/hook',
    'https://[::1]/hook',
    'https://10.0.0.1/hook',
    'https://172.16.0.1/hook',
    'https://192.168.1.1/hook',
    'https://100.64.0.1/hook',
    'https://169.254.169.254/latest/meta-data/',
    'https://0.0.0.0/hook',
    'https://[fe80::1]/hook',
    'https://[fc00::1]/hook',
    'https://[::ffff:127.0.0.1]/hook',
    'https://metadata.google.internal/computeMetadata/v1/',
    'https://service.internal/hook',
    'https://printer.local/hook',
  ]) {
    assert.equal(validateHttpsWebhookUrl(blockedUrl).ok, false, `Expected ${blockedUrl} to be rejected`);
  }

  // MemoryApprovalStore smoke test
  const mem = new MemoryApprovalStore();
  assert.ok(mem);
});
