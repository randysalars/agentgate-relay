import assert from 'node:assert/strict';
import test from 'node:test';
import { PLAN_LIMITS, resolvePlanFromStripeObject, verifyStripeSignature } from '../src/billing.js';
import { TenantApprovalDurableObject } from '../src/durable-object.js';
import { hmacSha256Hex } from '../src/security.js';
import { createRelayApp } from '../src/worker.js';

function createMockDoNamespace() {
  const instances = new Map();
  const backingById = new Map();
  return {
    backingById,
    idFromName(name) {
      return String(name);
    },
    get(id) {
      let obj = instances.get(id);
      if (!obj) {
        const backing = new Map();
        backingById.set(id, backing);
        const storage = {
          async get(k) {
            return backing.has(k) ? structuredClone(backing.get(k)) : undefined;
          },
          async put(k, v) {
            backing.set(k, structuredClone(v));
          },
          async delete(k) {
            backing.delete(k);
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

async function makeStripeWebhookRequest(eventObj, secret, timestampSec) {
  const rawBody = JSON.stringify(eventObj);
  const sig = await hmacSha256Hex(secret, `${timestampSec}.${rawBody}`);
  return new Request('https://relay.example/v1/billing/stripe-webhook', {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
      'stripe-signature': `t=${timestampSec},v1=${sig}`,
    },
    body: rawBody,
  });
}

test('Stripe webhook verifies HMAC-SHA256, rejects expired/tampered payloads, and handles idempotent provisioning + cancellation', async () => {
  const nowMs = 1_750_000_000_000;
  const nowSec = Math.floor(nowMs / 1000);
  const secret = 'whsec_synthetic_test_secret_12345';
  const ns = createMockDoNamespace();
  const app = createRelayApp({ nowFn: () => nowMs });
  const env = { APPROVALS_DO: ns, STRIPE_WEBHOOK_SECRET: secret };

  // Reject unconfigured secret -> 503
  const reqUnconf = await makeStripeWebhookRequest({ id: 'evt_0', type: 'ping' }, secret, nowSec);
  assert.equal((await app.fetch(reqUnconf, {})).status, 503);

  // Reject stale timestamp (>300s) -> 401
  const reqStale = await makeStripeWebhookRequest({ id: 'evt_stale', type: 'checkout.session.completed' }, secret, nowSec - 301);
  assert.equal((await app.fetch(reqStale, env)).status, 401);

  // Reject bad signature -> 401
  const badSigCheck = await verifyStripeSignature({
    rawBody: '{}',
    signatureHeader: `t=${nowSec},v1=${'0'.repeat(64)}`,
    webhookSecret: secret,
    nowSec,
  });
  assert.equal(badSigCheck.ok, false);

  // Valid checkout.session.completed provisions an Org tenant (100,000/mo)
  const checkoutEvt = {
    id: 'evt_checkout_1',
    type: 'checkout.session.completed',
    data: {
      object: {
        customer: 'cus_123',
        subscription: 'sub_org_999',
        amount_total: 19900,
        customer_email: 'ops@acme.example',
        metadata: { plan: 'org' },
      },
    },
  };
  const r1 = await app.fetch(await makeStripeWebhookRequest(checkoutEvt, secret, nowSec), env);
  assert.equal(r1.status, 200);
  const b1 = await r1.json();
  assert.equal(b1.provisioned, true);
  assert.equal(b1.plan, 'org');
  assert.equal(b1.monthlyLimit, 100000);
  assert.match(b1.tenantId, /^org_[a-f0-9]{12}$/);

  // Idempotent retry with same event.id returns duplicate: true
  const rDup = await app.fetch(await makeStripeWebhookRequest(checkoutEvt, secret, nowSec), env);
  assert.equal(rDup.status, 200);
  assert.equal((await rDup.json()).duplicate, true);

  // Subscription deletion suspends tenant
  const cancelEvt = {
    id: 'evt_cancel_1',
    type: 'customer.subscription.deleted',
    data: { object: { id: 'sub_org_999' } },
  };
  const rCancel = await app.fetch(await makeStripeWebhookRequest(cancelEvt, secret, nowSec), env);
  assert.equal(rCancel.status, 200);
  assert.equal((await rCancel.json()).suspended, true);
});

test('Admin API provisions hashed-only tenant tokens, enforces monthly ticket quotas (429), exposes /v1/usage, and revokes access (403)', async () => {
  const nowMs = 1_750_000_000_000;
  const ns = createMockDoNamespace();
  const app = createRelayApp({ nowFn: () => nowMs });
  const env = { APPROVALS_DO: ns, ADMIN_API_TOKEN: 'admin-master-secret-999' };

  // Fails closed without admin token
  const unauthAdmin = await app.fetch(new Request('https://relay.example/v1/admin/tenants', { method: 'POST' }), env);
  assert.equal(unauthAdmin.status, 401);

  // Provision a tenant with monthlyLimit = 2
  const createTenantRes = await app.fetch(
    new Request('https://relay.example/v1/admin/tenants', {
      method: 'POST',
      headers: { Authorization: 'Bearer admin-master-secret-999', 'Content-Type': 'application/json' },
      body: JSON.stringify({ tenantId: 'acme_team', plan: 'team', monthlyLimit: 2 }),
    }),
    env,
  );
  assert.equal(createTenantRes.status, 201);
  const provisioned = await createTenantRes.json();
  assert.equal(provisioned.tenantId, 'acme_team');
  assert.match(provisioned.apiToken, /^agr_[a-f0-9]{64}$/);

  // Verify raw API token is NEVER persisted in Durable Object storage (only SHA-256 hash)
  const registryDump = JSON.stringify(Array.from(ns.backingById.get('__registry__').entries()));
  assert.equal(registryDump.includes(provisioned.apiToken), false, 'Raw Bearer token must never be stored');

  // Create 2 tickets -> succeed; 3rd ticket -> 429 Monthly ticket quota exceeded
  for (let i = 0; i < 2; i += 1) {
    const tRes = await app.fetch(
      new Request('https://relay.example/v1/approvals', {
        method: 'POST',
        headers: { Authorization: `Bearer ${provisioned.apiToken}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ toolName: `tool_${i}`, args: { i } }),
      }),
      env,
    );
    assert.equal(tRes.status, 201);
  }

  const quotaBlocked = await app.fetch(
    new Request('https://relay.example/v1/approvals', {
      method: 'POST',
      headers: { Authorization: `Bearer ${provisioned.apiToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ toolName: 'tool_over_quota', args: {} }),
    }),
    env,
  );
  assert.equal(quotaBlocked.status, 429);
  assert.match((await quotaBlocked.json()).error, /quota exceeded/i);

  // GET /v1/usage reports exact count and limit
  const usageRes = await app.fetch(
    new Request('https://relay.example/v1/usage', {
      headers: { Authorization: `Bearer ${provisioned.apiToken}` },
    }),
    env,
  );
  assert.equal(usageRes.status, 200);
  const usage = await usageRes.json();
  assert.equal(usage.tenantId, 'acme_team');
  assert.equal(usage.ticketsUsed, 2);
  assert.equal(usage.monthlyLimit, 2);

  // Revoke tenant -> subsequent Bearer calls return 403
  const revokeRes = await app.fetch(
    new Request('https://relay.example/v1/admin/tenants/acme_team', {
      method: 'DELETE',
      headers: { Authorization: 'Bearer admin-master-secret-999' },
    }),
    env,
  );
  assert.equal(revokeRes.status, 200);

  const afterRevoke = await app.fetch(
    new Request('https://relay.example/v1/usage', {
      headers: { Authorization: `Bearer ${provisioned.apiToken}` },
    }),
    env,
  );
  assert.equal(afterRevoke.status, 403);
});

test('Full self-service SaaS lifecycle: Stripe checkout -> single-use claim -> Slack config -> token rotation -> old token invalidated', async () => {
  const nowMs = 1_750_000_000_000;
  const nowSec = Math.floor(nowMs / 1000);
  const stripeSecret = 'whsec_lifecycle_test_999';
  const outboundCalls = [];
  const mockFetch = async (url, init) => {
    outboundCalls.push({ url, body: JSON.parse(init.body) });
    return new Response('ok', { status: 200 });
  };

  const ns = createMockDoNamespace();
  const app = createRelayApp({ fetchImpl: mockFetch, nowFn: () => nowMs });
  const env = {
    APPROVALS_DO: ns,
    STRIPE_WEBHOOK_SECRET: stripeSecret,
    SLACK_SIGNING_SECRET: 'slack-sign-secret-abc',
    RESEND_API_KEY: 're_test_synthetic_key',
    ONBOARDING_FROM_EMAIL: 'onboarding@agentgate.example',
  };

  // 1. Stripe checkout.session.completed fires -> creates tenant + single-use claim + sends welcome email (without raw token)
  const checkoutEvt = {
    id: 'evt_saas_1',
    type: 'checkout.session.completed',
    data: {
      object: {
        id: 'cs_live_a1b2c3d4e5f6',
        customer: 'cus_saas_1',
        subscription: 'sub_saas_1',
        amount_total: 4900,
        customer_details: { email: 'Founder@Acme.io' },
        metadata: { plan: 'team' },
      },
    },
  };
  const hookRes = await app.fetch(await makeStripeWebhookRequest(checkoutEvt, stripeSecret, nowSec), env);
  assert.equal(hookRes.status, 200);
  const hookBody = await hookRes.json();
  assert.equal(hookBody.claimReady, true);

  // Welcome email sent via Resend without leaking raw apiToken
  const resendCall = outboundCalls.find((c) => c.url === 'https://api.resend.com/emails');
  assert.ok(resendCall, 'Expected optional Resend welcome email');
  assert.equal(resendCall.body.text.includes('agr_'), false, 'Welcome email must not contain raw API token');

  // 2. Wrong email on /v1/billing/claim -> 403
  const wrongEmailRes = await app.fetch(
    new Request('https://relay.example/v1/billing/claim', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ sessionId: 'cs_live_a1b2c3d4e5f6', email: 'attacker@evil.io' }),
    }),
    env,
  );
  assert.equal(wrongEmailRes.status, 403);

  // 3. Matching email (case-insensitive) claims token once -> 200
  const claimRes = await app.fetch(
    new Request('https://relay.example/v1/billing/claim', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ sessionId: 'cs_live_a1b2c3d4e5f6', email: 'founder@acme.io' }),
    }),
    env,
  );
  assert.equal(claimRes.status, 200);
  const claimed = await claimRes.json();
  assert.equal(claimed.ok, true);
  assert.equal(claimed.tenantId, hookBody.tenantId);
  assert.match(claimed.apiToken, /^agr_[a-f0-9]{64}$/);

  // 4. Second claim attempt -> 410 Gone, and raw token wiped from DO storage
  const replayClaim = await app.fetch(
    new Request('https://relay.example/v1/billing/claim', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ sessionId: 'cs_live_a1b2c3d4e5f6', email: 'founder@acme.io' }),
    }),
    env,
  );
  assert.equal(replayClaim.status, 410);
  const registryDump = JSON.stringify(Array.from(ns.backingById.get('__registry__').entries()));
  assert.equal(registryDump.includes(claimed.apiToken), false, 'Claimed token must be wiped from storage');

  // 5. Tenant configures Slack webhook (rejects non-hooks.slack.com SSRF, accepts valid Slack webhook)
  const badSlack = await app.fetch(
    new Request('https://relay.example/v1/tenant/slack', {
      method: 'PUT',
      headers: { Authorization: `Bearer ${claimed.apiToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ slackWebhookUrl: 'https://evil.example/steal' }),
    }),
    env,
  );
  assert.equal(badSlack.status, 400);

  const okSlack = await app.fetch(
    new Request('https://relay.example/v1/tenant/slack', {
      method: 'PUT',
      headers: { Authorization: `Bearer ${claimed.apiToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        slackWebhookUrl: 'https://hooks.slack.com/services/T_ACME/B_1/SECRET',
        slackTeamId: 'T01ACME99',
      }),
    }),
    env,
  );
  assert.equal(okSlack.status, 200);
  assert.equal((await okSlack.json()).slackConfigured, true);

  // Creating a ticket routes directly to the tenant's configured Slack webhook
  const ticketRes = await app.fetch(
    new Request('https://relay.example/v1/approvals', {
      method: 'POST',
      headers: { Authorization: `Bearer ${claimed.apiToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ toolName: 'prod_deploy', args: { env: 'prod' } }),
    }),
    env,
  );
  assert.equal(ticketRes.status, 201);
  assert.ok(outboundCalls.some((c) => c.url === 'https://hooks.slack.com/services/T_ACME/B_1/SECRET'));

  // 6. Self-service token rotation immediately invalidates old token and activates new token
  const rotRes = await app.fetch(
    new Request('https://relay.example/v1/tenant/rotate-token', {
      method: 'POST',
      headers: { Authorization: `Bearer ${claimed.apiToken}` },
    }),
    env,
  );
  assert.equal(rotRes.status, 200);
  const rotated = await rotRes.json();
  assert.match(rotated.apiToken, /^agr_[a-f0-9]{64}$/);
  assert.notEqual(rotated.apiToken, claimed.apiToken);

  const oldTokRes = await app.fetch(
    new Request('https://relay.example/v1/usage', {
      headers: { Authorization: `Bearer ${claimed.apiToken}` },
    }),
    env,
  );
  assert.equal(oldTokRes.status, 401);

  const newTokRes = await app.fetch(
    new Request('https://relay.example/v1/usage', {
      headers: { Authorization: `Bearer ${rotated.apiToken}` },
    }),
    env,
  );
  assert.equal(newTokRes.status, 200);
  assert.equal((await newTokRes.json()).ticketsUsed, 1);
});

test('resolvePlanFromStripeObject resolves enterprise ($999/mo), org ($199/mo), and team ($49/mo) tiers', () => {
  assert.equal(PLAN_LIMITS.self_host, Number.MAX_SAFE_INTEGER);
  assert.equal(PLAN_LIMITS.team, 10_000);
  assert.equal(PLAN_LIMITS.org, 100_000);
  assert.equal(PLAN_LIMITS.enterprise, 1_000_000);

  assert.deepEqual(resolvePlanFromStripeObject({ metadata: { plan: 'enterprise' }, amount_total: 4900 }), {
    plan: 'enterprise',
    monthlyLimit: 1_000_000,
  });
  assert.deepEqual(resolvePlanFromStripeObject({ metadata: { tier: 'Enterprise' } }), {
    plan: 'enterprise',
    monthlyLimit: 1_000_000,
  });
  assert.deepEqual(resolvePlanFromStripeObject({ amount_total: 99_900 }), {
    plan: 'enterprise',
    monthlyLimit: 1_000_000,
  });
  assert.deepEqual(resolvePlanFromStripeObject({ items: { data: [{ price: { unit_amount: 99_900 } }] } }), {
    plan: 'enterprise',
    monthlyLimit: 1_000_000,
  });

  assert.deepEqual(resolvePlanFromStripeObject({ metadata: { plan: 'org' } }), {
    plan: 'org',
    monthlyLimit: 100_000,
  });
  assert.deepEqual(resolvePlanFromStripeObject({ amount_total: 19_900 }), {
    plan: 'org',
    monthlyLimit: 100_000,
  });

  assert.deepEqual(resolvePlanFromStripeObject({ metadata: { plan: 'team' }, amount_total: 99_900 }), {
    plan: 'team',
    monthlyLimit: 10_000,
  });
  assert.deepEqual(resolvePlanFromStripeObject({ amount_total: 4_900 }), {
    plan: 'team',
    monthlyLimit: 10_000,
  });
});

test('Stripe webhook and Admin API provision enterprise tenants with 1,000,000 monthly quota', async () => {
  const nowMs = 1_750_000_000_000;
  const nowSec = Math.floor(nowMs / 1000);
  const stripeSecret = 'whsec_enterprise_test_999';
  const ns = createMockDoNamespace();
  const app = createRelayApp({ nowFn: () => nowMs });
  const env = {
    APPROVALS_DO: ns,
    STRIPE_WEBHOOK_SECRET: stripeSecret,
    ADMIN_API_TOKEN: 'admin-ent-secret-999',
  };

  const checkoutEvt = {
    id: 'evt_ent_1',
    type: 'checkout.session.completed',
    data: {
      object: {
        id: 'cs_ent_a1b2c3d4',
        customer: 'cus_ent_1',
        subscription: 'sub_ent_1',
        amount_total: 99900,
        customer_details: { email: 'ciso@enterprise.example' },
      },
    },
  };

  const hookRes = await app.fetch(await makeStripeWebhookRequest(checkoutEvt, stripeSecret, nowSec), env);
  assert.equal(hookRes.status, 200);
  const hookBody = await hookRes.json();
  assert.equal(hookBody.provisioned, true);
  assert.equal(hookBody.plan, 'enterprise');
  assert.equal(hookBody.monthlyLimit, 1_000_000);

  const claimRes = await app.fetch(
    new Request('https://relay.example/v1/billing/claim', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ sessionId: 'cs_ent_a1b2c3d4', email: 'ciso@enterprise.example' }),
    }),
    env,
  );
  assert.equal(claimRes.status, 200);
  const claimed = await claimRes.json();
  assert.equal(claimed.plan, 'enterprise');
  assert.equal(claimed.monthlyLimit, 1_000_000);

  const usageRes = await app.fetch(
    new Request('https://relay.example/v1/usage', {
      headers: { Authorization: `Bearer ${claimed.apiToken}` },
    }),
    env,
  );
  assert.equal(usageRes.status, 200);
  const usage = await usageRes.json();
  assert.equal(usage.plan, 'enterprise');
  assert.equal(usage.monthlyLimit, 1_000_000);

  const adminEntRes = await app.fetch(
    new Request('https://relay.example/v1/admin/tenants', {
      method: 'POST',
      headers: { Authorization: 'Bearer admin-ent-secret-999', 'Content-Type': 'application/json' },
      body: JSON.stringify({ tenantId: 'ent_admin_1', plan: 'enterprise' }),
    }),
    env,
  );
  assert.equal(adminEntRes.status, 201);
  const adminEnt = await adminEntRes.json();
  assert.equal(adminEnt.plan, 'enterprise');
  assert.equal(adminEnt.monthlyLimit, 1_000_000);
});
