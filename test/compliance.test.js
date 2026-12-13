import assert from 'node:assert/strict';
import test from 'node:test';
import { buildComplianceReport, formatComplianceReportMarkdown } from '../src/compliance.js';
import { canonicalize, sha256Hex } from '../src/security.js';
import { MemoryApprovalStore } from '../src/store.js';
import { createRelayApp } from '../src/worker.js';

function makeAuthRequest(url, { token = null, method = 'GET', body = null } = {}) {
  const headers = {};
  if (token) {
    headers.Authorization = `Bearer ${token}`;
  }
  if (body !== null) {
    headers['Content-Type'] = 'application/json';
  }
  return new Request(url, {
    method,
    headers,
    body: body !== null ? (typeof body === 'string' ? body : JSON.stringify(body)) : undefined,
  });
}

test('buildComplianceReport and formatComplianceReportMarkdown produce deterministic digests and sanitized Markdown', async () => {
  const nowMs = 1_750_000_000_000;
  const emptyReport = await buildComplianceReport({
    tenantId: 'tenant_empty',
    plan: 'enterprise',
    nowMs,
    entries: [],
    verification: { verified: true, count: 0, headHash: null },
    tickets: [],
  });

  assert.equal(emptyReport.schemaVersion, '1.0');
  assert.equal(emptyReport.generatedAt, new Date(nowMs).toISOString());
  assert.equal(emptyReport.tenantId, 'tenant_empty');
  assert.equal(emptyReport.plan, 'enterprise');
  assert.deepEqual(emptyReport.chain, {
    verified: true,
    entryCount: 0,
    genesisPrevHash: null,
    headEntryHash: null,
    firstTimestamp: null,
    lastTimestamp: null,
    brokenAtSeq: null,
  });
  assert.deepEqual(emptyReport.summary, {
    eventCounts: { created: 0, approved: 0, denied: 0, consumed: 0 },
    ticketStatusCounts: { pending: 0, approved: 0, denied: 0, consumed: 0, expired: 0 },
    toolCounts: {},
  });

  const { reportDigestSha256, ...body } = emptyReport;
  assert.match(reportDigestSha256, /^[a-f0-9]{64}$/);
  assert.equal(reportDigestSha256, await sha256Hex(canonicalize(body)));

  const syntheticBearer = ['my', 'synthetic', 'bearer', '999'].join('-');
  const secretTool = `deploy_<script>alert(1)</script>|pipe Bearer ${syntheticBearer}`;
  const dirtyReport = await buildComplianceReport({
    tenantId: 'tenant_sanitized',
    plan: 'org',
    nowMs,
    entries: [],
    verification: { verified: true, count: 0, headHash: null },
    tickets: [{ status: 'pending', toolName: secretTool }],
  });
  const md = formatComplianceReportMarkdown(dirtyReport);
  assert.doesNotMatch(md, /<script>/i);
  assert.equal(md.includes(syntheticBearer), false);
  assert.match(md, /&lt;script&gt;/);
  assert.match(md, /\\\|pipe/);
  assert.match(md, /\[REDACTED\]/);
});

test('GET /v1/compliance/report requires Bearer auth, isolates tenants, computes lifecycle counts + digest, and detects tampering', async () => {
  let currentMs = 1_750_000_000_000;
  const store = new MemoryApprovalStore({ nowFn: () => currentMs });
  const app = createRelayApp({ store, nowFn: () => currentMs });

  const adminToken = 'admin-compliance-test-secret';
  const env = {
    ADMIN_API_TOKEN: adminToken,
  };

  // Provision two isolated tenants: enterprise tenant A and team tenant B
  const provisionA = await app.fetch(
    makeAuthRequest('https://relay.example/v1/admin/tenants', {
      method: 'POST',
      token: adminToken,
      body: { tenantId: 'ent_alpha', plan: 'enterprise' },
    }),
    env,
  );
  assert.equal(provisionA.status, 201);
  const tenantA = await provisionA.json();
  assert.equal(tenantA.plan, 'enterprise');

  const provisionB = await app.fetch(
    makeAuthRequest('https://relay.example/v1/admin/tenants', {
      method: 'POST',
      token: adminToken,
      body: { tenantId: 'team_beta', plan: 'team' },
    }),
    env,
  );
  assert.equal(provisionB.status, 201);
  const tenantB = await provisionB.json();

  // 1. Unauthenticated & invalid Bearer requests -> 401
  const noAuthRes = await app.fetch(makeAuthRequest('https://relay.example/v1/compliance/report'), env);
  assert.equal(noAuthRes.status, 401);

  const badAuthRes = await app.fetch(
    makeAuthRequest('https://relay.example/v1/compliance/report', { token: 'wrong-token-value' }),
    env,
  );
  assert.equal(badAuthRes.status, 401);

  // 2. Execute lifecycle on Tenant A:
  // Ticket 1: create -> approve -> consume (prod_deploy)
  const syntheticApiKey = ['sk', 'ant', 'synthetic', 'secret', '999999999999'].join('-');
  const rawSecretArgs = { apiKey: syntheticApiKey, env: 'prod' };
  const t1Res = await app.fetch(
    makeAuthRequest('https://relay.example/v1/approvals', {
      method: 'POST',
      token: tenantA.apiToken,
      body: { toolName: 'prod_deploy', args: rawSecretArgs, ttlMs: 60000 },
    }),
    env,
  );
  assert.equal(t1Res.status, 201);
  const { ticket: t1 } = await t1Res.json();

  currentMs += 1000;
  const approveRes = await app.fetch(
    makeAuthRequest(`https://relay.example/v1/approvals/${t1.id}/approve`, {
      method: 'POST',
      token: tenantA.apiToken,
      body: { actor: 'alice@alpha.example', note: 'LGTM' },
    }),
    env,
  );
  assert.equal(approveRes.status, 200);

  currentMs += 1000;
  const consumeRes = await app.fetch(
    makeAuthRequest(`https://relay.example/v1/approvals/${t1.id}/consume`, {
      method: 'POST',
      token: tenantA.apiToken,
      body: { toolName: 'prod_deploy', args: rawSecretArgs },
    }),
    env,
  );
  assert.equal(consumeRes.status, 200);

  // Ticket 2: create -> deny (db_drop)
  currentMs += 1000;
  const t2Res = await app.fetch(
    makeAuthRequest('https://relay.example/v1/approvals', {
      method: 'POST',
      token: tenantA.apiToken,
      body: { toolName: 'db_drop', args: { table: 'users' }, ttlMs: 60000 },
    }),
    env,
  );
  assert.equal(t2Res.status, 201);
  const { ticket: t2 } = await t2Res.json();

  currentMs += 1000;
  const denyRes = await app.fetch(
    makeAuthRequest(`https://relay.example/v1/approvals/${t2.id}/deny`, {
      method: 'POST',
      token: tenantA.apiToken,
      body: { actor: 'bob@alpha.example', note: 'Blocked' },
    }),
    env,
  );
  assert.equal(denyRes.status, 200);

  // Ticket 3: short TTL that expires (prod_deploy)
  currentMs += 1000;
  const t3Res = await app.fetch(
    makeAuthRequest('https://relay.example/v1/approvals', {
      method: 'POST',
      token: tenantA.apiToken,
      body: { toolName: 'prod_deploy', args: { env: 'staging' }, ttlMs: 1000 },
    }),
    env,
  );
  assert.equal(t3Res.status, 201);

  // Advance clock so Ticket 3 expires, then create Ticket 4 (pending)
  currentMs += 2000;
  const t4Res = await app.fetch(
    makeAuthRequest('https://relay.example/v1/approvals', {
      method: 'POST',
      token: tenantA.apiToken,
      body: { toolName: 'billing_refund', args: { amount: 50 }, ttlMs: 60000 },
    }),
    env,
  );
  assert.equal(t4Res.status, 201);

  // Create activity on Tenant B to verify strict cross-tenant isolation
  const bRes = await app.fetch(
    makeAuthRequest('https://relay.example/v1/approvals', {
      method: 'POST',
      token: tenantB.apiToken,
      body: { toolName: 'tenant_b_secret_tool', args: {} },
    }),
    env,
  );
  assert.equal(bRes.status, 201);

  // 3. Fetch Tenant A JSON compliance report
  const reportRes = await app.fetch(
    makeAuthRequest('https://relay.example/v1/compliance/report', { token: tenantA.apiToken }),
    env,
  );
  assert.equal(reportRes.status, 200);
  assert.equal(reportRes.headers.get('content-type'), 'application/json; charset=utf-8');
  assert.equal(reportRes.headers.get('x-content-type-options'), 'nosniff');
  assert.equal(reportRes.headers.get('x-frame-options'), 'DENY');
  assert.equal(reportRes.headers.get('cache-control'), 'no-store');

  const report = await reportRes.json();
  const ledgerA = await store.listLedger('ent_alpha');
  const expectedHead = ledgerA[ledgerA.length - 1].entryHash;

  assert.equal(report.schemaVersion, '1.0');
  assert.equal(report.generatedAt, new Date(currentMs).toISOString());
  assert.equal(report.tenantId, 'ent_alpha');
  assert.equal(report.plan, 'enterprise');
  assert.deepEqual(report.chain, {
    verified: true,
    entryCount: 7,
    genesisPrevHash: 'GENESIS',
    headEntryHash: expectedHead,
    firstTimestamp: ledgerA[0].ts,
    lastTimestamp: ledgerA[ledgerA.length - 1].ts,
    brokenAtSeq: null,
  });
  assert.deepEqual(report.summary, {
    eventCounts: {
      created: 4,
      approved: 1,
      denied: 1,
      consumed: 1,
    },
    ticketStatusCounts: {
      pending: 1,
      approved: 0,
      denied: 1,
      consumed: 1,
      expired: 1,
    },
    toolCounts: {
      prod_deploy: 2,
      billing_refund: 1,
      db_drop: 1,
    },
  });

  // Verify SHA-256 canonical body digest
  const { reportDigestSha256, ...reportBody } = report;
  assert.match(reportDigestSha256, /^[a-f0-9]{64}$/);
  assert.equal(reportDigestSha256, await sha256Hex(canonicalize(reportBody)));

  // Ensure Tenant B's tool never leaked into Tenant A's report
  assert.equal(JSON.stringify(report).includes('tenant_b_secret_tool'), false);

  // Tenant B's report only shows Tenant B's single ticket & entry
  const reportBRes = await app.fetch(
    makeAuthRequest('https://relay.example/v1/compliance/report', { token: tenantB.apiToken }),
    env,
  );
  assert.equal(reportBRes.status, 200);
  const reportB = await reportBRes.json();
  assert.equal(reportB.tenantId, 'team_beta');
  assert.equal(reportB.plan, 'team');
  assert.equal(reportB.chain.entryCount, 1);
  assert.deepEqual(reportB.summary.toolCounts, { tenant_b_secret_tool: 1 });
  assert.equal(JSON.stringify(reportB).includes('prod_deploy'), false);

  // 4. Fetch Tenant A Markdown compliance report
  const mdRes = await app.fetch(
    makeAuthRequest('https://relay.example/v1/compliance/report?format=markdown', {
      token: tenantA.apiToken,
    }),
    env,
  );
  assert.equal(mdRes.status, 200);
  assert.equal(mdRes.headers.get('content-type'), 'text/markdown; charset=utf-8');
  assert.equal(mdRes.headers.get('x-content-type-options'), 'nosniff');
  assert.equal(mdRes.headers.get('x-frame-options'), 'DENY');
  assert.equal(mdRes.headers.get('referrer-policy'), 'no-referrer');
  assert.equal(mdRes.headers.get('cache-control'), 'no-store');

  const mdText = await mdRes.text();
  assert.match(mdText, /# AgentGate Relay Compliance Report/);
  assert.match(mdText, /\| Chain Verified \| true \|/);
  assert.match(mdText, /\| Ledger Entries \| 7 \|/);
  assert.match(mdText, new RegExp(`\\| Head Entry Hash \\| ${expectedHead} \\|`));
  assert.match(mdText, new RegExp(`\\| Report Digest \\(SHA-256\\) \\| ${reportDigestSha256} \\|`));
  assert.match(mdText, /\| prod_deploy \| 2 \|/);
  assert.equal(mdText.includes(tenantA.apiToken), false);
  assert.equal(mdText.includes(syntheticApiKey), false);
  assert.equal(mdText.includes('tenant_b_secret_tool'), false);

  // 5. Tamper with Tenant A's ledger entry #2 and confirm verified: false + brokenAtSeq: 2
  const rawLedgerA = await store.backend.getLedger('ent_alpha');
  rawLedgerA[1].actor = 'tampered_actor@evil.example';
  await store.backend.putLedger('ent_alpha', rawLedgerA);

  const tamperedRes = await app.fetch(
    makeAuthRequest('https://relay.example/v1/compliance/report', { token: tenantA.apiToken }),
    env,
  );
  assert.equal(tamperedRes.status, 200);
  const tamperedReport = await tamperedRes.json();
  assert.equal(tamperedReport.chain.verified, false);
  assert.equal(tamperedReport.chain.headEntryHash, null);
  assert.equal(tamperedReport.chain.brokenAtSeq, 2);

  const tamperedMdRes = await app.fetch(
    makeAuthRequest('https://relay.example/v1/compliance/report?format=markdown', {
      token: tenantA.apiToken,
    }),
    env,
  );
  assert.equal(tamperedMdRes.status, 200);
  const tamperedMd = await tamperedMdRes.text();
  assert.match(tamperedMd, /\| Chain Verified \| false \|/);
  assert.match(tamperedMd, /\| Broken At Seq \| 2 \|/);
});

test('GET /v1/compliance/report defaults to self_host plan for static RELAY_API_TOKEN auth', async () => {
  const app = createRelayApp({ nowFn: () => 1_750_000_000_000 });
  const env = { RELAY_API_TOKEN: 'static-self-host-token' };

  const res = await app.fetch(
    makeAuthRequest('https://relay.example/v1/compliance/report', { token: 'static-self-host-token' }),
    env,
  );
  assert.equal(res.status, 200);
  const report = await res.json();
  assert.equal(report.tenantId, 'default');
  assert.equal(report.plan, 'self_host');
  assert.equal(report.chain.verified, true);
  assert.equal(report.chain.entryCount, 0);
});
