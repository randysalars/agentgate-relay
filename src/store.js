/**
 * Multi-tenant approval ticket store and tamper-evident SHA-256 hash-chained audit ledger.
 * Provides both MemoryApprovalStore and KvApprovalStore (Cloudflare KV).
 */

import {
  canonicalize,
  redactSecrets,
  redactValue,
  sha256Hex,
  timingSafeEqualStr,
  validateHttpsWebhookUrl,
} from './security.js';

const TENANT_ID_RE = /^[A-Za-z0-9._-]{1,64}$/;
const TICKET_ID_RE = /^apr_[a-f0-9]{32}$/;
const SHA256_HEX_RE = /^[a-f0-9]{64}$/;
const DEFAULT_TTL_MS = 300000;
const MIN_TTL_MS = 1000;
const MAX_TTL_MS = 86400000;
const DEFAULT_KV_TICKET_RETENTION_SEC = 86400; // keep decided/expired KV tickets 24h for audit lookup
const MAX_LEDGER_ENTRIES = 5000;

function currentMonthKey(nowMs) {
  return new Date(nowMs).toISOString().slice(0, 7); // YYYY-MM
}

function assertValidTenantId(tenantId) {
  if (typeof tenantId !== 'string' || !TENANT_ID_RE.test(tenantId)) {
    const err = new Error('Invalid tenantId');
    err.status = 400;
    throw err;
  }
}

function generateTicketId() {
  const bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);
  let hex = '';
  for (let i = 0; i < bytes.length; i += 1) {
    hex += bytes[i].toString(16).padStart(2, '0');
  }
  return `apr_${hex}`;
}

function normalizeTtlMs(ttlMs) {
  if (ttlMs === undefined || ttlMs === null) {
    return DEFAULT_TTL_MS;
  }
  const n = Number(ttlMs);
  if (!Number.isFinite(n) || n < MIN_TTL_MS || n > MAX_TTL_MS) {
    return DEFAULT_TTL_MS;
  }
  return Math.floor(n);
}

function isTicketExpired(ticket, nowMs) {
  const expMs = typeof ticket.expiresAtMs === 'number'
    ? ticket.expiresAtMs
    : Date.parse(ticket.expiresAt);
  return Number.isFinite(expMs) && nowMs > expMs;
}

function sanitizeTicketForRead(ticket, nowMs) {
  if (!ticket) return null;
  const copy = { ...ticket };
  if (copy.status === 'pending' && isTicketExpired(copy, nowMs)) {
    copy.status = 'expired';
  }
  return copy;
}

async function computeLedgerEntryHash(entryWithoutHash) {
  return sha256Hex(canonicalize(entryWithoutHash));
}

export class BaseApprovalStore {
  constructor(backend, { nowFn = () => Date.now() } = {}) {
    this.backend = backend;
    this.nowFn = nowFn;
  }

  async _appendLedger(tenantId, { event, ticketId, actor = null, note = null, fingerprint = null, toolName = null }) {
    const entries = await this.backend.getLedger(tenantId);
    if (entries.length >= MAX_LEDGER_ENTRIES) {
      const err = new Error(`Tenant audit ledger reached maximum capacity (${MAX_LEDGER_ENTRIES} entries); export and archive ledger`);
      err.status = 507;
      throw err;
    }
    const prevHash = entries.length > 0 ? entries[entries.length - 1].entryHash : 'GENESIS';
    const seq = entries.length + 1;
    const ts = new Date(this.nowFn()).toISOString();

    const body = {
      seq,
      ts,
      event,
      tenantId,
      ticketId,
      prevHash,
    };
    if (fingerprint !== null) body.fingerprint = fingerprint;
    if (toolName !== null) body.toolName = toolName;
    if (actor !== null) body.actor = redactSecrets(String(actor));
    if (note !== null && note !== '') body.note = redactSecrets(String(note));

    const entryHash = await computeLedgerEntryHash(body);
    const fullEntry = { ...body, entryHash };
    entries.push(fullEntry);
    await this.backend.putLedger(tenantId, entries);
    return fullEntry;
  }

  async createTicket(
    tenantId,
    {
      toolName,
      args = {},
      fingerprint: providedFingerprint = null,
      reason = '',
      matchedRules = [],
      ttlMs = DEFAULT_TTL_MS,
      callbackUrl = null,
    },
  ) {
    assertValidTenantId(tenantId);
    if (typeof toolName !== 'string' || toolName.trim().length === 0) {
      const err = new Error('toolName must be a non-empty string');
      err.status = 400;
      throw err;
    }

    const cleanToolName = toolName.trim();
    const rawArgs = args ?? {};
    let fingerprint;
    if (providedFingerprint !== null && providedFingerprint !== undefined && providedFingerprint !== '') {
      if (typeof providedFingerprint !== 'string' || !SHA256_HEX_RE.test(providedFingerprint)) {
        const err = new Error('Invalid fingerprint: expected 64-character lowercase SHA-256 hex');
        err.status = 400;
        throw err;
      }
      fingerprint = providedFingerprint;
    } else {
      fingerprint = await sha256Hex(canonicalize({ toolName: cleanToolName, args: rawArgs }));
    }

    let validatedCallbackUrl = null;
    if (callbackUrl !== null && callbackUrl !== undefined && callbackUrl !== '') {
      const check = validateHttpsWebhookUrl(callbackUrl);
      if (!check.ok) {
        const err = new Error(check.error);
        err.status = 400;
        throw err;
      }
      validatedCallbackUrl = check.url;
    }

    const nowMs = this.nowFn();
    const boundedTtl = normalizeTtlMs(ttlMs);
    const expiresAtMs = nowMs + boundedTtl;
    const redactedToolName = redactSecrets(cleanToolName);
    const redactedArgs = redactValue(rawArgs);
    const redactedReason = redactSecrets(typeof reason === 'string' ? reason : String(reason ?? ''));
    const redactedRules = Array.isArray(matchedRules)
      ? matchedRules.map((r) => {
          if (r && typeof r === 'object') {
            const label = r.ruleId || r.id || r.pattern || r.reason;
            return redactSecrets(typeof label === 'string' && label.trim() ? label : JSON.stringify(redactValue(r)));
          }
          return redactSecrets(String(r));
        })
      : [];

    const id = generateTicketId();
    const ticket = {
      id,
      tenantId,
      status: 'pending',
      toolName: redactedToolName,
      args: redactedArgs,
      reason: redactedReason,
      matchedRules: redactedRules,
      fingerprint,
      callbackUrl: validatedCallbackUrl,
      createdAt: new Date(nowMs).toISOString(),
      createdAtMs: nowMs,
      expiresAt: new Date(expiresAtMs).toISOString(),
      expiresAtMs,
      decidedAt: null,
      decidedBy: null,
      decisionNote: null,
      consumedAt: null,
    };

    await this.backend.putTicket(tenantId, ticket);
    await this._appendLedger(tenantId, {
      event: 'approval_requested',
      ticketId: id,
      fingerprint,
      toolName: redactedToolName,
    });

    return { ...ticket };
  }

  async getTicket(tenantId, id) {
    assertValidTenantId(tenantId);
    if (typeof id !== 'string' || !TICKET_ID_RE.test(id)) {
      return null;
    }
    const ticket = await this.backend.getTicket(tenantId, id);
    if (!ticket || ticket.tenantId !== tenantId) {
      return null;
    }
    return sanitizeTicketForRead(ticket, this.nowFn());
  }

  async listTickets(tenantId, { status } = {}) {
    assertValidTenantId(tenantId);
    const nowMs = this.nowFn();
    const rawTickets = await this.backend.listTickets(tenantId);
    const tickets = [];
    for (const ticket of rawTickets) {
      if (!ticket || ticket.tenantId !== tenantId) continue;
      const sanitized = sanitizeTicketForRead(ticket, nowMs);
      if (status && sanitized.status !== status) continue;
      tickets.push(sanitized);
    }
    tickets.sort((a, b) => (b.createdAtMs || 0) - (a.createdAtMs || 0));
    return tickets;
  }

  async _decideTicket(tenantId, id, targetStatus, { actor = 'operator', note = '' } = {}) {
    assertValidTenantId(tenantId);
    if (typeof id !== 'string' || !TICKET_ID_RE.test(id)) {
      return { ok: false, status: 404, error: 'Approval ticket not found' };
    }
    const ticket = await this.backend.getTicket(tenantId, id);
    if (!ticket || ticket.tenantId !== tenantId) {
      return { ok: false, status: 404, error: 'Approval ticket not found' };
    }

    const nowMs = this.nowFn();
    if (ticket.status !== 'pending') {
      return { ok: false, status: 409, error: `Approval ticket already ${ticket.status}` };
    }
    if (isTicketExpired(ticket, nowMs)) {
      return { ok: false, status: 409, error: 'Approval ticket expired' };
    }

    const cleanActor = redactSecrets(typeof actor === 'string' && actor.trim() ? actor.trim() : 'operator');
    const cleanNote = redactSecrets(typeof note === 'string' ? note : String(note ?? ''));

    const updated = {
      ...ticket,
      status: targetStatus,
      decidedAt: new Date(nowMs).toISOString(),
      decidedBy: cleanActor,
      decisionNote: cleanNote,
    };

    await this.backend.putTicket(tenantId, updated);
    await this._appendLedger(tenantId, {
      event: targetStatus === 'approved' ? 'approval_approved' : 'approval_denied',
      ticketId: id,
      actor: cleanActor,
      note: cleanNote,
      fingerprint: updated.fingerprint,
      toolName: updated.toolName,
    });

    return { ok: true, ticket: { ...updated } };
  }

  async approveTicket(tenantId, id, opts = {}) {
    return this._decideTicket(tenantId, id, 'approved', opts);
  }

  async denyTicket(tenantId, id, opts = {}) {
    return this._decideTicket(tenantId, id, 'denied', opts);
  }

  async consumeTicket(tenantId, id, { toolName, args = {}, fingerprint: providedFingerprint = null } = {}) {
    assertValidTenantId(tenantId);
    if (typeof id !== 'string' || !TICKET_ID_RE.test(id)) {
      return { ok: false, status: 404, error: 'Approval ticket not found' };
    }
    const ticket = await this.backend.getTicket(tenantId, id);
    if (!ticket || ticket.tenantId !== tenantId) {
      return { ok: false, status: 404, error: 'Approval ticket not found' };
    }

    const nowMs = this.nowFn();
    if (ticket.status === 'consumed' || ticket.consumedAt !== null) {
      return { ok: false, status: 409, error: 'Approval ticket already consumed' };
    }
    if (ticket.status !== 'approved') {
      return { ok: false, status: 409, error: `Approval ticket is ${ticket.status}` };
    }
    if (isTicketExpired(ticket, nowMs)) {
      return { ok: false, status: 409, error: 'Approval ticket expired' };
    }

    const cleanToolName = typeof toolName === 'string' ? toolName.trim() : '';
    let candidateFingerprint;
    if (providedFingerprint !== null && providedFingerprint !== undefined && providedFingerprint !== '') {
      if (typeof providedFingerprint !== 'string' || !SHA256_HEX_RE.test(providedFingerprint)) {
        return { ok: false, status: 400, error: 'Invalid fingerprint: expected 64-character lowercase SHA-256 hex' };
      }
      if (cleanToolName && ticket.toolName && cleanToolName !== ticket.toolName && redactSecrets(cleanToolName) !== ticket.toolName) {
        return { ok: false, status: 403, error: 'Tool call fingerprint mismatch' };
      }
      candidateFingerprint = providedFingerprint;
    } else {
      candidateFingerprint = await sha256Hex(
        canonicalize({ toolName: cleanToolName, args: args ?? {} }),
      );
    }
    const matches = await timingSafeEqualStr(candidateFingerprint, ticket.fingerprint);
    if (!matches) {
      return { ok: false, status: 403, error: 'Tool call fingerprint mismatch' };
    }

    const updated = {
      ...ticket,
      status: 'consumed',
      consumedAt: new Date(nowMs).toISOString(),
    };
    await this.backend.putTicket(tenantId, updated);
    await this._appendLedger(tenantId, {
      event: 'approval_consumed',
      ticketId: id,
      fingerprint: updated.fingerprint,
      toolName: updated.toolName,
    });

    return { ok: true, ticket: { ...updated } };
  }

  async listLedger(tenantId) {
    assertValidTenantId(tenantId);
    const entries = await this.backend.getLedger(tenantId);
    return entries.map((entry) => ({ ...entry }));
  }

  async verifyTenantLedger(tenantId) {
    assertValidTenantId(tenantId);
    const entries = await this.backend.getLedger(tenantId);
    let expectedPrevHash = 'GENESIS';

    for (let i = 0; i < entries.length; i += 1) {
      const entry = entries[i];
      if (!entry || typeof entry !== 'object') {
        return { verified: false, count: entries.length, headHash: null, error: `Malformed entry at index ${i}` };
      }
      if (entry.seq !== i + 1) {
        return { verified: false, count: entries.length, headHash: null, error: `Sequence mismatch at index ${i}` };
      }
      if (entry.tenantId !== tenantId) {
        return { verified: false, count: entries.length, headHash: null, error: `Tenant mismatch at seq ${entry.seq}` };
      }
      if (entry.prevHash !== expectedPrevHash) {
        return { verified: false, count: entries.length, headHash: null, error: `Broken prevHash chain at seq ${entry.seq}` };
      }
      const { entryHash, ...rest } = entry;
      const recomputed = await computeLedgerEntryHash(rest);
      const validHash = await timingSafeEqualStr(String(entryHash ?? ''), recomputed);
      if (!validHash) {
        return { verified: false, count: entries.length, headHash: null, error: `Hash mismatch at seq ${entry.seq}` };
      }
      expectedPrevHash = entryHash;
    }

    return {
      verified: true,
      count: entries.length,
      headHash: entries.length > 0 ? entries[entries.length - 1].entryHash : null,
    };
  }

  async registerTenant({
    tenantId,
    tokenHash,
    plan = 'team',
    monthlyLimit = 10000,
    status = 'active',
    stripeCustomerId = null,
    stripeSubscriptionId = null,
    slackWebhookUrl = null,
    slackTeamId = null,
    customerEmail = null,
  }) {
    assertValidTenantId(tenantId);
    if (typeof tokenHash !== 'string' || !SHA256_HEX_RE.test(tokenHash)) {
      const err = new Error('Invalid tokenHash');
      err.status = 400;
      throw err;
    }
    const nowIso = new Date(this.nowFn()).toISOString();
    const record = {
      tenantId,
      tokenHash,
      plan: String(plan || 'team'),
      monthlyLimit: Number.isFinite(Number(monthlyLimit)) && Number(monthlyLimit) > 0 ? Math.floor(Number(monthlyLimit)) : 10000,
      status: String(status || 'active'),
      stripeCustomerId: stripeCustomerId ? String(stripeCustomerId) : null,
      stripeSubscriptionId: stripeSubscriptionId ? String(stripeSubscriptionId) : null,
      slackWebhookUrl: slackWebhookUrl ? String(slackWebhookUrl) : null,
      slackTeamId: slackTeamId ? String(slackTeamId) : null,
      customerEmail: customerEmail ? redactSecrets(String(customerEmail)) : null,
      createdAt: nowIso,
      updatedAt: nowIso,
    };
    await this.backend.putTenant(record);
    return { ...record };
  }

  async getTenant(tenantId) {
    assertValidTenantId(tenantId);
    return this.backend.getTenant(tenantId);
  }

  async getTenantByTokenHash(tokenHash) {
    if (typeof tokenHash !== 'string' || !SHA256_HEX_RE.test(tokenHash)) {
      return null;
    }
    return this.backend.getTenantByTokenHash(tokenHash);
  }

  async getTenantBySubscriptionId(subscriptionId) {
    if (typeof subscriptionId !== 'string' || subscriptionId.trim().length === 0) {
      return null;
    }
    return this.backend.getTenantBySubscriptionId(subscriptionId.trim());
  }

  async updateTenantStatus(tenantId, { status, plan, monthlyLimit } = {}) {
    assertValidTenantId(tenantId);
    const existing = await this.backend.getTenant(tenantId);
    if (!existing) return null;
    const updated = {
      ...existing,
      ...(status ? { status: String(status) } : {}),
      ...(plan ? { plan: String(plan) } : {}),
      ...(Number.isFinite(Number(monthlyLimit)) && Number(monthlyLimit) > 0
        ? { monthlyLimit: Math.floor(Number(monthlyLimit)) }
        : {}),
      updatedAt: new Date(this.nowFn()).toISOString(),
    };
    await this.backend.putTenant(updated);
    return { ...updated };
  }

  async updateTenantConfig(tenantId, { slackWebhookUrl, slackTeamId } = {}) {
    assertValidTenantId(tenantId);
    const existing = await this.backend.getTenant(tenantId);
    if (!existing) return null;
    const updated = {
      ...existing,
      ...(slackWebhookUrl !== undefined ? { slackWebhookUrl } : {}),
      ...(slackTeamId !== undefined ? { slackTeamId } : {}),
      updatedAt: new Date(this.nowFn()).toISOString(),
    };
    await this.backend.putTenant(updated);
    return { ...updated };
  }

  async rotateTenantToken(tenantId, newTokenHash) {
    assertValidTenantId(tenantId);
    if (typeof newTokenHash !== 'string' || !SHA256_HEX_RE.test(newTokenHash)) {
      const err = new Error('Invalid tokenHash');
      err.status = 400;
      throw err;
    }
    const existing = await this.backend.getTenant(tenantId);
    if (!existing) return null;
    const updated = {
      ...existing,
      tokenHash: newTokenHash,
      updatedAt: new Date(this.nowFn()).toISOString(),
    };
    await this.backend.putTenant(updated);
    return { ...updated };
  }

  async storePendingClaim({ sessionId, tenantId, apiToken, plan, monthlyLimit, customerEmail, ttlMs = 86400000 }) {
    if (typeof sessionId !== 'string' || sessionId.trim().length < 8) {
      return null;
    }
    const nowMs = this.nowFn();
    const claim = {
      sessionId: sessionId.trim(),
      tenantId,
      apiToken,
      plan,
      monthlyLimit,
      customerEmail: customerEmail ? String(customerEmail).trim().toLowerCase() : null,
      createdAt: new Date(nowMs).toISOString(),
      expiresAtMs: nowMs + ttlMs,
      claimedAt: null,
    };
    await this.backend.putClaim(claim);
    return { sessionId: claim.sessionId, expiresAt: new Date(claim.expiresAtMs).toISOString() };
  }

  async redeemPendingClaim({ sessionId, email }) {
    if (typeof sessionId !== 'string' || sessionId.trim().length < 8) {
      return { ok: false, status: 400, error: 'Invalid sessionId' };
    }
    const claim = await this.backend.getClaim(sessionId.trim());
    if (!claim) {
      return { ok: false, status: 404, error: 'Onboarding claim not found' };
    }
    if (claim.claimedAt || !claim.apiToken) {
      return { ok: false, status: 410, error: 'Onboarding token has already been claimed' };
    }
    const nowMs = this.nowFn();
    if (Number.isFinite(claim.expiresAtMs) && nowMs > claim.expiresAtMs) {
      await this.backend.putClaim({ ...claim, apiToken: null, claimedAt: 'expired' });
      return { ok: false, status: 410, error: 'Onboarding claim expired' };
    }
    if (claim.customerEmail) {
      const presentedEmail = typeof email === 'string' ? email.trim().toLowerCase() : '';
      const emailOk = await timingSafeEqualStr(presentedEmail, claim.customerEmail);
      if (!emailOk) {
        return { ok: false, status: 403, error: 'Email does not match checkout session' };
      }
    }

    const tokenToReturn = claim.apiToken;
    await this.backend.putClaim({
      ...claim,
      apiToken: null,
      claimedAt: new Date(nowMs).toISOString(),
    });

    return {
      ok: true,
      tenantId: claim.tenantId,
      apiToken: tokenToReturn,
      plan: claim.plan,
      monthlyLimit: claim.monthlyLimit,
    };
  }

  async claimBillingEvent(eventId) {
    if (typeof eventId !== 'string' || eventId.trim().length === 0) {
      return false;
    }
    return this.backend.claimBillingEvent(eventId.trim());
  }

  async getMonthlyUsage(tenantId, monthKey = currentMonthKey(this.nowFn())) {
    assertValidTenantId(tenantId);
    const count = await this.backend.getUsage(tenantId, monthKey);
    return { month: monthKey, ticketsUsed: count };
  }

  async consumeMonthlyQuota(tenantId, monthlyLimit) {
    assertValidTenantId(tenantId);
    const monthKey = currentMonthKey(this.nowFn());
    const current = await this.backend.getUsage(tenantId, monthKey);
    if (Number.isFinite(monthlyLimit) && monthlyLimit > 0 && current >= monthlyLimit) {
      return { ok: false, month: monthKey, ticketsUsed: current, monthlyLimit };
    }
    const next = current + 1;
    await this.backend.putUsage(tenantId, monthKey, next);
    return { ok: true, month: monthKey, ticketsUsed: next, monthlyLimit: monthlyLimit ?? null };
  }

  // Ergonomic aliases
  get(tenantId, id) {
    return this.getTicket(tenantId, id);
  }

  list(tenantId, opts) {
    return this.listTickets(tenantId, opts);
  }

  approve(tenantId, id, opts) {
    return this.approveTicket(tenantId, id, opts);
  }

  deny(tenantId, id, opts) {
    return this.denyTicket(tenantId, id, opts);
  }

  consume(tenantId, id, opts) {
    return this.consumeTicket(tenantId, id, opts);
  }
}

class MemoryBackend {
  constructor() {
    this.ticketsByTenant = new Map();
    this.ledgerByTenant = new Map();
    this.tenants = new Map();
    this.tenantByTokenHash = new Map();
    this.tenantBySubscriptionId = new Map();
    this.billingEvents = new Set();
    this.claims = new Map();
    this.usageByTenantMonth = new Map();
  }

  _tenantTicketMap(tenantId) {
    let map = this.ticketsByTenant.get(tenantId);
    if (!map) {
      map = new Map();
      this.ticketsByTenant.set(tenantId, map);
    }
    return map;
  }

  async getTicket(tenantId, id) {
    const map = this.ticketsByTenant.get(tenantId);
    const ticket = map ? map.get(id) : null;
    return ticket ? { ...ticket } : null;
  }

  async putTicket(tenantId, ticket) {
    this._tenantTicketMap(tenantId).set(ticket.id, { ...ticket });
  }

  async listTickets(tenantId) {
    const map = this.ticketsByTenant.get(tenantId);
    if (!map) return [];
    return Array.from(map.values()).map((t) => ({ ...t }));
  }

  async getLedger(tenantId) {
    const list = this.ledgerByTenant.get(tenantId);
    return list ? list.map((e) => ({ ...e })) : [];
  }

  async putLedger(tenantId, entries) {
    this.ledgerByTenant.set(
      tenantId,
      entries.map((e) => ({ ...e })),
    );
  }

  async putTenant(record) {
    const prev = this.tenants.get(record.tenantId);
    if (prev && prev.tokenHash && prev.tokenHash !== record.tokenHash) {
      this.tenantByTokenHash.delete(prev.tokenHash);
    }
    this.tenants.set(record.tenantId, { ...record });
    this.tenantByTokenHash.set(record.tokenHash, record.tenantId);
    if (record.stripeSubscriptionId) {
      this.tenantBySubscriptionId.set(record.stripeSubscriptionId, record.tenantId);
    }
  }

  async getTenant(tenantId) {
    const t = this.tenants.get(tenantId);
    return t ? { ...t } : null;
  }

  async getTenantByTokenHash(tokenHash) {
    const tenantId = this.tenantByTokenHash.get(tokenHash);
    return tenantId ? this.getTenant(tenantId) : null;
  }

  async getTenantBySubscriptionId(subId) {
    const tenantId = this.tenantBySubscriptionId.get(subId);
    return tenantId ? this.getTenant(tenantId) : null;
  }

  async claimBillingEvent(eventId) {
    if (this.billingEvents.has(eventId)) return false;
    this.billingEvents.add(eventId);
    return true;
  }

  async putClaim(claim) {
    this.claims.set(claim.sessionId, { ...claim });
  }

  async getClaim(sessionId) {
    const c = this.claims.get(sessionId);
    return c ? { ...c } : null;
  }

  async getUsage(tenantId, monthKey) {
    return this.usageByTenantMonth.get(`${tenantId}:${monthKey}`) || 0;
  }

  async putUsage(tenantId, monthKey, count) {
    this.usageByTenantMonth.set(`${tenantId}:${monthKey}`, count);
  }
}

class KvBackend {
  constructor(kv) {
    if (!kv || typeof kv.get !== 'function' || typeof kv.put !== 'function' || typeof kv.list !== 'function') {
      throw new Error('KvApprovalStore requires a Cloudflare KV binding with get, put, and list methods');
    }
    this.kv = kv;
  }

  _ticketKey(tenantId, id) {
    return `tenant:${tenantId}:ticket:${id}`;
  }

  _ticketPrefix(tenantId) {
    return `tenant:${tenantId}:ticket:`;
  }

  _ledgerKey(tenantId) {
    return `tenant:${tenantId}:ledger`;
  }

  async _readJson(key) {
    const raw = await this.kv.get(key);
    if (raw === null || raw === undefined) {
      return null;
    }
    if (typeof raw === 'string') {
      return JSON.parse(raw);
    }
    return raw;
  }

  async getTicket(tenantId, id) {
    return this._readJson(this._ticketKey(tenantId, id));
  }

  async putTicket(tenantId, ticket) {
    const ttlSec = Math.max(
      DEFAULT_KV_TICKET_RETENTION_SEC,
      Math.ceil(((ticket.expiresAtMs || Date.now()) - Date.now()) / 1000) + DEFAULT_KV_TICKET_RETENTION_SEC,
    );
    await this.kv.put(this._ticketKey(tenantId, ticket.id), JSON.stringify(ticket), {
      expirationTtl: ttlSec,
    });
  }

  async listTickets(tenantId) {
    const prefix = this._ticketPrefix(tenantId);
    const tickets = [];
    let cursor;
    const BATCH_SIZE = 16;

    do {
      const page = await this.kv.list(cursor ? { prefix, cursor } : { prefix });
      const keys = Array.isArray(page?.keys) ? page.keys : [];
      const keyNames = [];
      for (const entry of keys) {
        const keyName = typeof entry === 'string' ? entry : entry?.name;
        if (keyName && keyName.startsWith(prefix)) {
          keyNames.push(keyName);
        }
      }
      for (let i = 0; i < keyNames.length; i += BATCH_SIZE) {
        const batch = keyNames.slice(i, i + BATCH_SIZE);
        const batchTickets = await Promise.all(batch.map((keyName) => this._readJson(keyName)));
        for (const ticket of batchTickets) {
          if (ticket) tickets.push(ticket);
        }
      }
      cursor = page && page.list_complete === false ? page.cursor : undefined;
    } while (cursor);

    return tickets;
  }

  async getLedger(tenantId) {
    const data = await this._readJson(this._ledgerKey(tenantId));
    return Array.isArray(data) ? data : [];
  }

  async putLedger(tenantId, entries) {
    await this.kv.put(this._ledgerKey(tenantId), JSON.stringify(entries));
  }

  async putTenant(record) {
    await this.kv.put(`registry:tenant:${record.tenantId}`, JSON.stringify(record));
    await this.kv.put(`registry:token:${record.tokenHash}`, record.tenantId);
    if (record.stripeSubscriptionId) {
      await this.kv.put(`registry:sub:${record.stripeSubscriptionId}`, record.tenantId);
    }
  }

  async getTenant(tenantId) {
    return this._readJson(`registry:tenant:${tenantId}`);
  }

  async getTenantByTokenHash(tokenHash) {
    const tenantId = await this.kv.get(`registry:token:${tokenHash}`);
    if (!tenantId || typeof tenantId !== 'string') return null;
    return this.getTenant(tenantId);
  }

  async getTenantBySubscriptionId(subId) {
    const tenantId = await this.kv.get(`registry:sub:${subId}`);
    if (!tenantId || typeof tenantId !== 'string') return null;
    return this.getTenant(tenantId);
  }

  async claimBillingEvent(eventId) {
    const key = `billing:event:${eventId}`;
    const existing = await this.kv.get(key);
    if (existing !== null && existing !== undefined) return false;
    await this.kv.put(key, '1', { expirationTtl: 60 * 60 * 24 * 30 });
    return true;
  }

  async putClaim(claim) {
    await this.kv.put(`billing:claim:${claim.sessionId}`, JSON.stringify(claim), {
      expirationTtl: 60 * 60 * 24 * 7,
    });
  }

  async getClaim(sessionId) {
    return this._readJson(`billing:claim:${claim.sessionId}`);
  }

  async getUsage(tenantId, monthKey) {
    const raw = await this.kv.get(`usage:${tenantId}:${monthKey}`);
    const n = Number(raw);
    return Number.isFinite(n) && n >= 0 ? Math.floor(n) : 0;
  }

  async putUsage(tenantId, monthKey, count) {
    await this.kv.put(`usage:${tenantId}:${monthKey}`, String(count), {
      expirationTtl: 60 * 60 * 24 * 62,
    });
  }
}

/**
 * In-memory multi-tenant approval store for local runs and unit tests.
 */
export class MemoryApprovalStore extends BaseApprovalStore {
  constructor(opts = {}) {
    super(new MemoryBackend(), opts);
  }
}

/**
 * Cloudflare KV-backed multi-tenant approval store.
 */
export class KvApprovalStore extends BaseApprovalStore {
  constructor(kv, opts = {}) {
    super(new KvBackend(kv), opts);
  }
}
