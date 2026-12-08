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

    do {
      const page = await this.kv.list(cursor ? { prefix, cursor } : { prefix });
      const keys = Array.isArray(page?.keys) ? page.keys : [];
      for (const entry of keys) {
        const keyName = typeof entry === 'string' ? entry : entry?.name;
        if (!keyName || !keyName.startsWith(prefix)) continue;
        const ticket = await this._readJson(keyName);
        if (ticket) tickets.push(ticket);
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
