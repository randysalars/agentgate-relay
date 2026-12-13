/**
 * Strongly consistent per-tenant Cloudflare Durable Object approval & ledger store.
 * Eliminates KV eventual-consistency TOCTOU replay races and concurrent ledger lost updates.
 */

import { BaseApprovalStore } from './store.js';

class DurableObjectStorageBackend {
  constructor(storage) {
    this.storage = storage;
  }

  _ticketKey(tenantId, id) {
    return `ticket:${tenantId}:${id}`;
  }

  _ticketPrefix(tenantId) {
    return `ticket:${tenantId}:`;
  }

  _ledgerKey(tenantId) {
    return `ledger:${tenantId}`;
  }

  async getTicket(tenantId, id) {
    const val = await this.storage.get(this._ticketKey(tenantId, id));
    return val ? { ...val } : null;
  }

  async putTicket(tenantId, ticket) {
    await this.storage.put(this._ticketKey(tenantId, ticket.id), { ...ticket });
  }

  async listTickets(tenantId) {
    const prefix = this._ticketPrefix(tenantId);
    const map = await this.storage.list({ prefix });
    const out = [];
    if (map && typeof map.values === 'function') {
      for (const val of map.values()) {
        if (val) out.push({ ...val });
      }
    }
    return out;
  }

  async getLedger(tenantId) {
    const val = await this.storage.get(this._ledgerKey(tenantId));
    return Array.isArray(val) ? val.map((e) => ({ ...e })) : [];
  }

  async putLedger(tenantId, entries) {
    await this.storage.put(
      this._ledgerKey(tenantId),
      entries.map((e) => ({ ...e })),
    );
  }

  async putTenant(record) {
    const prev = await this.storage.get(`registry:tenant:${record.tenantId}`);
    await this.storage.put(`registry:tenant:${record.tenantId}`, { ...record });
    await this.storage.put(`registry:token:${record.tokenHash}`, record.tenantId);
    if (prev && prev.tokenHash && prev.tokenHash !== record.tokenHash && typeof this.storage.delete === 'function') {
      await this.storage.delete(`registry:token:${prev.tokenHash}`);
    }
    if (record.stripeSubscriptionId) {
      await this.storage.put(`registry:sub:${record.stripeSubscriptionId}`, record.tenantId);
    }
  }

  async getTenant(tenantId) {
    const val = await this.storage.get(`registry:tenant:${tenantId}`);
    return val ? { ...val } : null;
  }

  async getTenantByTokenHash(tokenHash) {
    const tenantId = await this.storage.get(`registry:token:${tokenHash}`);
    if (!tenantId || typeof tenantId !== 'string') return null;
    return this.getTenant(tenantId);
  }

  async getTenantBySubscriptionId(subId) {
    const tenantId = await this.storage.get(`registry:sub:${subId}`);
    if (!tenantId || typeof tenantId !== 'string') return null;
    return this.getTenant(tenantId);
  }

  async claimBillingEvent(eventId) {
    const key = `billing:event:${eventId}`;
    const existing = await this.storage.get(key);
    if (existing) return false;
    await this.storage.put(key, true);
    return true;
  }

  async putClaim(claim) {
    await this.storage.put(`billing:claim:${claim.sessionId}`, { ...claim });
  }

  async getClaim(sessionId) {
    const val = await this.storage.get(`billing:claim:${sessionId}`);
    return val ? { ...val } : null;
  }

  async getUsage(tenantId, monthKey) {
    const val = await this.storage.get(`usage:${tenantId}:${monthKey}`);
    const n = Number(val);
    return Number.isFinite(n) && n >= 0 ? Math.floor(n) : 0;
  }

  async putUsage(tenantId, monthKey, count) {
    await this.storage.put(`usage:${tenantId}:${monthKey}`, count);
  }
}

/**
 * Cloudflare Durable Object class (bind as APPROVALS_DO in wrangler.jsonc for strong consistency).
 */
export class TenantApprovalDurableObject {
  constructor(state, env = {}) {
    this.state = state;
    this.env = env;
    this.store = new BaseApprovalStore(new DurableObjectStorageBackend(state.storage));
    this._serialChain = Promise.resolve();
  }

  _ensureStore() {
    if (!this.store) {
      this.store = new BaseApprovalStore(new DurableObjectStorageBackend(this.state.storage));
    }
    return this.store;
  }

  async _runSerialized(fn) {
    const run = async () => {
      if (this.state?.storage && typeof this.state.storage.transaction === 'function') {
        return this.state.storage.transaction(async (txn) => {
          const txStore = new BaseApprovalStore(new DurableObjectStorageBackend(txn));
          return fn(txStore);
        });
      }
      return fn(this._ensureStore());
    };
    const next = this._serialChain.then(run, run);
    this._serialChain = next.catch(() => {});
    return next;
  }

  async fetch(request) {
    try {
      const url = new URL(request.url);
      const body = request.method === 'POST' ? await request.json() : {};
      const tenantId = body.tenantId || url.searchParams.get('tenantId') || '';

      switch (url.pathname) {
        case '/create': {
          const ticket = await this._runSerialized((s) => s.createTicket(tenantId, body.params || {}));
          return Response.json({ ticket }, { status: 201 });
        }
        case '/get': {
          const ticket = await this._ensureStore().getTicket(tenantId, body.id);
          return Response.json({ ticket }, { status: 200 });
        }
        case '/list': {
          const tickets = await this._ensureStore().listTickets(tenantId, body.opts || {});
          return Response.json({ tickets }, { status: 200 });
        }
        case '/approve': {
          const result = await this._runSerialized((s) => s.approveTicket(tenantId, body.id, body.opts || {}));
          return Response.json(result, { status: 200 });
        }
        case '/deny': {
          const result = await this._runSerialized((s) => s.denyTicket(tenantId, body.id, body.opts || {}));
          return Response.json(result, { status: 200 });
        }
        case '/consume': {
          const result = await this._runSerialized((s) => s.consumeTicket(tenantId, body.id, body.opts || {}));
          return Response.json(result, { status: 200 });
        }
        case '/ledger': {
          const entries = await this._ensureStore().listLedger(tenantId);
          return Response.json({ entries }, { status: 200 });
        }
        case '/verify-ledger': {
          const verification = await this._ensureStore().verifyTenantLedger(tenantId);
          return Response.json(verification, { status: 200 });
        }
        case '/register-tenant': {
          const record = await this._runSerialized((s) => s.registerTenant(body.record || {}));
          return Response.json({ record }, { status: 201 });
        }
        case '/get-tenant': {
          const record = await this._ensureStore().getTenant(tenantId);
          return Response.json({ record }, { status: 200 });
        }
        case '/get-tenant-by-token': {
          const record = await this._ensureStore().getTenantByTokenHash(body.tokenHash);
          return Response.json({ record }, { status: 200 });
        }
        case '/get-tenant-by-sub': {
          const record = await this._ensureStore().getTenantBySubscriptionId(body.subscriptionId);
          return Response.json({ record }, { status: 200 });
        }
        case '/update-tenant-status': {
          const record = await this._runSerialized((s) => s.updateTenantStatus(tenantId, body.updates || {}));
          return Response.json({ record }, { status: 200 });
        }
        case '/update-tenant-config': {
          const record = await this._runSerialized((s) => s.updateTenantConfig(tenantId, body.updates || {}));
          return Response.json({ record }, { status: 200 });
        }
        case '/rotate-tenant-token': {
          const record = await this._runSerialized((s) => s.rotateTenantToken(tenantId, body.newTokenHash));
          return Response.json({ record }, { status: 200 });
        }
        case '/store-claim': {
          const claim = await this._runSerialized((s) => s.storePendingClaim(body.claim || {}));
          return Response.json({ claim }, { status: 201 });
        }
        case '/redeem-claim': {
          const result = await this._runSerialized((s) => s.redeemPendingClaim(body.params || {}));
          return Response.json(result, { status: 200 });
        }
        case '/claim-billing-event': {
          const claimed = await this._runSerialized((s) => s.claimBillingEvent(body.eventId));
          return Response.json({ claimed }, { status: 200 });
        }
        case '/get-usage': {
          const usage = await this._ensureStore().getMonthlyUsage(tenantId, body.monthKey);
          return Response.json(usage, { status: 200 });
        }
        case '/consume-quota': {
          const quota = await this._runSerialized((s) => s.consumeMonthlyQuota(tenantId, body.monthlyLimit));
          return Response.json(quota, { status: 200 });
        }
        default:
          return Response.json({ error: 'Not found' }, { status: 404 });
      }
    } catch (err) {
      const status = typeof err?.status === 'number' ? err.status : 500;
      const message = status >= 500 ? 'Internal durable store error' : err.message;
      return Response.json({ error: message }, { status });
    }
  }
}

/**
 * Store adapter backed by a Cloudflare DurableObjectNamespace (one DO instance per tenantId).
 */
export class DurableObjectApprovalStore {
  constructor(namespace) {
    if (!namespace || typeof namespace.idFromName !== 'function' || typeof namespace.get !== 'function') {
      throw new Error('DurableObjectApprovalStore requires a DurableObjectNamespace binding');
    }
    this.namespace = namespace;
  }

  async _callNamed(objectName, path, payload) {
    const id = this.namespace.idFromName(objectName);
    const stub = this.namespace.get(id);
    const res = await stub.fetch(`https://do.internal${path}`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(payload),
    });
    const data = await res.json();
    if (!res.ok) {
      const err = new Error(data?.error || 'Durable object error');
      err.status = res.status;
      throw err;
    }
    return data;
  }

  async _call(tenantId, path, payload) {
    return this._callNamed(`tenant:${tenantId}`, path, { tenantId, ...payload });
  }

  async createTicket(tenantId, params) {
    const { ticket } = await this._call(tenantId, '/create', { params });
    return ticket;
  }

  async getTicket(tenantId, id) {
    const { ticket } = await this._call(tenantId, '/get', { id });
    return ticket;
  }

  async listTickets(tenantId, opts = {}) {
    const { tickets } = await this._call(tenantId, '/list', { opts });
    return tickets;
  }

  async approveTicket(tenantId, id, opts = {}) {
    return this._call(tenantId, '/approve', { id, opts });
  }

  async denyTicket(tenantId, id, opts = {}) {
    return this._call(tenantId, '/deny', { id, opts });
  }

  async consumeTicket(tenantId, id, opts = {}) {
    return this._call(tenantId, '/consume', { id, opts });
  }

  async listLedger(tenantId) {
    const { entries } = await this._call(tenantId, '/ledger', {});
    return entries;
  }

  async verifyTenantLedger(tenantId) {
    return this._call(tenantId, '/verify-ledger', {});
  }

  async registerTenant(record) {
    const { record: saved } = await this._callNamed('__registry__', '/register-tenant', { record });
    return saved;
  }

  async getTenant(tenantId) {
    const { record } = await this._callNamed('__registry__', '/get-tenant', { tenantId });
    return record;
  }

  async getTenantByTokenHash(tokenHash) {
    const { record } = await this._callNamed('__registry__', '/get-tenant-by-token', { tokenHash });
    return record;
  }

  async getTenantBySubscriptionId(subscriptionId) {
    const { record } = await this._callNamed('__registry__', '/get-tenant-by-sub', { subscriptionId });
    return record;
  }

  async updateTenantStatus(tenantId, updates = {}) {
    const { record } = await this._callNamed('__registry__', '/update-tenant-status', { tenantId, updates });
    return record;
  }

  async updateTenantConfig(tenantId, updates = {}) {
    const { record } = await this._callNamed('__registry__', '/update-tenant-config', { tenantId, updates });
    return record;
  }

  async rotateTenantToken(tenantId, newTokenHash) {
    const { record } = await this._callNamed('__registry__', '/rotate-tenant-token', { tenantId, newTokenHash });
    return record;
  }

  async storePendingClaim(claim) {
    const { claim: saved } = await this._callNamed('__registry__', '/store-claim', { claim });
    return saved;
  }

  async redeemPendingClaim(params) {
    return this._callNamed('__registry__', '/redeem-claim', { params });
  }

  async claimBillingEvent(eventId) {
    const { claimed } = await this._callNamed('__registry__', '/claim-billing-event', { eventId });
    return claimed;
  }

  async getMonthlyUsage(tenantId, monthKey) {
    return this._call(tenantId, '/get-usage', { monthKey });
  }

  async consumeMonthlyQuota(tenantId, monthlyLimit) {
    return this._call(tenantId, '/consume-quota', { monthlyLimit });
  }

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
