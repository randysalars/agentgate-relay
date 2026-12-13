/**
 * Security primitives for agentgate-relay.
 * Uses pure Web Standards APIs (Cloudflare Workers + Node.js >=20).
 */

export const MAX_BODY_BYTES = 131072; // 128 KiB
export const SLACK_MAX_SKEW_SEC = 300; // 5 minutes

const encoder = new TextEncoder();
const decoder = new TextDecoder('utf-8', { fatal: false });

export const TENANT_ID_RE = /^[A-Za-z0-9._-]{1,64}$/;
export const TICKET_ID_RE = /^apr_[a-f0-9]{32}$/;

const SENSITIVE_KEY_DELIMITED_RE =
  /(?:^|[_-])(?:token|secret|password|passwd|pwd|api[_-]?key|access[_-]?key|private[_-]?key|signing[_-]?secret|authorization|credential|credentials|cookie|session[_-]?id|bearer)$/i;

const SENSITIVE_KEY_CAMEL_RE =
  /^(?:apiKey|accessKey|privateKey|signingSecret|sessionId)$|(?:[a-z0-9](?:Token|Secret|Password|Passwd|ApiKey|AccessKey|PrivateKey|SigningSecret|Credential|Credentials|SessionId))$/;

function isSensitiveKey(key) {
  return SENSITIVE_KEY_DELIMITED_RE.test(key) || SENSITIVE_KEY_CAMEL_RE.test(key);
}

const ENV_PLACEHOLDER_RE = /^\$\{[A-Za-z_][A-Za-z0-9_]*\}$/;

// Constructed dynamically so no literal PEM header appears in source.
const PEM_BLOCK_RE = new RegExp(
  '-{5}BEGIN [A-Z0-9 ]*PRIVATE KEY-{5}[\\s\\S]*?-{5}END [A-Z0-9 ]*PRIVATE KEY-{5}',
  'g',
);

const URI_CREDS_RE =
  /\b([a-z][a-z0-9+.-]*:\/\/)([^/\s:@]+:[^/\s@]+)@([^\s/]+)/gi;

const AUTH_SCHEME_RE = /\b(Bearer|Basic)\s+(?!\$\{[A-Za-z_][A-Za-z0-9_]*\})([A-Za-z0-9._~+/=-]{6,})/gi;

const TOKEN_VALUE_PATTERNS = [
  /\bsk-(?:ant-|proj-|live-|test-)?[A-Za-z0-9_-]{16,}\b/g,
  /\brk_(?:live|test)_[A-Za-z0-9]{16,}\b/g,
  /\bgh[pousr]_[A-Za-z0-9]{20,}\b/g,
  /\bgithub_pat_[A-Za-z0-9_]{20,}\b/g,
  /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g,
  /\bAKIA[0-9A-Z]{16}\b/g,
  /\bAIza[0-9A-Za-z_-]{20,}\b/g,
  /\bglpat-[A-Za-z0-9_-]{16,}\b/g,
  /\bnpm_[A-Za-z0-9]{20,}\b/g,
  /\bwhsec_[A-Za-z0-9]{16,}\b/g,
  /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g,
];

const INLINE_KV_SECRET_RE =
  /\b([A-Za-z_][A-Za-z0-9_]*(?:token|secret|password|passwd|pwd|api_?key|access_?key|private_?key|signing_?secret))\s*([:=])\s*(?!\$\{[A-Za-z_][A-Za-z0-9_]*\})(["']?)([^\s"',;}{]+)\3/gi;

function toBytes(input) {
  if (input instanceof Uint8Array) {
    return input;
  }
  if (input instanceof ArrayBuffer) {
    return new Uint8Array(input);
  }
  return encoder.encode(String(input ?? ''));
}

function bytesToHex(buffer) {
  const bytes = buffer instanceof Uint8Array ? buffer : new Uint8Array(buffer);
  let hex = '';
  for (let i = 0; i < bytes.length; i += 1) {
    hex += bytes[i].toString(16).padStart(2, '0');
  }
  return hex;
}

/**
 * Compute lowercase SHA-256 hex digest using Web Crypto.
 */
export async function sha256Hex(input) {
  const digest = await crypto.subtle.digest('SHA-256', toBytes(input));
  return bytesToHex(digest);
}

/**
 * Compute lowercase HMAC-SHA256 hex digest using Web Crypto.
 */
export async function hmacSha256Hex(secret, message) {
  const key = await crypto.subtle.importKey(
    'raw',
    toBytes(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  const signature = await crypto.subtle.sign('HMAC', key, toBytes(message));
  return bytesToHex(signature);
}

/**
 * Constant-time string comparison over SHA-256 digests so length differences never short-circuit.
 */
export async function timingSafeEqualStr(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') {
    return false;
  }
  const [digestA, digestB] = await Promise.all([
    crypto.subtle.digest('SHA-256', encoder.encode(a)),
    crypto.subtle.digest('SHA-256', encoder.encode(b)),
  ]);
  const bytesA = new Uint8Array(digestA);
  const bytesB = new Uint8Array(digestB);
  let diff = a.length ^ b.length;
  for (let i = 0; i < bytesA.length; i += 1) {
    diff |= bytesA[i] ^ bytesB[i];
  }
  return diff === 0;
}

let cachedTenantTokensRaw = null;
let cachedTenantTokensResult = null;

/**
 * Parse single-tenant or multi-tenant relay API tokens from environment bindings.
 */
export function parseTenantTokens(env) {
  if (!env || typeof env !== 'object') {
    return { ok: false, tenants: new Map() };
  }

  if (env.RELAY_TENANT_TOKENS !== undefined && env.RELAY_TENANT_TOKENS !== null && env.RELAY_TENANT_TOKENS !== '') {
    const isRawString = typeof env.RELAY_TENANT_TOKENS === 'string';
    if (isRawString && env.RELAY_TENANT_TOKENS === cachedTenantTokensRaw && cachedTenantTokensResult) {
      return cachedTenantTokensResult;
    }

    const tenants = new Map();
    let rawMap = env.RELAY_TENANT_TOKENS;
    if (isRawString) {
      try {
        rawMap = JSON.parse(rawMap);
      } catch {
        const res = { ok: false, tenants };
        cachedTenantTokensRaw = env.RELAY_TENANT_TOKENS;
        cachedTenantTokensResult = res;
        return res;
      }
    }
    if (!rawMap || typeof rawMap !== 'object' || Array.isArray(rawMap)) {
      const res = { ok: false, tenants };
      if (isRawString) {
        cachedTenantTokensRaw = env.RELAY_TENANT_TOKENS;
        cachedTenantTokensResult = res;
      }
      return res;
    }
    const seenTokens = new Set();
    for (const [tenantId, token] of Object.entries(rawMap)) {
      if (
        typeof tenantId === 'string' &&
        /^[A-Za-z0-9._-]{1,64}$/.test(tenantId) &&
        typeof token === 'string' &&
        token.trim().length > 0
      ) {
        const cleanToken = token.trim();
        if (seenTokens.has(cleanToken)) {
          // Reject ambiguous multi-tenant configs where two tenants share a Bearer token
          const res = { ok: false, tenants: new Map() };
          if (isRawString) {
            cachedTenantTokensRaw = env.RELAY_TENANT_TOKENS;
            cachedTenantTokensResult = res;
          }
          return res;
        }
        seenTokens.add(cleanToken);
        tenants.set(tenantId, cleanToken);
      }
    }
    const res = { ok: tenants.size > 0, tenants };
    if (isRawString) {
      cachedTenantTokensRaw = env.RELAY_TENANT_TOKENS;
      cachedTenantTokensResult = res;
    }
    return res;
  }

  const tenants = new Map();
  if (typeof env.RELAY_API_TOKEN === 'string' && env.RELAY_API_TOKEN.trim().length > 0) {
    tenants.set('default', env.RELAY_API_TOKEN.trim());
    return { ok: true, tenants };
  }

  return { ok: false, tenants };
}

/**
 * Authenticate Bearer token against configured tenant tokens.
 * Fails closed with 503 if no relay tokens are configured.
 */
export async function authenticateBearer(request, env, { lookupTokenHash = null } = {}) {
  const parsed = parseTenantTokens(env);
  const hasDynamicLookup = typeof lookupTokenHash === 'function';
  if ((!parsed.ok || parsed.tenants.size === 0) && !hasDynamicLookup) {
    return { ok: false, status: 503, error: 'Relay authentication not configured' };
  }

  const authHeader = request?.headers?.get?.('authorization') ?? '';
  const match = /^\s*Bearer\s+(\S+)\s*$/i.exec(authHeader);
  if (!match) {
    return { ok: false, status: 401, error: 'Unauthorized' };
  }

  const presentedToken = match[1];
  let matchedTenantId = null;
  for (const [tenantId, expectedToken] of parsed.tenants.entries()) {
    if (await timingSafeEqualStr(presentedToken, expectedToken)) {
      matchedTenantId = tenantId;
    }
  }

  if (matchedTenantId) {
    return { ok: true, tenantId: matchedTenantId, source: 'env' };
  }

  if (hasDynamicLookup) {
    const tokenHash = await sha256Hex(presentedToken);
    const tenantRecord = await lookupTokenHash(tokenHash);
    if (tenantRecord) {
      if (tenantRecord.status !== 'active') {
        return { ok: false, status: 403, error: `Tenant subscription is ${tenantRecord.status || 'inactive'}` };
      }
      return {
        ok: true,
        tenantId: tenantRecord.tenantId,
        plan: tenantRecord.plan || 'team',
        monthlyLimit: tenantRecord.monthlyLimit ?? null,
        slackWebhookUrl: tenantRecord.slackWebhookUrl ?? null,
        source: 'registry',
      };
    }
  }

  return { ok: false, status: 401, error: 'Unauthorized' };
}

/**
 * Authenticate an operator/admin Bearer token against env.ADMIN_API_TOKEN.
 * Fails closed with 503 if ADMIN_API_TOKEN is unconfigured.
 */
export async function authenticateAdminBearer(request, env) {
  const adminToken = typeof env?.ADMIN_API_TOKEN === 'string' ? env.ADMIN_API_TOKEN.trim() : '';
  if (!adminToken) {
    return { ok: false, status: 503, error: 'Admin API not configured' };
  }
  const authHeader = request?.headers?.get?.('authorization') ?? '';
  const match = /^\s*Bearer\s+(\S+)\s*$/i.exec(authHeader);
  if (!match) {
    return { ok: false, status: 401, error: 'Unauthorized' };
  }
  const valid = await timingSafeEqualStr(match[1], adminToken);
  if (!valid) {
    return { ok: false, status: 401, error: 'Unauthorized' };
  }
  return { ok: true };
}

/**
 * Verify Slack HMAC-SHA256 request signature and 300-second replay window.
 */
export async function verifySlackSignature({
  rawBody,
  timestampHeader,
  signatureHeader,
  signingSecret,
  nowSec,
}) {
  if (typeof signingSecret !== 'string' || signingSecret.trim().length === 0) {
    return { ok: false, error: 'Slack signing secret not configured' };
  }
  if (typeof rawBody !== 'string') {
    return { ok: false, error: 'Invalid request body' };
  }
  if (typeof timestampHeader !== 'string' || !/^\d{1,15}$/.test(timestampHeader.trim())) {
    return { ok: false, error: 'Invalid Slack timestamp' };
  }
  if (typeof signatureHeader !== 'string' || !signatureHeader.startsWith('v0=')) {
    return { ok: false, error: 'Invalid Slack signature format' };
  }

  const timestamp = Number(timestampHeader.trim());
  const currentSec = typeof nowSec === 'number' && Number.isFinite(nowSec)
    ? nowSec
    : Math.floor(Date.now() / 1000);

  if (Math.abs(currentSec - timestamp) > SLACK_MAX_SKEW_SEC) {
    return { ok: false, error: 'Slack request timestamp outside allowed window' };
  }

  const baseString = `v0:${timestampHeader.trim()}:${rawBody}`;
  const expectedSig = `v0=${await hmacSha256Hex(signingSecret, baseString)}`;
  const valid = await timingSafeEqualStr(expectedSig, signatureHeader.trim());
  if (!valid) {
    return { ok: false, error: 'Invalid Slack signature' };
  }

  return { ok: true };
}

/**
 * Bounded fixed-window rate limiter keyed by IP or tenant.
 */
export class FixedWindowRateLimiter {
  constructor({ maxRequests = 60, windowMs = 60000, maxEntries = 10000 } = {}) {
    this.maxRequests = Math.max(1, Number(maxRequests) || 60);
    this.windowMs = Math.max(1000, Number(windowMs) || 60000);
    this.maxEntries = Math.max(100, Number(maxEntries) || 10000);
    this.buckets = new Map();
  }

  _prune(nowMs) {
    for (const [k, entry] of this.buckets.entries()) {
      if (nowMs - entry.windowStart >= this.windowMs) {
        this.buckets.delete(k);
      }
    }
    if (this.buckets.size >= this.maxEntries) {
      const batchEvict = Math.max(1, Math.min(64, Math.floor(this.maxEntries * 0.1)));
      const targetSize = Math.max(0, this.maxEntries - batchEvict);
      while (this.buckets.size > targetSize) {
        const oldestKey = this.buckets.keys().next().value;
        if (oldestKey === undefined) break;
        this.buckets.delete(oldestKey);
      }
    }
  }

  check(key, nowMs = Date.now()) {
    const bucketKey = typeof key === 'string' && key.length > 0 ? key : 'unknown';
    const existing = this.buckets.get(bucketKey);

    if (!existing || nowMs - existing.windowStart >= this.windowMs) {
      if (!existing && this.buckets.size >= this.maxEntries) {
        this._prune(nowMs);
      }
      this.buckets.set(bucketKey, { windowStart: nowMs, count: 1 });
      return {
        allowed: true,
        remaining: Math.max(0, this.maxRequests - 1),
        resetAt: nowMs + this.windowMs,
        retryAfterSec: 0,
      };
    }

    if (existing.count >= this.maxRequests) {
      const resetAt = existing.windowStart + this.windowMs;
      return {
        allowed: false,
        remaining: 0,
        resetAt,
        retryAfterSec: Math.max(1, Math.ceil((resetAt - nowMs) / 1000)),
      };
    }

    existing.count += 1;
    const resetAt = existing.windowStart + this.windowMs;
    return {
      allowed: true,
      remaining: Math.max(0, this.maxRequests - existing.count),
      resetAt,
      retryAfterSec: 0,
    };
  }
}

function createPayloadTooLargeError() {
  const err = new Error('Payload too large');
  err.status = 413;
  err.code = 'PAYLOAD_TOO_LARGE';
  return err;
}

/**
 * Read request body text while enforcing a hard byte limit.
 */
export async function readBoundedText(request, maxBytes = MAX_BODY_BYTES) {
  const contentLengthHeader = request?.headers?.get?.('content-length');
  if (contentLengthHeader !== null && contentLengthHeader !== undefined && contentLengthHeader !== '') {
    const declaredLength = Number(contentLengthHeader);
    if (Number.isFinite(declaredLength) && declaredLength > maxBytes) {
      throw createPayloadTooLargeError();
    }
  }

  if (!request?.body) {
    const text = await request.text();
    if (encoder.encode(text).byteLength > maxBytes) {
      throw createPayloadTooLargeError();
    }
    return text;
  }

  const reader = request.body.getReader();
  const chunks = [];
  let totalBytes = 0;

  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      const chunk = value instanceof Uint8Array ? value : toBytes(value);
      totalBytes += chunk.byteLength;
      if (totalBytes > maxBytes) {
        await reader.cancel().catch(() => {});
        throw createPayloadTooLargeError();
      }
      chunks.push(chunk);
    }
  } finally {
    reader.releaseLock();
  }

  if (chunks.length === 0) {
    return '';
  }
  const combined = new Uint8Array(totalBytes);
  let offset = 0;
  for (const chunk of chunks) {
    combined.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return decoder.decode(combined);
}

/**
 * Redact secrets from free-form text while preserving ${ENV_VAR} placeholders.
 */
export function redactSecrets(text) {
  if (typeof text !== 'string' || text.length === 0) {
    return text;
  }
  if (ENV_PLACEHOLDER_RE.test(text.trim())) {
    return text;
  }

  let out = text.replace(PEM_BLOCK_RE, '[REDACTED:private_key]');
  out = out.replace(URI_CREDS_RE, '$1[REDACTED]@$3');
  out = out.replace(AUTH_SCHEME_RE, '$1 [REDACTED]');
  for (const pattern of TOKEN_VALUE_PATTERNS) {
    out = out.replace(pattern, '[REDACTED]');
  }
  out = out.replace(INLINE_KV_SECRET_RE, (_, key, sep, quote) => `${key}${sep}${quote}[REDACTED]${quote}`);
  return out;
}

/**
 * Recursively redact secrets across structured values while preserving ${ENV_VAR} placeholders.
 */
export function redactValue(val, depth = 0, parentKey = '') {
  if (depth > 16) {
    return '[REDACTED:max_depth]';
  }
  if (val === null || val === undefined) {
    return val;
  }
  if (typeof val === 'string') {
    if (ENV_PLACEHOLDER_RE.test(val.trim())) {
      return val;
    }
    if (parentKey && isSensitiveKey(parentKey)) {
      return '[REDACTED]';
    }
    return redactSecrets(val);
  }
  if (typeof val === 'number' || typeof val === 'boolean') {
    return val;
  }
  if (Array.isArray(val)) {
    return val.map((item) => redactValue(item, depth + 1, parentKey));
  }
  if (typeof val === 'object') {
    const result = {};
    for (const [k, v] of Object.entries(val)) {
      result[k] = redactValue(v, depth + 1, k);
    }
    return result;
  }
  return String(val);
}

/**
 * Deterministic sorted-key JSON serialization for canonical SHA-256 fingerprinting.
 */
export function canonicalize(value) {
  if (value === null || value === undefined) {
    return 'null';
  }
  if (typeof value === 'boolean' || typeof value === 'number') {
    return Number.isFinite(value) || typeof value === 'boolean' ? JSON.stringify(value) : 'null';
  }
  if (typeof value === 'string') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    const items = value.map((item) => (item === undefined ? 'null' : canonicalize(item)));
    return `[${items.join(',')}]`;
  }
  if (typeof value === 'object') {
    if (typeof value.toJSON === 'function') {
      return canonicalize(value.toJSON());
    }
    const keys = Object.keys(value).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    const parts = [];
    for (const k of keys) {
      if (value[k] === undefined) continue;
      parts.push(`${JSON.stringify(k)}:${canonicalize(value[k])}`);
    }
    return `{${parts.join(',')}}`;
  }
  return JSON.stringify(String(value));
}

function normalizeHostname(rawHost) {
  let host = String(rawHost ?? '').trim().toLowerCase();
  if (host.startsWith('[') && host.endsWith(']')) {
    host = host.slice(1, -1);
  }
  return host.replace(/\.+$/, '');
}

function parseIpv4Octets(host) {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(host);
  if (!m) return null;
  const octets = m.slice(1).map((part) => Number(part));
  if (octets.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
    return null;
  }
  return octets;
}

function isLoopbackHost(host) {
  if (host === 'localhost' || host.endsWith('.localhost')) {
    return true;
  }
  const v4 = parseIpv4Octets(host);
  if (v4) {
    return v4[0] === 127;
  }
  if (host === '::1' || host === '0:0:0:0:0:0:0:1') {
    return true;
  }
  if (host.startsWith('::ffff:127.') || host.startsWith('::ffff:7f')) {
    return true;
  }
  return false;
}

function isBlockedPrivateHost(host) {
  if (!host) return true;
  if (
    host === 'metadata' ||
    host === 'metadata.google.internal' ||
    host.endsWith('.internal') ||
    host.endsWith('.local') ||
    host.endsWith('.home.arpa')
  ) {
    return true;
  }

  const v4 = parseIpv4Octets(host);
  if (v4) {
    const [a, b] = v4;
    if (a === 0) return true; // 0.0.0.0/8
    if (a === 10) return true; // 10.0.0.0/8
    if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 CGNAT
    if (a === 169 && b === 254) return true; // 169.254.0.0/16 link-local / metadata
    if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12
    if (a === 192 && b === 168) return true; // 192.168.0.0/16
    if (a === 192 && b === 0 && v4[2] === 0) return true; // 192.0.0.0/24
    if (a === 198 && (b === 18 || b === 19)) return true; // 198.18.0.0/15
    if (a >= 224) return true; // multicast / reserved / broadcast
    return false;
  }

  if (host.includes(':')) {
    if (host === '::' || host === '0:0:0:0:0:0:0:0') return true;
    if (host.startsWith('::ffff:')) return true; // IPv4-mapped IPv6
    if (host.startsWith('64:ff9b:') || host.startsWith('0064:ff9b:')) return true; // NAT64 well-known prefix
    const firstGroup = host.split(':')[0] || '';
    if (/^f[cd][0-9a-f]{2}$/.test(firstGroup)) return true; // fc00::/7 ULA
    if (/^fe[89ab][0-9a-f]$/.test(firstGroup)) return true; // fe80::/10 link-local
    if (/^ff[0-9a-f]{2}$/.test(firstGroup)) return true; // ff00::/8 multicast
  }

  return false;
}

/**
 * Validate outbound webhook URLs: HTTPS only (or loopback HTTP when allowLoopback=true),
 * zero embedded username:password credentials, and blocks loopback/private/metadata IP ranges.
 */
export function validateHttpsWebhookUrl(urlStr, { allowLoopback = false, allowedHosts = null } = {}) {
  if (typeof urlStr !== 'string' || urlStr.trim().length === 0) {
    return { ok: false, error: 'Webhook URL must be a non-empty string' };
  }

  let parsed;
  try {
    parsed = new URL(urlStr.trim());
  } catch {
    return { ok: false, error: 'Invalid webhook URL' };
  }

  if (parsed.username || parsed.password) {
    return { ok: false, error: 'Webhook URL must not contain embedded credentials' };
  }

  const host = normalizeHostname(parsed.hostname);
  const loopback = isLoopbackHost(host);

  if (Array.isArray(allowedHosts) && allowedHosts.length > 0) {
    const normalizedAllowed = allowedHosts.map((h) => normalizeHostname(h));
    if (!normalizedAllowed.includes(host)) {
      return { ok: false, error: `Webhook URL host "${host}" is not in allowedHosts` };
    }
  }

  if (parsed.protocol === 'https:') {
    if (loopback) {
      if (allowLoopback) {
        return { ok: true, url: parsed.toString() };
      }
      return { ok: false, error: 'Webhook URL must not target loopback addresses' };
    }
    if (isBlockedPrivateHost(host)) {
      return { ok: false, error: 'Webhook URL host is in a blocked private or metadata range' };
    }
    return { ok: true, url: parsed.toString() };
  }

  if (allowLoopback && parsed.protocol === 'http:' && loopback) {
    return { ok: true, url: parsed.toString() };
  }

  return { ok: false, error: 'Webhook URL must use HTTPS' };
}
