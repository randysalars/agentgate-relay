/**
 * Zero-dependency Stripe Webhook signature verification and SaaS plan resolver.
 * Uses Web Crypto HMAC-SHA256 + constant-time comparison with a 300s replay window.
 */

import { hmacSha256Hex, timingSafeEqualStr } from './security.js';

export const STRIPE_MAX_SKEW_SEC = 300;

export const PLAN_LIMITS = Object.freeze({
  self_host: Number.MAX_SAFE_INTEGER,
  team: 10_000,
  org: 100_000,
  enterprise: 1_000_000,
});

/**
 * Verify a Stripe-Signature header (`t=...,v1=...,v1=...`) using HMAC-SHA256 and a 300s replay guard.
 */
export async function verifyStripeSignature({
  rawBody,
  signatureHeader,
  webhookSecret,
  nowSec,
  maxSkewSec = STRIPE_MAX_SKEW_SEC,
}) {
  if (typeof webhookSecret !== 'string' || webhookSecret.trim().length === 0) {
    return { ok: false, error: 'Stripe webhook secret not configured' };
  }
  if (typeof rawBody !== 'string') {
    return { ok: false, error: 'Invalid webhook body' };
  }
  if (typeof signatureHeader !== 'string' || signatureHeader.trim().length === 0) {
    return { ok: false, error: 'Missing Stripe-Signature header' };
  }

  let timestampStr = '';
  const v1Signatures = [];
  for (const part of signatureHeader.split(',')) {
    const eqIdx = part.indexOf('=');
    if (eqIdx === -1) continue;
    const key = part.slice(0, eqIdx).trim();
    const val = part.slice(eqIdx + 1).trim();
    if (key === 't' && !timestampStr) {
      timestampStr = val;
    } else if (key === 'v1' && /^[a-f0-9]{64}$/i.test(val)) {
      v1Signatures.push(val.toLowerCase());
    }
  }

  if (!/^\d{1,15}$/.test(timestampStr) || v1Signatures.length === 0) {
    return { ok: false, error: 'Malformed Stripe-Signature header' };
  }

  const timestamp = Number(timestampStr);
  const currentSec =
    typeof nowSec === 'number' && Number.isFinite(nowSec)
      ? nowSec
      : Math.floor(Date.now() / 1000);

  if (Math.abs(currentSec - timestamp) > maxSkewSec) {
    return { ok: false, error: 'Stripe webhook timestamp outside allowed replay window' };
  }

  const signedPayload = `${timestampStr}.${rawBody}`;
  const expected = await hmacSha256Hex(webhookSecret.trim(), signedPayload);

  let matched = false;
  for (const candidate of v1Signatures) {
    if (await timingSafeEqualStr(expected, candidate)) {
      matched = true;
    }
  }

  if (!matched) {
    return { ok: false, error: 'Invalid Stripe webhook signature' };
  }

  return { ok: true, timestamp };
}

/**
 * Resolve commercial plan name and monthly ticket limit from a Stripe Checkout Session or Subscription object.
 */
export function resolvePlanFromStripeObject(obj) {
  const metaPlan = String(obj?.metadata?.plan || obj?.metadata?.tier || '').trim().toLowerCase();
  if (metaPlan === 'enterprise') {
    return { plan: 'enterprise', monthlyLimit: PLAN_LIMITS.enterprise };
  }
  if (metaPlan === 'org') {
    return { plan: 'org', monthlyLimit: PLAN_LIMITS.org };
  }
  if (metaPlan === 'team') {
    return { plan: 'team', monthlyLimit: PLAN_LIMITS.team };
  }

  const amountCents = Number(
    obj?.amount_total ??
      obj?.items?.data?.[0]?.price?.unit_amount ??
      obj?.plan?.amount ??
      0,
  );
  if (Number.isFinite(amountCents) && amountCents >= 99_900) {
    return { plan: 'enterprise', monthlyLimit: PLAN_LIMITS.enterprise };
  }
  if (Number.isFinite(amountCents) && amountCents >= 19_900) {
    return { plan: 'org', monthlyLimit: PLAN_LIMITS.org };
  }
  return { plan: 'team', monthlyLimit: PLAN_LIMITS.team };
}

/**
 * Generate a cryptographically random tenant ID and Bearer API token.
 */
export function generateTenantCredentials() {
  const idBytes = new Uint8Array(6);
  const tokBytes = new Uint8Array(32);
  crypto.getRandomValues(idBytes);
  crypto.getRandomValues(tokBytes);

  const toHex = (arr) =>
    Array.from(arr, (b) => b.toString(16).padStart(2, '0')).join('');

  return {
    tenantId: `org_${toHex(idBytes)}`,
    apiToken: `agr_${toHex(tokBytes)}`,
  };
}
