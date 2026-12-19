/**
 * Cloudflare Worker fetch router for agentgate-relay.
 */

import {
  PLAN_LIMITS,
  generateTenantCredentials,
  resolvePlanFromStripeObject,
  verifyStripeSignature,
} from './billing.js';
import { buildComplianceReport, formatComplianceReportMarkdown } from './compliance.js';
import { DurableObjectApprovalStore, TenantApprovalDurableObject } from './durable-object.js';
import {
  FixedWindowRateLimiter,
  MAX_BODY_BYTES,
  authenticateAdminBearer,
  authenticateBearer,
  readBoundedText,
  sha256Hex,
  validateHttpsWebhookUrl,
  verifySlackSignature,
} from './security.js';
import {
  buildSlackApprovalPayload,
  buildSlackDecisionResponse,
  parseSlackInteractionForm,
  postSlackWebhook,
  signSlackActionMac,
  verifySlackActionMac,
} from './slack.js';
import { KvApprovalStore, MemoryApprovalStore } from './store.js';

export { TenantApprovalDurableObject };

const SECURITY_HEADERS = Object.freeze({
  'Strict-Transport-Security': 'max-age=31536000; includeSubDomains',
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'no-referrer',
  'Cache-Control': 'no-store',
});

const CLAIM_HTML_CSP =
  "default-src 'none'; style-src 'self'; img-src 'self' data:; form-action 'self'; frame-ancestors 'none'; base-uri 'none'";

function escapeHtml(value) {
  return String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function htmlClaimResponse(htmlBody, status = 200) {
  return new Response(htmlBody, {
    status,
    headers: {
      'Content-Type': 'text/html; charset=utf-8',
      'Content-Security-Policy': CLAIM_HTML_CSP,
      'Permissions-Policy': 'camera=(), microphone=(), geolocation=()',
      ...SECURITY_HEADERS,
    },
  });
}

function renderClaimPage({ origin, sessionId = '', email = '', error = '', claimed = null }) {
  const safeSession = escapeHtml(sessionId);
  const safeEmail = escapeHtml(email);
  const safeOrigin = escapeHtml(origin);
  const statusBanner = error
    ? `<p class="notice" role="alert"><strong>Claim unavailable:</strong> ${escapeHtml(error)}</p>`
    : '';
  const claimedSection = claimed
    ? `<section class="panel-card" aria-labelledby="claimed-heading">
        <h2 id="claimed-heading">Your Single-Use Relay Credentials</h2>
        <p><strong>Copy this API token now.</strong> It has been wiped from server memory and cannot be retrieved again.</p>
        <ul>
          <li><strong>Tenant ID:</strong> <code>${escapeHtml(claimed.tenantId)}</code></li>
          <li><strong>Plan:</strong> <code>${escapeHtml(claimed.plan)}</code> (${escapeHtml(claimed.monthlyLimit)} tickets/month)</li>
          <li><strong>API Token:</strong> <code>${escapeHtml(claimed.apiToken)}</code></li>
        </ul>
        <pre><code>export RELAY_API_TOKEN="${escapeHtml(claimed.apiToken)}"
npx git+https://github.com/randysalars/agentgate-cli.git proxy \\
  --mode http \\
  --upstream-url http://127.0.0.1:3000/mcp \\
  --approval-relay ${safeOrigin} \\
  --approval-relay-token-env RELAY_API_TOKEN</code></pre>
      </section>`
    : `<section class="panel-card" aria-labelledby="claim-form-heading">
        <h2 id="claim-form-heading">Redeem Your Post-Checkout API Token</h2>
        <p>Enter the Stripe Checkout Session ID from your confirmation redirect and the billing email used at checkout. Your token is delivered once and wiped immediately.</p>
        <form method="post" action="/v1/claim" class="form-stack">
          <label>Stripe Checkout Session ID<br>
            <input type="text" name="sessionId" required maxlength="256" placeholder="cs_live_..." value="${safeSession}" autocomplete="off">
          </label>
          <label>Billing Email<br>
            <input type="email" name="email" required maxlength="254" placeholder="you@company.com" value="${safeEmail}" autocomplete="email">
          </label>
          <button type="submit" class="btn btn-primary">Claim Single-Use API Token</button>
        </form>
      </section>`;

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Claim Relay API Token | AgentGate Relay</title>
  <link rel="stylesheet" href="/styles.css">
</head>
<body>
  <main class="container main-layout">
    <p class="eyebrow">HOSTED AGENTGATE RELAY · SELF-SERVE ONBOARDING</p>
    <h1>Claim Your Hosted Relay API Token</h1>
    ${statusBanner}
    ${claimedSection}
    <p><a href="/">Back to AgentGate Relay</a> · <a href="https://agentops-kit.randy-232.workers.dev" rel="noopener noreferrer">AgentOps Kit Hub</a></p>
  </main>
</body>
</html>`;
}

function jsonResponse(data, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      ...SECURITY_HEADERS,
      ...extraHeaders,
    },
  });
}

function ndjsonResponse(entries, status = 200) {
  const body = entries.length > 0
    ? `${entries.map((entry) => JSON.stringify(entry)).join('\n')}\n`
    : '';
  return new Response(body, {
    status,
    headers: {
      'Content-Type': 'application/x-ndjson; charset=utf-8',
      ...SECURITY_HEADERS,
    },
  });
}

function markdownResponse(body, status = 200) {
  return new Response(body, {
    status,
    headers: {
      'Content-Type': 'text/markdown; charset=utf-8',
      ...SECURITY_HEADERS,
    },
  });
}

function safeDecodePathSegment(rawSegment) {
  try {
    return { ok: true, value: decodeURIComponent(rawSegment) };
  } catch {
    return { ok: false };
  }
}

function parseJsonObjectEnv(raw) {
  if (!raw) return null;
  let obj = raw;
  if (typeof obj === 'string') {
    try {
      obj = JSON.parse(obj);
    } catch {
      return null;
    }
  }
  if (!obj || typeof obj !== 'object' || Array.isArray(obj)) {
    return null;
  }
  return obj;
}

let cachedSlackWebhooksRaw = null;
let cachedSlackWebhooksMap = null;

function resolveTenantSlackWebhookUrl(env, tenantId) {
  const raw = env?.SLACK_TENANT_WEBHOOKS;
  let tenantMap;
  if (typeof raw === 'string') {
    if (raw === cachedSlackWebhooksRaw) {
      tenantMap = cachedSlackWebhooksMap;
    } else {
      tenantMap = parseJsonObjectEnv(raw);
      cachedSlackWebhooksRaw = raw;
      cachedSlackWebhooksMap = tenantMap;
    }
  } else {
    tenantMap = parseJsonObjectEnv(raw);
  }
  if (tenantMap && typeof tenantMap[tenantId] === 'string' && tenantMap[tenantId].trim().length > 0) {
    return tenantMap[tenantId].trim();
  }
  if (typeof env?.SLACK_WEBHOOK_URL === 'string' && env.SLACK_WEBHOOK_URL.trim().length > 0) {
    return env.SLACK_WEBHOOK_URL.trim();
  }
  return '';
}

function extractClientIp(request) {
  const cfIp = request.headers.get('cf-connecting-ip');
  if (cfIp && cfIp.trim()) {
    return cfIp.trim();
  }
  const xff = request.headers.get('x-forwarded-for');
  if (xff && xff.trim()) {
    return xff.split(',')[0].trim() || 'unknown';
  }
  return 'unknown';
}

async function readOptionalJsonBody(request, { allowEmpty = false } = {}) {
  const raw = await readBoundedText(request, MAX_BODY_BYTES);
  if (allowEmpty && raw.trim().length === 0) {
    return { ok: true, value: {} };
  }
  let parsed;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return { ok: false, status: 400, error: 'Malformed JSON body' };
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    return { ok: false, status: 400, error: 'JSON body must be an object' };
  }
  return { ok: true, value: parsed };
}

/**
 * Create a Cloudflare Worker / Fetch-compatible relay application instance.
 */
export function createRelayApp({
  store = null,
  rateLimiter = null,
  fetchImpl = globalThis.fetch,
  nowFn = () => Date.now(),
} = {}) {
  const fallbackMemoryStore = new MemoryApprovalStore({ nowFn });
  const limiter = rateLimiter || new FixedWindowRateLimiter({ maxRequests: 60, windowMs: 60000 });

  function resolveStore(env) {
    if (store) return store;
    if (env && env.APPROVALS_DO) {
      return new DurableObjectApprovalStore(env.APPROVALS_DO);
    }
    if (env && env.APPROVALS_KV) {
      return new KvApprovalStore(env.APPROVALS_KV, { nowFn });
    }
    if (env && String(env.REQUIRE_PERSISTENT_STORE || '').toLowerCase() === 'true') {
      const err = new Error('Persistent approval store (APPROVALS_DO or APPROVALS_KV) not configured');
      err.status = 503;
      throw err;
    }
    return fallbackMemoryStore;
  }

  async function dispatchDecisionSideEffects({ ticket, decision, actor, responseUrl = '', ctx }) {
    const tasks = [];

    if (responseUrl) {
      const decisionCard = buildSlackDecisionResponse({ decision, ticket, actor });
      tasks.push(
        postSlackWebhook(responseUrl, decisionCard, {
          fetchImpl,
          allowedHosts: ['hooks.slack.com'],
        }).catch(() => {}),
      );
    }

    if (ticket?.callbackUrl) {
      const callbackPayload = {
        event: decision === 'approved' ? 'approval_approved' : 'approval_denied',
        tenantId: ticket.tenantId,
        ticketId: ticket.id,
        status: ticket.status,
        toolName: ticket.toolName,
        fingerprint: ticket.fingerprint,
        decidedBy: ticket.decidedBy,
        decidedAt: ticket.decidedAt,
        decisionNote: ticket.decisionNote,
      };
      tasks.push(
        postSlackWebhook(ticket.callbackUrl, callbackPayload, {
          fetchImpl,
        }).catch(() => {}),
      );
    }

    if (tasks.length === 0) return;
    const all = Promise.all(tasks);
    if (ctx && typeof ctx.waitUntil === 'function') {
      ctx.waitUntil(all);
    } else {
      await all;
    }
  }

  return {
    async fetch(request, env = {}, ctx = undefined) {
      try {
        const url = new URL(request.url);
        const pathname = url.pathname;
        const method = request.method.toUpperCase();

        // Public liveness check
        if (method === 'GET' && pathname === '/health') {
          return jsonResponse({
            status: 'ok',
            service: 'agentgate-relay',
            version: '0.2.0',
          });
        }

        // Self-serve post-checkout HTML token claim page (zero JS, strict CSP, fail-closed when unconfigured)
        if ((method === 'GET' || method === 'POST') && (pathname === '/v1/claim' || pathname === '/claim')) {
          const nowMs = nowFn();
          const clientIp = extractClientIp(request);
          const ipLimit = limiter.check(`ip:${clientIp}`, nowMs);
          if (!ipLimit.allowed) {
            return htmlClaimResponse(
              renderClaimPage({
                origin: url.origin,
                error: 'Rate limit exceeded. Please wait a moment and try again.',
              }),
              429,
            );
          }

          if (method === 'GET') {
            const sessionId = (url.searchParams.get('session_id') || '').trim();
            const configured =
              typeof env?.STRIPE_WEBHOOK_SECRET === 'string' &&
              env.STRIPE_WEBHOOK_SECRET.trim().length > 0;
            return htmlClaimResponse(
              renderClaimPage({
                origin: url.origin,
                sessionId,
                error: configured
                  ? ''
                  : 'Hosted billing webhook is not active on this Worker yet. Complete Stripe webhook configuration or open a GitHub issue for manual provisioning.',
              }),
              200,
            );
          }

          if (typeof env?.STRIPE_WEBHOOK_SECRET !== 'string' || env.STRIPE_WEBHOOK_SECRET.trim().length === 0) {
            return htmlClaimResponse(
              renderClaimPage({
                origin: url.origin,
                error: 'Billing claim endpoint not configured on this deployment.',
              }),
              503,
            );
          }

          const rawForm = await readBoundedText(request, 8192);
          const form = new URLSearchParams(rawForm);
          const sessionId = (form.get('sessionId') || '').trim();
          const email = (form.get('email') || '').trim();
          const activeStore = resolveStore(env);
          const result = await activeStore.redeemPendingClaim({ sessionId, email });
          if (!result.ok) {
            return htmlClaimResponse(
              renderClaimPage({
                origin: url.origin,
                sessionId,
                email,
                error: result.error,
              }),
              result.status,
            );
          }
          return htmlClaimResponse(
            renderClaimPage({
              origin: url.origin,
              claimed: result,
            }),
            200,
          );
        }

        // Protected API surface
        if (pathname.startsWith('/v1/')) {
          const nowMs = nowFn();
          const clientIp = extractClientIp(request);
          const ipLimit = limiter.check(`ip:${clientIp}`, nowMs);
          if (!ipLimit.allowed) {
            return jsonResponse(
              { error: 'Rate limit exceeded' },
              429,
              { 'Retry-After': String(ipLimit.retryAfterSec || 1) },
            );
          }

          // Slack Interactive Actions Webhook (HMAC-SHA256 + 300s replay protection)
          if (method === 'POST' && pathname === '/v1/slack/interactions') {
            const signingSecret = env?.SLACK_SIGNING_SECRET;
            if (typeof signingSecret !== 'string' || signingSecret.trim().length === 0) {
              return jsonResponse({ error: 'Slack signing secret not configured' }, 503);
            }

            const rawBody = await readBoundedText(request, MAX_BODY_BYTES);
            const sigResult = await verifySlackSignature({
              rawBody,
              timestampHeader: request.headers.get('x-slack-request-timestamp') ?? '',
              signatureHeader: request.headers.get('x-slack-signature') ?? '',
              signingSecret,
              nowSec: Math.floor(nowMs / 1000),
            });
            if (!sigResult.ok) {
              return jsonResponse({ error: 'Invalid Slack signature' }, 401);
            }

            const parsedForm = parseSlackInteractionForm(rawBody);
            if (!parsedForm.ok) {
              return jsonResponse({ error: parsedForm.error }, 400);
            }

            const { actionId, tenantId, ticketId, actionMac, teamId, responseUrl, actor } = parsedForm;
            if (actionId !== 'agentgate_approve' && actionId !== 'agentgate_deny') {
              return jsonResponse({ error: 'Unsupported Slack action' }, 400);
            }

            const macValid = await verifySlackActionMac({
              tenantId,
              ticketId,
              mac: actionMac,
              signingSecret,
            });
            if (!macValid) {
              return jsonResponse({ error: 'Invalid Slack action binding' }, 403);
            }

            if (
              env?.SLACK_TENANT_TEAM_MAP !== undefined &&
              env.SLACK_TENANT_TEAM_MAP !== null &&
              env.SLACK_TENANT_TEAM_MAP !== ''
            ) {
              const teamMap = parseJsonObjectEnv(env.SLACK_TENANT_TEAM_MAP);
              if (!teamMap) {
                return jsonResponse({ error: 'Slack tenant workspace map is misconfigured' }, 503);
              }
              const expectedTeamId = typeof teamMap[tenantId] === 'string' ? teamMap[tenantId].trim() : '';
              if (!expectedTeamId || !teamId || teamId !== expectedTeamId) {
                return jsonResponse({ error: 'Slack workspace not authorized for tenant' }, 403);
              }
            }

            const activeStore = resolveStore(env);
            if (typeof activeStore.getTenant === 'function') {
              const regTenant = await activeStore.getTenant(tenantId).catch(() => null);
              if (regTenant?.slackTeamId && (!teamId || teamId !== regTenant.slackTeamId)) {
                return jsonResponse({ error: 'Slack workspace not authorized for tenant' }, 403);
              }
            }

            const decisionResult = actionId === 'agentgate_approve'
              ? await activeStore.approveTicket(tenantId, ticketId, {
                  actor,
                  note: 'Approved via Slack interactive action',
                })
              : await activeStore.denyTicket(tenantId, ticketId, {
                  actor,
                  note: 'Denied via Slack interactive action',
                });

            if (!decisionResult.ok) {
              return jsonResponse({ error: decisionResult.error }, decisionResult.status);
            }

            const decision = actionId === 'agentgate_approve' ? 'approved' : 'denied';
            await dispatchDecisionSideEffects({
              ticket: decisionResult.ticket,
              decision,
              actor,
              responseUrl,
              ctx,
            });

            return jsonResponse(
              buildSlackDecisionResponse({
                decision,
                ticket: decisionResult.ticket,
                actor,
              }),
              200,
            );
          }

          // Stripe Checkout / Subscription lifecycle webhook (HMAC-SHA256 + 300s replay guard)
          if (method === 'POST' && pathname === '/v1/billing/stripe-webhook') {
            const webhookSecret = env?.STRIPE_WEBHOOK_SECRET;
            if (typeof webhookSecret !== 'string' || webhookSecret.trim().length === 0) {
              return jsonResponse({ error: 'Stripe webhook secret not configured' }, 503);
            }

            const rawBody = await readBoundedText(request, MAX_BODY_BYTES);
            const sigCheck = await verifyStripeSignature({
              rawBody,
              signatureHeader: request.headers.get('stripe-signature') ?? '',
              webhookSecret,
              nowSec: Math.floor(nowMs / 1000),
            });
            if (!sigCheck.ok) {
              return jsonResponse({ error: sigCheck.error }, 401);
            }

            let event;
            try {
              event = JSON.parse(rawBody);
            } catch {
              return jsonResponse({ error: 'Malformed Stripe event JSON' }, 400);
            }
            if (!event || typeof event !== 'object' || typeof event.id !== 'string' || typeof event.type !== 'string') {
              return jsonResponse({ error: 'Invalid Stripe event payload' }, 400);
            }

            const activeStore = resolveStore(env);
            const claimed = await activeStore.claimBillingEvent(event.id);
            if (!claimed) {
              return jsonResponse({ ok: true, duplicate: true }, 200);
            }

            const dataObj = event.data?.object || {};
            if (event.type === 'checkout.session.completed') {
              const { plan, monthlyLimit } = resolvePlanFromStripeObject(dataObj);
              const creds = generateTenantCredentials();
              const tokenHash = await sha256Hex(creds.apiToken);
              const customerEmail = dataObj.customer_details?.email || dataObj.customer_email || null;
              const tenant = await activeStore.registerTenant({
                tenantId: creds.tenantId,
                tokenHash,
                plan,
                monthlyLimit,
                status: 'active',
                stripeCustomerId: typeof dataObj.customer === 'string' ? dataObj.customer : null,
                stripeSubscriptionId: typeof dataObj.subscription === 'string' ? dataObj.subscription : null,
                customerEmail,
              });

              const checkoutSessionId = typeof dataObj.id === 'string' ? dataObj.id.trim() : '';
              if (checkoutSessionId && typeof activeStore.storePendingClaim === 'function') {
                await activeStore.storePendingClaim({
                  sessionId: checkoutSessionId,
                  tenantId: tenant.tenantId,
                  apiToken: creds.apiToken,
                  plan: tenant.plan,
                  monthlyLimit: tenant.monthlyLimit,
                  customerEmail,
                });
              }

              // Optional Resend welcome email with onboarding instructions (never sends raw token over email; directs to single-use claim)
              if (
                customerEmail &&
                typeof env?.RESEND_API_KEY === 'string' &&
                env.RESEND_API_KEY.trim().length > 0 &&
                typeof env?.ONBOARDING_FROM_EMAIL === 'string' &&
                env.ONBOARDING_FROM_EMAIL.trim().length > 0 &&
                typeof fetchImpl === 'function'
              ) {
                const emailTask = fetchImpl('https://api.resend.com/emails', {
                  method: 'POST',
                  headers: {
                    Authorization: `Bearer ${env.RESEND_API_KEY.trim()}`,
                    'Content-Type': 'application/json',
                  },
                  body: JSON.stringify({
                    from: env.ONBOARDING_FROM_EMAIL.trim(),
                    to: [customerEmail],
                    subject: `Your AgentGate Relay (${tenant.plan}) workspace is ready`,
                    text: [
                      `Tenant ID: ${tenant.tenantId}`,
                      `Plan: ${tenant.plan} (${tenant.monthlyLimit.toLocaleString()} tickets/month)`,
                      checkoutSessionId
                        ? `Claim your single-use API token via POST ${url.origin}/v1/billing/claim with {"sessionId":"${checkoutSessionId}","email":"${customerEmail}"}`
                        : 'Contact support to retrieve your workspace API token.',
                    ].join('\n'),
                  }),
                }).catch(() => {});
                if (ctx && typeof ctx.waitUntil === 'function') {
                  ctx.waitUntil(emailTask);
                } else {
                  await emailTask;
                }
              }

              return jsonResponse(
                {
                  ok: true,
                  provisioned: true,
                  tenantId: tenant.tenantId,
                  plan: tenant.plan,
                  monthlyLimit: tenant.monthlyLimit,
                  claimReady: Boolean(checkoutSessionId),
                },
                200,
              );
            }

            if (
              event.type === 'customer.subscription.deleted' ||
              event.type === 'customer.subscription.paused'
            ) {
              const subId = typeof dataObj.id === 'string' ? dataObj.id : '';
              const existing = subId ? await activeStore.getTenantBySubscriptionId(subId) : null;
              if (existing) {
                await activeStore.updateTenantStatus(existing.tenantId, { status: 'suspended' });
              }
              return jsonResponse({ ok: true, suspended: Boolean(existing) }, 200);
            }

            if (event.type === 'customer.subscription.updated') {
              const subId = typeof dataObj.id === 'string' ? dataObj.id : '';
              const existing = subId ? await activeStore.getTenantBySubscriptionId(subId) : null;
              if (existing) {
                const subStatus = String(dataObj.status || '').toLowerCase();
                const nextStatus = subStatus === 'active' || subStatus === 'trialing' ? 'active' : 'suspended';
                const { plan, monthlyLimit } = resolvePlanFromStripeObject(dataObj);
                await activeStore.updateTenantStatus(existing.tenantId, {
                  status: nextStatus,
                  plan,
                  monthlyLimit,
                });
              }
              return jsonResponse({ ok: true, updated: Boolean(existing) }, 200);
            }

            return jsonResponse({ ok: true, ignored: event.type }, 200);
          }

          // Self-service single-use post-checkout API token claim
          if (method === 'POST' && pathname === '/v1/billing/claim') {
            if (typeof env?.STRIPE_WEBHOOK_SECRET !== 'string' || env.STRIPE_WEBHOOK_SECRET.trim().length === 0) {
              return jsonResponse({ error: 'Billing claim endpoint not configured' }, 503);
            }
            const bodyResult = await readOptionalJsonBody(request, { allowEmpty: false });
            if (!bodyResult.ok) {
              return jsonResponse({ error: bodyResult.error }, bodyResult.status);
            }
            const body = bodyResult.value;
            const activeStore = resolveStore(env);
            const result = await activeStore.redeemPendingClaim({
              sessionId: body.sessionId,
              email: body.email,
            });
            if (!result.ok) {
              return jsonResponse({ error: result.error }, result.status);
            }
            return jsonResponse(
              {
                ok: true,
                tenantId: result.tenantId,
                apiToken: result.apiToken,
                plan: result.plan,
                monthlyLimit: result.monthlyLimit,
                relayUrl: url.origin,
              },
              200,
            );
          }

          // Operator Admin Tenant Provisioning API (protected by ADMIN_API_TOKEN)
          if (method === 'POST' && pathname === '/v1/admin/tenants') {
            const adminAuth = await authenticateAdminBearer(request, env);
            if (!adminAuth.ok) {
              return jsonResponse({ error: adminAuth.error }, adminAuth.status);
            }
            const bodyResult = await readOptionalJsonBody(request, { allowEmpty: true });
            if (!bodyResult.ok) {
              return jsonResponse({ error: bodyResult.error }, bodyResult.status);
            }
            const body = bodyResult.value;
            const plan = Object.hasOwn(PLAN_LIMITS, body.plan) ? body.plan : 'team';
            const monthlyLimit =
              Number.isFinite(Number(body.monthlyLimit)) && Number(body.monthlyLimit) > 0
                ? Math.floor(Number(body.monthlyLimit))
                : PLAN_LIMITS[plan];
            const creds = generateTenantCredentials();
            const tenantId =
              typeof body.tenantId === 'string' && /^[A-Za-z0-9._-]{1,64}$/.test(body.tenantId.trim())
                ? body.tenantId.trim()
                : creds.tenantId;
            const tokenHash = await sha256Hex(creds.apiToken);
            const activeStore = resolveStore(env);
            const record = await activeStore.registerTenant({
              tenantId,
              tokenHash,
              plan,
              monthlyLimit,
              status: 'active',
              slackWebhookUrl: typeof body.slackWebhookUrl === 'string' ? body.slackWebhookUrl.trim() : null,
              slackTeamId: typeof body.slackTeamId === 'string' ? body.slackTeamId.trim() : null,
            });
            return jsonResponse(
              {
                tenantId: record.tenantId,
                apiToken: creds.apiToken,
                plan: record.plan,
                monthlyLimit: record.monthlyLimit,
                status: record.status,
              },
              201,
            );
          }

          const adminDeleteMatch = /^\/v1\/admin\/tenants\/([^/]+)$/.exec(pathname);
          if (method === 'DELETE' && adminDeleteMatch) {
            const adminAuth = await authenticateAdminBearer(request, env);
            if (!adminAuth.ok) {
              return jsonResponse({ error: adminAuth.error }, adminAuth.status);
            }
            const decoded = safeDecodePathSegment(adminDeleteMatch[1]);
            if (!decoded.ok) {
              return jsonResponse({ error: 'Invalid tenant identifier' }, 400);
            }
            const activeStore = resolveStore(env);
            const updated = await activeStore.updateTenantStatus(decoded.value, { status: 'revoked' });
            if (!updated) {
              return jsonResponse({ error: 'Tenant not found' }, 404);
            }
            return jsonResponse({ ok: true, tenantId: updated.tenantId, status: updated.status }, 200);
          }

          // All remaining /v1/* routes require Bearer authentication
          const hasDynamicRegistry =
            Boolean(env?.STRIPE_WEBHOOK_SECRET) ||
            Boolean(env?.ADMIN_API_TOKEN) ||
            Boolean(env?.APPROVALS_DO);
          let activeStoreForAuth = null;
          if (hasDynamicRegistry) {
            activeStoreForAuth = resolveStore(env);
          }
          const auth = await authenticateBearer(request, env, {
            lookupTokenHash: activeStoreForAuth && typeof activeStoreForAuth.getTenantByTokenHash === 'function'
              ? (hash) => activeStoreForAuth.getTenantByTokenHash(hash)
              : null,
          });
          if (!auth.ok) {
            return jsonResponse({ error: auth.error }, auth.status);
          }

          const tenantId = auth.tenantId;
          const tenantLimit = limiter.check(`tenant:${tenantId}`, nowMs);
          if (!tenantLimit.allowed) {
            return jsonResponse(
              { error: 'Rate limit exceeded' },
              429,
              { 'Retry-After': String(tenantLimit.retryAfterSec || 1) },
            );
          }

          const activeStore = activeStoreForAuth || resolveStore(env);

          // PUT /v1/tenant/slack (self-service Slack webhook & workspace ID configuration for provisioned tenants)
          if (method === 'PUT' && pathname === '/v1/tenant/slack') {
            if (auth.source !== 'registry' || typeof activeStore.updateTenantConfig !== 'function') {
              return jsonResponse({ error: 'Tenant self-service configuration requires a provisioned tenant' }, 403);
            }
            const bodyResult = await readOptionalJsonBody(request, { allowEmpty: false });
            if (!bodyResult.ok) {
              return jsonResponse({ error: bodyResult.error }, bodyResult.status);
            }
            const body = bodyResult.value;
            let slackWebhookUrl;
            if (body.slackWebhookUrl !== undefined) {
              if (body.slackWebhookUrl === null || body.slackWebhookUrl === '') {
                slackWebhookUrl = null;
              } else {
                const check = validateHttpsWebhookUrl(body.slackWebhookUrl, {
                  allowedHosts: ['hooks.slack.com'],
                });
                if (!check.ok) {
                  return jsonResponse({ error: check.error }, 400);
                }
                slackWebhookUrl = check.url;
              }
            }
            let slackTeamId;
            if (body.slackTeamId !== undefined) {
              if (body.slackTeamId === null || body.slackTeamId === '') {
                slackTeamId = null;
              } else if (typeof body.slackTeamId === 'string' && /^[A-Z0-9]{6,24}$/.test(body.slackTeamId.trim())) {
                slackTeamId = body.slackTeamId.trim();
              } else {
                return jsonResponse({ error: 'Invalid slackTeamId format' }, 400);
              }
            }
            const updated = await activeStore.updateTenantConfig(tenantId, {
              ...(slackWebhookUrl !== undefined ? { slackWebhookUrl } : {}),
              ...(slackTeamId !== undefined ? { slackTeamId } : {}),
            });
            if (!updated) {
              return jsonResponse({ error: 'Tenant not found' }, 404);
            }
            return jsonResponse(
              {
                ok: true,
                tenantId: updated.tenantId,
                slackConfigured: Boolean(updated.slackWebhookUrl),
                slackTeamId: updated.slackTeamId,
              },
              200,
            );
          }

          // POST /v1/tenant/rotate-token (self-service Bearer token rotation for provisioned tenants)
          if (method === 'POST' && pathname === '/v1/tenant/rotate-token') {
            if (auth.source !== 'registry' || typeof activeStore.rotateTenantToken !== 'function') {
              return jsonResponse({ error: 'Token rotation requires a provisioned tenant' }, 403);
            }
            const fresh = generateTenantCredentials();
            const newTokenHash = await sha256Hex(fresh.apiToken);
            const updated = await activeStore.rotateTenantToken(tenantId, newTokenHash);
            if (!updated) {
              return jsonResponse({ error: 'Tenant not found' }, 404);
            }
            return jsonResponse(
              {
                ok: true,
                tenantId: updated.tenantId,
                apiToken: fresh.apiToken,
              },
              200,
            );
          }

          // GET /v1/usage
          if (method === 'GET' && pathname === '/v1/usage') {
            const usage =
              typeof activeStore.getMonthlyUsage === 'function'
                ? await activeStore.getMonthlyUsage(tenantId)
                : { month: new Date(nowMs).toISOString().slice(0, 7), ticketsUsed: 0 };
            return jsonResponse(
              {
                tenantId,
                plan: auth.plan || 'self_host',
                status: 'active',
                month: usage.month,
                ticketsUsed: usage.ticketsUsed,
                monthlyLimit: auth.monthlyLimit ?? null,
              },
              200,
            );
          }

          // POST /v1/approvals
          if (method === 'POST' && pathname === '/v1/approvals') {
            const bodyResult = await readOptionalJsonBody(request, { allowEmpty: false });
            if (!bodyResult.ok) {
              return jsonResponse({ error: bodyResult.error }, bodyResult.status);
            }
            const body = bodyResult.value;
            if (typeof body.toolName !== 'string' || body.toolName.trim().length === 0) {
              return jsonResponse({ error: 'toolName is required' }, 400);
            }
            if (body.callbackUrl !== undefined && body.callbackUrl !== null && body.callbackUrl !== '') {
              const urlCheck = validateHttpsWebhookUrl(body.callbackUrl);
              if (!urlCheck.ok) {
                return jsonResponse({ error: urlCheck.error }, 400);
              }
            }

            if (auth.monthlyLimit && typeof activeStore.consumeMonthlyQuota === 'function') {
              const quota = await activeStore.consumeMonthlyQuota(tenantId, auth.monthlyLimit);
              if (!quota.ok) {
                return jsonResponse(
                  {
                    error: 'Monthly ticket quota exceeded',
                    month: quota.month,
                    ticketsUsed: quota.ticketsUsed,
                    monthlyLimit: quota.monthlyLimit,
                  },
                  429,
                );
              }
            }

            const ticket = await activeStore.createTicket(tenantId, {
              toolName: body.toolName.trim(),
              args: body.args ?? {},
              fingerprint: typeof body.fingerprint === 'string' ? body.fingerprint.trim() : null,
              reason: typeof body.reason === 'string' ? body.reason : '',
              matchedRules: Array.isArray(body.matchedRules) ? body.matchedRules : [],
              ttlMs: body.ttlMs,
              callbackUrl: body.callbackUrl ?? null,
            });

            const slackWebhookUrl = auth.slackWebhookUrl || resolveTenantSlackWebhookUrl(env, tenantId);
            if (slackWebhookUrl) {
              const actionMac =
                typeof env?.SLACK_SIGNING_SECRET === 'string' && env.SLACK_SIGNING_SECRET.trim().length > 0
                  ? await signSlackActionMac({
                      tenantId: ticket.tenantId,
                      ticketId: ticket.id,
                      signingSecret: env.SLACK_SIGNING_SECRET,
                    })
                  : '';
              const slackPayload = buildSlackApprovalPayload(ticket, { actionMac });
              const dispatchPromise = postSlackWebhook(slackWebhookUrl, slackPayload, {
                fetchImpl,
              });
              if (ctx && typeof ctx.waitUntil === 'function') {
                ctx.waitUntil(dispatchPromise);
              } else {
                await dispatchPromise;
              }
            }

            return jsonResponse({ ticket }, 201);
          }

          // GET /v1/approvals
          if (method === 'GET' && pathname === '/v1/approvals') {
            const statusFilter = url.searchParams.get('status') || undefined;
            const approvals = await activeStore.listTickets(tenantId, { status: statusFilter });
            return jsonResponse({ approvals }, 200);
          }

          // GET /v1/ledger
          if (method === 'GET' && pathname === '/v1/ledger') {
            const entries = await activeStore.listLedger(tenantId);
            if (url.searchParams.get('format') === 'jsonl') {
              return ndjsonResponse(entries, 200);
            }
            const verification = await activeStore.verifyTenantLedger(tenantId);
            return jsonResponse({
              tenantId,
              verified: verification.verified,
              entries,
            }, 200);
          }

          // GET /v1/compliance/report
          if (method === 'GET' && pathname === '/v1/compliance/report') {
            const [entries, verification, tickets] = await Promise.all([
              activeStore.listLedger(tenantId),
              activeStore.verifyTenantLedger(tenantId),
              activeStore.listTickets(tenantId),
            ]);
            const report = await buildComplianceReport({
              tenantId,
              plan: auth.plan || 'self_host',
              nowMs,
              entries,
              verification,
              tickets,
            });
            if (String(url.searchParams.get('format') || '').toLowerCase() === 'markdown') {
              return markdownResponse(formatComplianceReportMarkdown(report), 200);
            }
            return jsonResponse(report, 200);
          }

          // /v1/approvals/:id and /v1/approvals/:id/(approve|deny|consume)
          const singleMatch = /^\/v1\/approvals\/([^/]+)$/.exec(pathname);
          if (method === 'GET' && singleMatch) {
            const decoded = safeDecodePathSegment(singleMatch[1]);
            if (!decoded.ok) {
              return jsonResponse({ error: 'Invalid ticket identifier' }, 400);
            }
            const ticket = await activeStore.getTicket(tenantId, decoded.value);
            if (!ticket) {
              return jsonResponse({ error: 'Approval ticket not found' }, 404);
            }
            return jsonResponse({ ticket }, 200);
          }

          const actionMatch = /^\/v1\/approvals\/([^/]+)\/(approve|deny|consume)$/.exec(pathname);
          if (method === 'POST' && actionMatch) {
            const decoded = safeDecodePathSegment(actionMatch[1]);
            if (!decoded.ok) {
              return jsonResponse({ error: 'Invalid ticket identifier' }, 400);
            }
            const ticketId = decoded.value;
            const action = actionMatch[2];

            if (action === 'approve' || action === 'deny') {
              const bodyResult = await readOptionalJsonBody(request, { allowEmpty: true });
              if (!bodyResult.ok) {
                return jsonResponse({ error: bodyResult.error }, bodyResult.status);
              }
              const body = bodyResult.value;
              const actor = typeof body.actor === 'string' && body.actor.trim()
                ? body.actor.trim()
                : `tenant:${tenantId}`;
              const note = typeof body.note === 'string' ? body.note : '';

              const result = action === 'approve'
                ? await activeStore.approveTicket(tenantId, ticketId, { actor, note })
                : await activeStore.denyTicket(tenantId, ticketId, { actor, note });

              if (!result.ok) {
                return jsonResponse({ error: result.error }, result.status);
              }
              await dispatchDecisionSideEffects({
                ticket: result.ticket,
                decision: action === 'approve' ? 'approved' : 'denied',
                actor,
                ctx,
              });
              return jsonResponse({ ticket: result.ticket }, 200);
            }

            if (action === 'consume') {
              const bodyResult = await readOptionalJsonBody(request, { allowEmpty: false });
              if (!bodyResult.ok) {
                return jsonResponse({ error: bodyResult.error }, bodyResult.status);
              }
              const body = bodyResult.value;
              if (typeof body.toolName !== 'string' || body.toolName.trim().length === 0) {
                return jsonResponse({ error: 'toolName is required' }, 400);
              }

              const result = await activeStore.consumeTicket(tenantId, ticketId, {
                toolName: body.toolName.trim(),
                args: body.args ?? {},
                fingerprint: typeof body.fingerprint === 'string' ? body.fingerprint.trim() : null,
              });
              if (!result.ok) {
                return jsonResponse({ error: result.error }, result.status);
              }
              return jsonResponse({ ok: true, ticket: result.ticket }, 200);
            }
          }

          return jsonResponse({ error: 'Not found' }, 404);
        }

        // Static site / assets delegation for non-API GET requests
        if ((method === 'GET' || method === 'HEAD') && env?.ASSETS && typeof env.ASSETS.fetch === 'function') {
          return env.ASSETS.fetch(request);
        }

        return jsonResponse({ error: 'Not found' }, 404);
      } catch (err) {
        if (err && err.status === 413) {
          return jsonResponse({ error: 'Payload too large' }, 413);
        }
        if (err && err.status === 400) {
          return jsonResponse({ error: 'Invalid request parameter' }, 400);
        }
        if (err && err.status === 503) {
          return jsonResponse({ error: 'Relay storage not configured' }, 503);
        }
        if (err && err.status === 507) {
          return jsonResponse({ error: 'Tenant audit ledger capacity reached' }, 507);
        }
        return jsonResponse({ error: 'Internal server error' }, 500);
      }
    },
  };
}

const defaultApp = createRelayApp();

export default {
  fetch(request, env, ctx) {
    return defaultApp.fetch(request, env, ctx);
  },
};
