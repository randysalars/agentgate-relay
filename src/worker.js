/**
 * Cloudflare Worker fetch router for agentgate-relay.
 */

import {
  FixedWindowRateLimiter,
  MAX_BODY_BYTES,
  authenticateBearer,
  readBoundedText,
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
import { DurableObjectApprovalStore, TenantApprovalDurableObject } from './durable-object.js';
import { KvApprovalStore, MemoryApprovalStore } from './store.js';

export { TenantApprovalDurableObject };

const SECURITY_HEADERS = Object.freeze({
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'no-referrer',
  'Cache-Control': 'no-store',
});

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

function resolveTenantSlackWebhookUrl(env, tenantId) {
  const tenantMap = parseJsonObjectEnv(env?.SLACK_TENANT_WEBHOOKS);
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
            version: '0.1.1',
          });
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

          // All remaining /v1/* routes require Bearer authentication
          const auth = await authenticateBearer(request, env);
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

          const activeStore = resolveStore(env);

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

            const ticket = await activeStore.createTicket(tenantId, {
              toolName: body.toolName.trim(),
              args: body.args ?? {},
              fingerprint: typeof body.fingerprint === 'string' ? body.fingerprint.trim() : null,
              reason: typeof body.reason === 'string' ? body.reason : '',
              matchedRules: Array.isArray(body.matchedRules) ? body.matchedRules : [],
              ttlMs: body.ttlMs,
              callbackUrl: body.callbackUrl ?? null,
            });

            const slackWebhookUrl = resolveTenantSlackWebhookUrl(env, tenantId);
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
