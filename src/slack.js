/**
 * Slack Block Kit approval card builder, webhook dispatcher, and interaction payload parser.
 */

import {
  TENANT_ID_RE,
  TICKET_ID_RE,
  hmacSha256Hex,
  redactSecrets,
  redactValue,
  timingSafeEqualStr,
  validateHttpsWebhookUrl,
} from './security.js';

/**
 * Compute server-side HMAC-SHA256 tag binding a Slack interactive button value to (tenantId, ticketId).
 */
export async function signSlackActionMac({ tenantId, ticketId, signingSecret }) {
  return hmacSha256Hex(signingSecret, `agentgate-action:${tenantId}:${ticketId}`);
}

/**
 * Verify server-side HMAC-SHA256 tag from a Slack interactive button value.
 */
export async function verifySlackActionMac({ tenantId, ticketId, mac, signingSecret }) {
  if (typeof mac !== 'string' || !/^[a-f0-9]{64}$/.test(mac)) {
    return false;
  }
  if (typeof signingSecret !== 'string' || signingSecret.trim().length === 0) {
    return false;
  }
  const expected = await signSlackActionMac({ tenantId, ticketId, signingSecret });
  return timingSafeEqualStr(mac, expected);
}

function truncateText(text, maxLen = 1200) {
  if (typeof text !== 'string') return '';
  if (text.length <= maxLen) return text;
  return `${text.slice(0, maxLen - 3)}...`;
}

function formatSafeArgs(args) {
  try {
    const redacted = redactValue(args ?? {});
    const json = JSON.stringify(redacted, null, 2);
    return truncateText(redactSecrets(json), 1200);
  } catch {
    return '{}';
  }
}

/**
 * Build a Slack Block Kit interactive approval message for an approval ticket.
 */
export function buildSlackApprovalPayload(ticket, { actionMac = '' } = {}) {
  const safeTool = redactSecrets(String(ticket?.toolName ?? 'unknown'));
  const safeReason = truncateText(redactSecrets(String(ticket?.reason || 'Policy approval required')), 600);
  const safeArgs = formatSafeArgs(ticket?.args);
  const fingerprint = String(ticket?.fingerprint ?? '');
  const expiresAt = String(ticket?.expiresAt ?? '');
  const tenantId = String(ticket?.tenantId ?? '');
  const ticketId = String(ticket?.id ?? '');
  const valueObj = actionMac ? { tenantId, ticketId, mac: actionMac } : { tenantId, ticketId };
  const actionValue = JSON.stringify(valueObj);

  return {
    text: `AgentGate approval requested for ${safeTool} (${ticketId})`,
    blocks: [
      {
        type: 'header',
        text: {
          type: 'plain_text',
          text: 'AgentGate Approval Required',
          emoji: false,
        },
      },
      {
        type: 'section',
        fields: [
          {
            type: 'mrkdwn',
            text: `*Tool*\n\`${safeTool}\``,
          },
          {
            type: 'mrkdwn',
            text: `*Tenant*\n\`${tenantId}\``,
          },
          {
            type: 'mrkdwn',
            text: `*Ticket ID*\n\`${ticketId}\``,
          },
          {
            type: 'mrkdwn',
            text: `*Expires*\n${expiresAt}`,
          },
          {
            type: 'mrkdwn',
            text: `*Fingerprint*\n\`${fingerprint}\``,
          },
        ],
      },
      {
        type: 'section',
        text: {
          type: 'mrkdwn',
          text: `*Reason*\n${safeReason}\n\n*Redacted Args*\n\`\`\`${safeArgs}\`\`\``,
        },
      },
      {
        type: 'actions',
        block_id: 'agentgate_approval_actions',
        elements: [
          {
            type: 'button',
            style: 'primary',
            text: {
              type: 'plain_text',
              text: 'Approve Once',
              emoji: false,
            },
            action_id: 'agentgate_approve',
            value: actionValue,
          },
          {
            type: 'button',
            style: 'danger',
            text: {
              type: 'plain_text',
              text: 'Deny',
              emoji: false,
            },
            action_id: 'agentgate_deny',
            value: actionValue,
          },
        ],
      },
    ],
  };
}

/**
 * Build a Slack Block Kit confirmation payload returned synchronously from interaction webhook.
 */
export function buildSlackDecisionResponse({ decision, ticket, actor }) {
  const safeTool = redactSecrets(String(ticket?.toolName ?? 'unknown'));
  const safeActor = redactSecrets(String(actor ?? 'slack_user'));
  const label = decision === 'approved' ? 'Approved Once' : 'Denied';
  const ticketId = String(ticket?.id ?? '');

  return {
    replace_original: true,
    text: `Ticket ${ticketId} ${label.toLowerCase()} by ${safeActor}`,
    blocks: [
      {
        type: 'header',
        text: {
          type: 'plain_text',
          text: `AgentGate: ${label}`,
          emoji: false,
        },
      },
      {
        type: 'section',
        fields: [
          {
            type: 'mrkdwn',
            text: `*Tool*\n\`${safeTool}\``,
          },
          {
            type: 'mrkdwn',
            text: `*Ticket ID*\n\`${ticketId}\``,
          },
          {
            type: 'mrkdwn',
            text: `*Decision*\n${label}`,
          },
          {
            type: 'mrkdwn',
            text: `*Actor*\n\`${safeActor}\``,
          },
        ],
      },
    ],
  };
}

/**
 * Post a Slack webhook payload over HTTPS with redirect disabled and AbortController timeout.
 */
export async function postSlackWebhook(
  webhookUrl,
  payload,
  { fetchImpl = globalThis.fetch, timeoutMs = 5000, allowLoopback = false, allowedHosts = null } = {},
) {
  const urlCheck = validateHttpsWebhookUrl(webhookUrl, { allowLoopback, allowedHosts });
  if (!urlCheck.ok) {
    return { ok: false, error: urlCheck.error };
  }

  if (typeof fetchImpl !== 'function') {
    return { ok: false, error: 'Fetch implementation unavailable' };
  }

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), Math.max(100, Number(timeoutMs) || 5000));

  try {
    const response = await fetchImpl(urlCheck.url, {
      method: 'POST',
      headers: {
        'content-type': 'application/json; charset=utf-8',
      },
      body: JSON.stringify(payload),
      redirect: 'error',
      signal: controller.signal,
    });

    return {
      ok: Boolean(response?.ok),
      status: response?.status ?? 0,
    };
  } catch (err) {
    const message = err?.name === 'AbortError' ? 'Slack webhook request timed out' : 'Slack webhook dispatch failed';
    return { ok: false, error: message };
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Parse application/x-www-form-urlencoded Slack interactive action payload safely.
 */
export function parseSlackInteractionForm(rawBody) {
  if (typeof rawBody !== 'string' || rawBody.trim().length === 0) {
    return { ok: false, status: 400, error: 'Empty Slack interaction body' };
  }

  const params = new URLSearchParams(rawBody);
  const rawPayload = params.get('payload');
  if (!rawPayload) {
    return { ok: false, status: 400, error: 'Missing Slack payload parameter' };
  }

  let payload;
  try {
    payload = JSON.parse(rawPayload);
  } catch {
    return { ok: false, status: 400, error: 'Malformed Slack payload JSON' };
  }

  if (!payload || typeof payload !== 'object' || !Array.isArray(payload.actions) || payload.actions.length === 0) {
    return { ok: false, status: 400, error: 'Missing Slack action' };
  }

  const action = payload.actions[0];
  const actionId = typeof action?.action_id === 'string' ? action.action_id.trim() : '';
  if (!actionId) {
    return { ok: false, status: 400, error: 'Missing Slack action_id' };
  }

  let actionValue;
  try {
    actionValue = typeof action?.value === 'string' ? JSON.parse(action.value) : action?.value;
  } catch {
    return { ok: false, status: 400, error: 'Malformed Slack action value' };
  }

  const tenantId = typeof actionValue?.tenantId === 'string' ? actionValue.tenantId.trim() : '';
  const ticketId = typeof actionValue?.ticketId === 'string' ? actionValue.ticketId.trim() : '';
  if (!tenantId || !ticketId) {
    return { ok: false, status: 400, error: 'Missing tenantId or ticketId in Slack action value' };
  }
  if (!TENANT_ID_RE.test(tenantId) || !TICKET_ID_RE.test(ticketId)) {
    return { ok: false, status: 400, error: 'Invalid tenantId or ticketId in Slack action value' };
  }

  const actionMac = typeof actionValue?.mac === 'string' ? actionValue.mac.trim() : '';
  const teamId = typeof payload?.team?.id === 'string' ? payload.team.id.trim() : '';
  const responseUrl = typeof payload?.response_url === 'string' ? payload.response_url.trim() : '';
  const rawActor = payload?.user?.username || payload?.user?.name || payload?.user?.id || 'slack_user';
  const actor = redactSecrets(String(rawActor).trim() || 'slack_user');

  return {
    ok: true,
    actionId,
    tenantId,
    ticketId,
    actionMac,
    teamId,
    responseUrl,
    actor,
  };
}
