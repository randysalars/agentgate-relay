/**
 * Deterministic, auditor-ready compliance report builder and Markdown formatter
 * for agentgate-relay (SOC2 / ISO-style hash-chain verification and activity summary).
 */

import { canonicalize, redactSecrets, sha256Hex } from './security.js';

const MAX_TOOL_COUNTS = 25;

const EVENT_TYPE_MAP = Object.freeze({
  approval_requested: 'created',
  created: 'created',
  approval_approved: 'approved',
  approved: 'approved',
  approval_denied: 'denied',
  denied: 'denied',
  approval_consumed: 'consumed',
  consumed: 'consumed',
});

function sanitizeMarkdownCell(value) {
  if (value === null || value === undefined) {
    return '';
  }
  return redactSecrets(String(value))
    .replace(/[\r\n\t]+/g, ' ')
    .replace(/[\u0000-\u001F\u007F-\u009F]/g, '')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/\|/g, '\\|')
    .replace(/ {2,}/g, ' ')
    .trim();
}

function extractBrokenAtSeq(verification, entries) {
  if (Number.isInteger(verification?.brokenAtSeq) && verification.brokenAtSeq > 0) {
    return verification.brokenAtSeq;
  }
  const errorStr = typeof verification?.error === 'string' ? verification.error : '';
  const seqMatch = /\bat\s+seq\s+(\d+)\b/i.exec(errorStr);
  if (seqMatch) {
    return Number(seqMatch[1]);
  }
  const indexMatch = /\bat\s+index\s+(\d+)\b/i.exec(errorStr);
  if (indexMatch) {
    return Number(indexMatch[1]) + 1;
  }
  if (Array.isArray(entries)) {
    let expectedPrev = 'GENESIS';
    for (let i = 0; i < entries.length; i += 1) {
      const entry = entries[i];
      if (!entry || typeof entry !== 'object' || entry.seq !== i + 1 || entry.prevHash !== expectedPrev) {
        return i + 1;
      }
      expectedPrev = entry.entryHash;
    }
  }
  return null;
}

/**
 * Build a canonical compliance report with a verifiable SHA-256 body digest.
 */
export async function buildComplianceReport({
  tenantId,
  plan = 'self_host',
  nowMs = Date.now(),
  entries = [],
  verification = { verified: true, count: 0, headHash: null },
  tickets = [],
}) {
  const safeEntries = Array.isArray(entries) ? entries : [];
  const safeTickets = Array.isArray(tickets) ? tickets : [];

  const verified = Boolean(verification?.verified);
  const entryCount = safeEntries.length;
  const genesisPrevHash = entryCount > 0 ? (safeEntries[0]?.prevHash ?? null) : null;
  const headEntryHash = verified
    ? (verification?.headHash ?? (entryCount > 0 ? (safeEntries[entryCount - 1]?.entryHash ?? null) : null))
    : null;
  const firstTimestamp = entryCount > 0 ? (safeEntries[0]?.ts ?? null) : null;
  const lastTimestamp = entryCount > 0 ? (safeEntries[entryCount - 1]?.ts ?? null) : null;
  const brokenAtSeq = verified ? null : extractBrokenAtSeq(verification, safeEntries);

  const eventCounts = {
    created: 0,
    approved: 0,
    denied: 0,
    consumed: 0,
  };
  for (const entry of safeEntries) {
    const rawEvent = typeof entry?.event === 'string' ? entry.event.trim() : '';
    if (!rawEvent) continue;
    const mapped = EVENT_TYPE_MAP[rawEvent] || redactSecrets(rawEvent);
    eventCounts[mapped] = (eventCounts[mapped] || 0) + 1;
  }

  const ticketStatusCounts = {
    pending: 0,
    approved: 0,
    denied: 0,
    consumed: 0,
    expired: 0,
  };
  const rawToolCounts = new Map();
  for (const ticket of safeTickets) {
    const status = typeof ticket?.status === 'string' ? ticket.status.trim() : '';
    if (status) {
      ticketStatusCounts[status] = (ticketStatusCounts[status] || 0) + 1;
    }
    const rawTool = typeof ticket?.toolName === 'string' ? ticket.toolName.trim() : '';
    if (rawTool) {
      const cleanTool = redactSecrets(rawTool);
      rawToolCounts.set(cleanTool, (rawToolCounts.get(cleanTool) || 0) + 1);
    }
  }

  const sortedTools = Array.from(rawToolCounts.entries())
    .sort((a, b) => {
      if (b[1] !== a[1]) return b[1] - a[1];
      return a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0;
    })
    .slice(0, MAX_TOOL_COUNTS);

  const toolCounts = {};
  for (const [toolName, count] of sortedTools) {
    toolCounts[toolName] = count;
  }

  const reportBody = {
    schemaVersion: '1.0',
    generatedAt: new Date(nowMs).toISOString(),
    tenantId,
    plan: typeof plan === 'string' && plan.trim() ? plan.trim() : 'self_host',
    chain: {
      verified,
      entryCount,
      genesisPrevHash,
      headEntryHash,
      firstTimestamp,
      lastTimestamp,
      brokenAtSeq,
    },
    summary: {
      eventCounts,
      ticketStatusCounts,
      toolCounts,
    },
  };

  const reportDigestSha256 = await sha256Hex(canonicalize(reportBody));
  return {
    ...reportBody,
    reportDigestSha256,
  };
}

/**
 * Render a compliance report as sanitized, auditor-ready Markdown tables.
 */
export function formatComplianceReportMarkdown(report) {
  const chain = report?.chain || {};
  const summary = report?.summary || {};
  const eventCounts = summary.eventCounts || {};
  const ticketStatusCounts = summary.ticketStatusCounts || {};
  const toolCounts = summary.toolCounts || {};

  const lines = [
    '# AgentGate Relay Compliance Report',
    '',
    '## Verification and Chain Summary',
    '',
    '| Field | Value |',
    '| --- | --- |',
    `| Schema Version | ${sanitizeMarkdownCell(report?.schemaVersion || '1.0')} |`,
    `| Generated At | ${sanitizeMarkdownCell(report?.generatedAt || '')} |`,
    `| Tenant ID | ${sanitizeMarkdownCell(report?.tenantId || '')} |`,
    `| Plan | ${sanitizeMarkdownCell(report?.plan || 'self_host')} |`,
    `| Chain Verified | ${chain.verified ? 'true' : 'false'} |`,
    `| Ledger Entries | ${Number(chain.entryCount || 0)} |`,
    `| Genesis Prev Hash | ${sanitizeMarkdownCell(chain.genesisPrevHash ?? 'none')} |`,
    `| Head Entry Hash | ${sanitizeMarkdownCell(chain.headEntryHash ?? 'none')} |`,
    `| First Timestamp | ${sanitizeMarkdownCell(chain.firstTimestamp ?? 'none')} |`,
    `| Last Timestamp | ${sanitizeMarkdownCell(chain.lastTimestamp ?? 'none')} |`,
    `| Broken At Seq | ${chain.brokenAtSeq !== null && chain.brokenAtSeq !== undefined ? Number(chain.brokenAtSeq) : 'none'} |`,
    `| Report Digest (SHA-256) | ${sanitizeMarkdownCell(report?.reportDigestSha256 || '')} |`,
    '',
    '## Event Counts',
    '',
    '| Event Type | Count |',
    '| --- | --- |',
  ];

  for (const [eventType, count] of Object.entries(eventCounts)) {
    lines.push(`| ${sanitizeMarkdownCell(eventType)} | ${Number(count || 0)} |`);
  }

  lines.push(
    '',
    '## Ticket Status Counts',
    '',
    '| Status | Count |',
    '| --- | --- |',
  );

  for (const [status, count] of Object.entries(ticketStatusCounts)) {
    lines.push(`| ${sanitizeMarkdownCell(status)} | ${Number(count || 0)} |`);
  }

  lines.push(
    '',
    '## Top Tool Counts',
    '',
    '| Tool Name | Count |',
    '| --- | --- |',
  );

  const toolEntries = Object.entries(toolCounts);
  if (toolEntries.length === 0) {
    lines.push('| (none) | 0 |');
  } else {
    for (const [toolName, count] of toolEntries) {
      lines.push(`| ${sanitizeMarkdownCell(toolName)} | ${Number(count || 0)} |`);
    }
  }

  return `${lines.join('\n')}\n`;
}
