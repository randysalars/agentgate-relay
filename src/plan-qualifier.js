/**
 * Zero-dependency buyer plan qualifier and Markdown summary formatter
 * for agentgate-relay (Self-Hosted MIT, Hosted Team, Hosted Org, and Hosted Enterprise).
 */

const GITHUB_REPO_URL = 'https://github.com/randysalars/agentgate-relay';
const TEAM_CHECKOUT_URL = 'https://buy.stripe.com/14AeVe92kf4Nehmcm72Fa0f';
const ORG_CHECKOUT_URL = 'https://buy.stripe.com/8x28wQ6Uc09Tehm1Ht2Fa0g';
const ENTERPRISE_CHECKOUT_URL = 'https://buy.stripe.com/8x23cw7Yg5ud4GM2Lx2Fa0k';

/**
 * Commercial and self-hosted plans aligned with web/app.js SAAS_CHECKOUT_LINKS and README.md.
 */
export const RELAY_PLANS = Object.freeze({
  selfHost: Object.freeze({
    id: 'selfHost',
    name: 'MIT Self-Hosted',
    monthlyPriceUsd: 0,
    priceLabel: '$0',
    checkoutUrl: GITHUB_REPO_URL,
    monthlyTicketLimit: Number.MAX_SAFE_INTEGER,
    retentionDays: null,
    summary: 'Open-core MIT codebase deployed directly to your own Cloudflare Workers account.',
    features: Object.freeze([
      'MIT-licensed Cloudflare Worker with Durable Object or KV persistence',
      'Slack Block Kit routing with HMAC-SHA256 + 300s replay guard',
      'Single-use canonical { toolName, args } SHA-256 execution tickets',
      'Redacted SHA-256 hash-chained JSONL audit ledger export',
    ]),
  }),
  team: Object.freeze({
    id: 'team',
    name: 'Hosted Team Relay',
    monthlyPriceUsd: 49,
    priceLabel: '$49/mo',
    checkoutUrl: TEAM_CHECKOUT_URL,
    monthlyTicketLimit: 10_000,
    retentionDays: 30,
    summary:
      'Managed Cloudflare Edge relay, KV/Durable Object persistence, Slack Block Kit routing, 30-day ledger retention, and email onboarding.',
    features: Object.freeze([
      'Up to 10,000 HITL approval tickets per month',
      'Managed Cloudflare Edge relay and KV/DO persistence',
      'Slack Block Kit routing (up to 3 Slack workspaces)',
      '30-day tamper-evident JSONL ledger retention and email onboarding',
    ]),
  }),
  org: Object.freeze({
    id: 'org',
    name: 'Hosted Org Relay',
    monthlyPriceUsd: 199,
    priceLabel: '$199/mo',
    checkoutUrl: ORG_CHECKOUT_URL,
    monthlyTicketLimit: 100_000,
    retentionDays: 90,
    summary:
      'Multi-tenant routing, 90-day tamper-evident audit exports, priority onboarding, and custom policy packs.',
    features: Object.freeze([
      'Up to 100,000 HITL approval tickets per month',
      'Multi-tenant routing with isolated per-tenant storage and Slack webhooks',
      '90-day tamper-evident SHA-256 audit exports via GET /v1/ledger?format=jsonl',
      'Priority onboarding and custom firewall policy packs',
    ]),
  }),
  enterprise: Object.freeze({
    id: 'enterprise',
    name: 'Hosted Enterprise Relay',
    monthlyPriceUsd: 999,
    priceLabel: '$999/mo',
    checkoutUrl: ENTERPRISE_CHECKOUT_URL,
    monthlyTicketLimit: 1_000_000,
    retentionDays: 365,
    complianceReport: true,
    summary:
      '1,000,000 tickets/mo, SOC2/ISO GET /v1/compliance/report verifiable JSON + Markdown export, dedicated SHA-256 hash-chained ledger, and priority onboarding.',
    features: Object.freeze([
      'Up to 1,000,000 HITL approval tickets per month',
      'SOC2/ISO GET /v1/compliance/report verifiable JSON + Markdown export',
      'Dedicated SHA-256 hash-chained ledger and isolated tenant storage',
      'Priority onboarding and custom firewall policy packs',
    ]),
  }),
});

/**
 * Clamp numeric signals so negative, zero, NaN, Infinity, or string values cannot misroute.
 */
function clampNonNegativeFiniteNumber(value) {
  if (typeof value !== 'number' || !Number.isFinite(value) || value <= 0) {
    return 0;
  }
  return value;
}

/**
 * Strip ASCII control characters and escape HTML/Markdown-table characters in untrusted text.
 */
function sanitizeMarkdownText(value) {
  if (value === null || value === undefined) {
    return '';
  }
  const normalized = String(value)
    .replace(/[\r\n\t]+/g, ' ')
    .replace(/[\u0000-\u001F\u007F-\u009F]/g, '')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/\|/g, '\\|')
    .replace(/ {2,}/g, ' ')
    .trim();
  return normalized;
}

/**
 * Validate that a plan URL uses HTTPS and strip unsafe characters, falling back to plan defaults.
 */
function sanitizeHttpsUrl(candidate, fallbackUrl) {
  const cleaned = sanitizeMarkdownText(candidate);
  if (!cleaned) {
    return fallbackUrl;
  }
  try {
    const parsed = new URL(cleaned);
    if (parsed.protocol !== 'https:') {
      return fallbackUrl;
    }
    return parsed.toString();
  } catch {
    return fallbackUrl;
  }
}

/**
 * Recommend an agentgate-relay plan from buyer qualification signals.
 *
 * Precedence:
 * 1. enterprise ($999/mo) when monthlyApprovalVolume > 100_000,
 *    needsComplianceReport === true, needsCompliance === true,
 *    wantsEnterprise === true, or needsEnterprise === true.
 * 2. org ($199/mo) when tenantCount > 1, retentionDaysRequired > 30,
 *    needsCustomPolicyPacks === true, or monthlyApprovalVolume >= 5000.
 * 3. selfHost ($0) when wantsSelfHosted === true.
 * 4. team ($49/mo) otherwise.
 */
export function recommendRelayPlan(signals = {}) {
  const safeSignals =
    signals && typeof signals === 'object' && !Array.isArray(signals) ? signals : {};

  const wantsSelfHosted = safeSignals.wantsSelfHosted === true;
  const needsCustomPolicyPacks = safeSignals.needsCustomPolicyPacks === true;
  const needsComplianceReport =
    safeSignals.needsComplianceReport === true || safeSignals.needsCompliance === true;
  const wantsEnterprise =
    safeSignals.wantsEnterprise === true || safeSignals.needsEnterprise === true;
  const tenantCount = clampNonNegativeFiniteNumber(safeSignals.tenantCount);
  const retentionDaysRequired = clampNonNegativeFiniteNumber(safeSignals.retentionDaysRequired);
  const monthlyApprovalVolume = clampNonNegativeFiniteNumber(safeSignals.monthlyApprovalVolume);

  const enterpriseTriggers = [];
  if (monthlyApprovalVolume > 100_000) {
    enterpriseTriggers.push(`${monthlyApprovalVolume} monthly approvals (> 100,000)`);
  }
  if (needsComplianceReport) {
    enterpriseTriggers.push('SOC2/ISO compliance report export (GET /v1/compliance/report)');
  }
  if (wantsEnterprise) {
    enterpriseTriggers.push('dedicated enterprise ledger and priority onboarding');
  }

  const orgTriggers = [];
  if (tenantCount > 1) {
    orgTriggers.push(`multi-tenant routing (${tenantCount} tenants)`);
  }
  if (retentionDaysRequired > 30) {
    orgTriggers.push(`${retentionDaysRequired}-day audit retention (> 30 days)`);
  }
  if (needsCustomPolicyPacks) {
    orgTriggers.push('custom policy packs');
  }
  if (monthlyApprovalVolume >= 5000 && monthlyApprovalVolume <= 100_000) {
    orgTriggers.push(`${monthlyApprovalVolume} monthly approvals (>= 5,000)`);
  }

  let planId = 'team';
  let rationale =
    'Single-tenant managed relay fit within 30-day ledger retention and under 5,000 monthly approvals.';

  if (enterpriseTriggers.length > 0) {
    planId = 'enterprise';
    rationale = `Requires Hosted Enterprise Relay due to ${enterpriseTriggers.join(', ')}.`;
  } else if (orgTriggers.length > 0) {
    planId = 'org';
    rationale = `Requires Hosted Org Relay due to ${orgTriggers.join(', ')}.`;
  } else if (wantsSelfHosted) {
    planId = 'selfHost';
    rationale =
      'Self-hosted preference selected; deploy the MIT open-core Worker inside your own Cloudflare account.';
  }

  const plan = RELAY_PLANS[planId];
  return {
    planId,
    plan,
    rationale,
    monthlyPriceUsd: plan.monthlyPriceUsd,
    checkoutUrl: plan.checkoutUrl,
  };
}

/**
 * Format a recommendation result as a concise, sanitized Markdown summary.
 */
export function formatRelayPlanMarkdown(result) {
  const safeResult =
    result && typeof result === 'object' && !Array.isArray(result) ? result : {};

  const fallbackPlan = RELAY_PLANS[safeResult.planId] ?? RELAY_PLANS.team;
  const rawPlan =
    safeResult.plan && typeof safeResult.plan === 'object' ? safeResult.plan : fallbackPlan;

  const planName = sanitizeMarkdownText(rawPlan.name || fallbackPlan.name) || fallbackPlan.name;
  const priceLabel =
    sanitizeMarkdownText(rawPlan.priceLabel || fallbackPlan.priceLabel) ||
    fallbackPlan.priceLabel;
  const checkoutUrl = sanitizeHttpsUrl(
    safeResult.checkoutUrl ?? rawPlan.checkoutUrl,
    fallbackPlan.checkoutUrl,
  );
  const rationale =
    sanitizeMarkdownText(safeResult.rationale) ||
    'Recommended based on tenant count, retention, policy, and monthly approval volume.';

  return [
    `### Recommended Relay Plan: ${planName} (${priceLabel})`,
    '',
    `- **Plan:** ${planName} (${priceLabel})`,
    `- **URL:** ${checkoutUrl}`,
    `- **Rationale:** ${rationale}`,
    '- **Next Step:** Run `npx git+https://github.com/randysalars/agentgate-cli.git proxy --mode http --upstream-url http://127.0.0.1:3000/mcp --approval-relay https://your-agentgate-relay.workers.dev --approval-relay-token-env RELAY_API_TOKEN` and verify ledger exports with `GET /v1/ledger?format=jsonl`.',
  ].join('\n');
}
