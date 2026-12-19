import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import {
  RELAY_PLANS,
  formatRelayPlanMarkdown,
  recommendRelayPlan,
} from '../src/plan-qualifier.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, '..');

function extractWebSaasCheckoutLinks() {
  const appJsPath = path.join(REPO_ROOT, 'web', 'app.js');
  const source = fs.readFileSync(appJsPath, 'utf8');
  const match = source.match(/const SAAS_CHECKOUT_LINKS\s*=\s*\{([\s\S]*?)\};/);
  assert.ok(match, 'Expected SAAS_CHECKOUT_LINKS object in web/app.js');

  const block = match[1];
  const links = {};
  for (const key of ['selfHost', 'team', 'org', 'enterprise']) {
    const entry = block.match(new RegExp(`${key}:\\s*'([^']+)'`));
    assert.ok(entry, `Expected ${key} link in web/app.js SAAS_CHECKOUT_LINKS`);
    links[key] = entry[1];
  }
  return links;
}

const LIVE_TEAM_STRIPE_URL = 'https://buy.stripe.com/14AeVe92kf4Nehmcm72Fa0f';
const LIVE_TEAM_ANNUAL_STRIPE_URL = 'https://buy.stripe.com/8x2dRa92ke0J1uAdqb2Fa0l';
const LIVE_ORG_STRIPE_URL = 'https://buy.stripe.com/8x28wQ6Uc09Tehm1Ht2Fa0g';
const LIVE_ORG_ANNUAL_STRIPE_URL = 'https://buy.stripe.com/14AfZi3I0e0J4GM3PB2Fa0m';
const LIVE_ENTERPRISE_STRIPE_URL = 'https://buy.stripe.com/8x23cw7Yg5ud4GM2Lx2Fa0k';
const PROVISIONED_STRIPE_URLS = new Set([
  LIVE_TEAM_STRIPE_URL,
  LIVE_TEAM_ANNUAL_STRIPE_URL,
  LIVE_ORG_STRIPE_URL,
  LIVE_ORG_ANNUAL_STRIPE_URL,
  LIVE_ENTERPRISE_STRIPE_URL,
]);

test('RELAY_PLANS maintains exact URL parity with web/app.js SAAS_CHECKOUT_LINKS', () => {
  const webLinks = extractWebSaasCheckoutLinks();

  assert.equal(RELAY_PLANS.selfHost.checkoutUrl, webLinks.selfHost);
  assert.equal(RELAY_PLANS.team.checkoutUrl, webLinks.team);
  assert.equal(RELAY_PLANS.org.checkoutUrl, webLinks.org);
  assert.equal(RELAY_PLANS.enterprise.checkoutUrl, webLinks.enterprise);
  assert.equal(RELAY_PLANS.team.checkoutUrl, LIVE_TEAM_STRIPE_URL);
  assert.equal(RELAY_PLANS.org.checkoutUrl, LIVE_ORG_STRIPE_URL);
  assert.equal(RELAY_PLANS.enterprise.checkoutUrl, LIVE_ENTERPRISE_STRIPE_URL);

  assert.equal(RELAY_PLANS.selfHost.monthlyPriceUsd, 0);
  assert.equal(RELAY_PLANS.team.monthlyPriceUsd, 49);
  assert.equal(RELAY_PLANS.org.monthlyPriceUsd, 199);
  assert.equal(RELAY_PLANS.enterprise.monthlyPriceUsd, 999);
  assert.equal(RELAY_PLANS.enterprise.monthlyTicketLimit, 1_000_000);
  assert.equal(RELAY_PLANS.enterprise.complianceReport, true);

  assert.ok(Object.isFrozen(RELAY_PLANS));
  assert.ok(Object.isFrozen(RELAY_PLANS.selfHost));
  assert.ok(Object.isFrozen(RELAY_PLANS.team));
  assert.ok(Object.isFrozen(RELAY_PLANS.org));
  assert.ok(Object.isFrozen(RELAY_PLANS.enterprise));
});

test('Phase 9 artifacts contain zero unprovisioned Stripe checkout URLs, zero em dashes, and zero standalone dividers', () => {
  const stripeDomainPattern = /https?:\/\/buy\.stripe\.com\/[^\s'"`)]+/gi;

  for (const filePath of [
    path.join(REPO_ROOT, 'src', 'plan-qualifier.js'),
    path.join(REPO_ROOT, 'test', 'plan-qualifier.test.js'),
  ]) {
    const content = fs.readFileSync(filePath, 'utf8');
    const matches = content.match(stripeDomainPattern) || [];
    for (const url of matches) {
      assert.ok(
        PROVISIONED_STRIPE_URLS.has(url),
        `${path.relative(REPO_ROOT, filePath)} must only reference provisioned Stripe URLs, got ${url}`,
      );
    }
  }

  const guidePath = path.join(REPO_ROOT, 'docs', 'hosted-relay-onboarding-and-pricing-guide.md');
  for (const url of fs.readFileSync(guidePath, 'utf8').match(stripeDomainPattern) || []) {
    assert.ok(
      PROVISIONED_STRIPE_URLS.has(url),
      `docs/hosted-relay-onboarding-and-pricing-guide.md must only reference provisioned Stripe URLs, got ${url}`,
    );
  }

  for (const prosePath of [
    path.join(REPO_ROOT, 'src', 'plan-qualifier.js'),
    guidePath,
  ]) {
    const content = fs.readFileSync(prosePath, 'utf8');
    assert.equal(
      content.includes('\u2014'),
      false,
      `${path.relative(REPO_ROOT, prosePath)} must not contain U+2014 em dashes`,
    );
    assert.doesNotMatch(
      content,
      /^\s*---\s*$/m,
      `${path.relative(REPO_ROOT, prosePath)} must not contain standalone --- dividers`,
    );
  }

  const readmeContent = fs.readFileSync(path.join(REPO_ROOT, 'README.md'), 'utf8');
  for (const url of readmeContent.match(stripeDomainPattern) || []) {
    assert.ok(
      PROVISIONED_STRIPE_URLS.has(url),
      `README.md must only reference provisioned Stripe URLs, got ${url}`,
    );
  }
  assert.match(
    readmeContent,
    /docs\/hosted-relay-onboarding-and-pricing-guide\.md/,
    'README.md must link to docs/hosted-relay-onboarding-and-pricing-guide.md under Plans & Support',
  );
});

test('recommendRelayPlan routes to selfHost, team, org, and enterprise across all qualification triggers', () => {
  const defaultResult = recommendRelayPlan({});
  assert.equal(defaultResult.planId, 'team');
  assert.equal(defaultResult.monthlyPriceUsd, 49);
  assert.equal(defaultResult.checkoutUrl, RELAY_PLANS.team.checkoutUrl);
  assert.equal(defaultResult.plan, RELAY_PLANS.team);
  assert.ok(defaultResult.rationale.length > 0);

  const selfHostResult = recommendRelayPlan({
    wantsSelfHosted: true,
    tenantCount: 1,
    retentionDaysRequired: 30,
    needsCustomPolicyPacks: false,
    monthlyApprovalVolume: 4999,
  });
  assert.equal(selfHostResult.planId, 'selfHost');
  assert.equal(selfHostResult.monthlyPriceUsd, 0);
  assert.equal(selfHostResult.checkoutUrl, RELAY_PLANS.selfHost.checkoutUrl);

  assert.equal(recommendRelayPlan({ tenantCount: 2 }).planId, 'org');
  assert.equal(recommendRelayPlan({ retentionDaysRequired: 31 }).planId, 'org');
  assert.equal(recommendRelayPlan({ needsCustomPolicyPacks: true }).planId, 'org');
  assert.equal(recommendRelayPlan({ monthlyApprovalVolume: 5000 }).planId, 'org');
  assert.equal(recommendRelayPlan({ monthlyApprovalVolume: 100_000 }).planId, 'org');

  // High-volume (> 100,000) or explicit compliance/enterprise triggers route to enterprise
  const enterpriseHighVol = recommendRelayPlan({ monthlyApprovalVolume: 100_001 });
  assert.equal(enterpriseHighVol.planId, 'enterprise');
  assert.equal(enterpriseHighVol.monthlyPriceUsd, 999);
  assert.equal(enterpriseHighVol.checkoutUrl, LIVE_ENTERPRISE_STRIPE_URL);
  assert.equal(enterpriseHighVol.plan, RELAY_PLANS.enterprise);

  assert.equal(recommendRelayPlan({ needsComplianceReport: true }).planId, 'enterprise');
  assert.equal(recommendRelayPlan({ needsCompliance: true }).planId, 'enterprise');
  assert.equal(recommendRelayPlan({ wantsEnterprise: true }).planId, 'enterprise');
  assert.equal(recommendRelayPlan({ needsEnterprise: true }).planId, 'enterprise');

  // Boundary checks right below Org thresholds remain on Team
  assert.equal(
    recommendRelayPlan({
      tenantCount: 1,
      retentionDaysRequired: 30,
      needsCustomPolicyPacks: false,
      monthlyApprovalVolume: 4999,
    }).planId,
    'team',
  );

  // Org triggers take precedence over wantsSelfHosted
  const orgPrecedence = recommendRelayPlan({
    wantsSelfHosted: true,
    tenantCount: 3,
  });
  assert.equal(orgPrecedence.planId, 'org');
  assert.equal(orgPrecedence.monthlyPriceUsd, 199);

  // Enterprise triggers take precedence over both org and wantsSelfHosted
  const enterprisePrecedence = recommendRelayPlan({
    wantsSelfHosted: true,
    tenantCount: 5,
    needsComplianceReport: true,
  });
  assert.equal(enterprisePrecedence.planId, 'enterprise');
  assert.equal(enterprisePrecedence.monthlyPriceUsd, 999);
  assert.equal(enterprisePrecedence.checkoutUrl, LIVE_ENTERPRISE_STRIPE_URL);
});

test('recommendRelayPlan safely guards negative, zero, NaN, Infinity, and string inputs', () => {
  const edgeCases = [
    undefined,
    null,
    'invalid',
    [],
    { tenantCount: -5, retentionDaysRequired: -90, monthlyApprovalVolume: -10000 },
    { tenantCount: 0, retentionDaysRequired: 0, monthlyApprovalVolume: 0 },
    { tenantCount: Number.NaN, retentionDaysRequired: Number.NaN, monthlyApprovalVolume: Number.NaN },
    {
      tenantCount: Number.POSITIVE_INFINITY,
      retentionDaysRequired: Number.POSITIVE_INFINITY,
      monthlyApprovalVolume: Number.POSITIVE_INFINITY,
    },
    {
      tenantCount: Number.NEGATIVE_INFINITY,
      retentionDaysRequired: Number.NEGATIVE_INFINITY,
      monthlyApprovalVolume: Number.NEGATIVE_INFINITY,
    },
    {
      wantsSelfHosted: 'true',
      needsCustomPolicyPacks: 'true',
      needsComplianceReport: 'true',
      wantsEnterprise: 'true',
      tenantCount: '5',
      retentionDaysRequired: '90',
      monthlyApprovalVolume: '250000',
    },
  ];

  for (const input of edgeCases) {
    const result = recommendRelayPlan(input);
    assert.equal(result.planId, 'team');
    assert.equal(result.monthlyPriceUsd, 49);
    assert.equal(result.checkoutUrl, RELAY_PLANS.team.checkoutUrl);
  }
});

test('formatRelayPlanMarkdown renders onboarding next steps and sanitizes untrusted strings', () => {
  const cleanResult = recommendRelayPlan({ monthlyApprovalVolume: 6000 });
  const cleanMarkdown = formatRelayPlanMarkdown(cleanResult);
  assert.match(cleanMarkdown, /Hosted Org Relay/);
  assert.match(cleanMarkdown, /\$199\/mo/);
  assert.match(cleanMarkdown, /https:\/\/buy\.stripe\.com\/8x28wQ6Uc09Tehm1Ht2Fa0g/);
  assert.match(
    cleanMarkdown,
    /proxy --mode http --upstream-url http:\/\/127\.0\.0\.1:3000\/mcp --approval-relay https:\/\/your-agentgate-relay\.workers\.dev --approval-relay-token-env RELAY_API_TOKEN/,
  );

  const untrustedMarkdown = formatRelayPlanMarkdown({
    planId: 'team',
    plan: {
      name: '<script>alert(1)</script>\x00Team\n|Injected',
      priceLabel: '$49/mo\r\n<img src=x onerror=alert(1)>',
    },
    checkoutUrl: 'javascript:alert(1)',
    rationale: 'Bad\x1b[31m input\n# Injected Heading\r\n| col1 | col2 | <svg onload=alert(1)>',
  });

  assert.doesNotMatch(untrustedMarkdown, /<script>|<img|<svg/i);
  assert.doesNotMatch(untrustedMarkdown, /javascript:/i);
  assert.doesNotMatch(untrustedMarkdown, /[\u0000-\u0009\u000B-\u001F\u007F-\u009F]/);
  assert.doesNotMatch(untrustedMarkdown, /\n# Injected Heading/);
  assert.match(untrustedMarkdown, /&lt;script&gt;alert\(1\)&lt;\/script&gt;/);
  assert.match(untrustedMarkdown, /\\\|/);
  assert.match(
    untrustedMarkdown,
    /https:\/\/buy\.stripe\.com\/14AeVe92kf4Nehmcm72Fa0f/,
  );

  // Enterprise plan formatting check
  const enterpriseMarkdown = formatRelayPlanMarkdown(
    recommendRelayPlan({ needsComplianceReport: true }),
  );
  assert.match(enterpriseMarkdown, /Hosted Enterprise Relay/);
  assert.match(enterpriseMarkdown, /\$999\/mo/);
  assert.match(enterpriseMarkdown, /https:\/\/buy\.stripe\.com\/8x23cw7Yg5ud4GM2Lx2Fa0k/);

  // Null/undefined input should not throw
  const fallbackMarkdown = formatRelayPlanMarkdown(null);
  assert.match(fallbackMarkdown, /Hosted Team Relay/);
});
