# AgentGate Relay Onboarding and Pricing Guide

This guide covers buyer qualification, `v0.2.0` deployment controls, Slack HMAC verification, single-use execution tickets, and compliance audit exports for `agentgate-relay`.

## Plan Comparison and Buyer Qualification

Hosted Team, Org, and Enterprise tiers use live Stripe Checkout with self-serve single-use token claiming at `/v1/claim`, while open-core deployments run free under the MIT license.

| Tier | Monthly Price | Ticket Quota | Ledger Retention | Best Fit | Onboarding Link |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **MIT Self-Hosted** | `$0` | Unlimited (self-managed) | Self-managed | Teams running inside their own Cloudflare account | `https://github.com/randysalars/agentgate-relay` |
| **Hosted Team Relay** | `$49/mo` | Up to 10,000 / mo | 30 days | Single-tenant teams needing managed Slack HITL routing | `https://buy.stripe.com/14AeVe92kf4Nehmcm72Fa0f` |
| **Hosted Org Relay** | `$199/mo` | Up to 100,000 / mo | 90 days | Multi-tenant orgs, high volume, or custom policy packs | `https://buy.stripe.com/8x28wQ6Uc09Tehm1Ht2Fa0g` |
| **Hosted Enterprise Relay** | `$999/mo` | Up to 1,000,000 / mo | 365 days | Regulated enterprises needing SOC2/ISO compliance reports | `https://buy.stripe.com/8x23cw7Yg5ud4GM2Lx2Fa0k` |

### Programmatic Plan Qualification (`src/plan-qualifier.js`)

Use `recommendRelayPlan(signals)` and `formatRelayPlanMarkdown(result)` in [src/plan-qualifier.js](../src/plan-qualifier.js) to route buyers deterministically:

1. **Hosted Org Relay (`$199/mo`)** triggers when any of the following hold:
   - `tenantCount > 1` (multi-tenant routing across isolated workspaces)
   - `retentionDaysRequired > 30` (90-day tamper-evident audit exports)
   - `needsCustomPolicyPacks === true` (custom firewall policy hooks)
   - `monthlyApprovalVolume >= 5000` (high-throughput approval volume)
2. **MIT Self-Hosted (`$0`)** triggers when no Org threshold applies and `wantsSelfHosted === true`.
3. **Hosted Team Relay (`$49/mo`)** is the default managed recommendation when no Org or self-host condition applies.

Negative, zero, `NaN`, `Infinity`, and non-numeric string inputs are clamped safely to zero so malformed inputs never misroute buyers.

## Security Architecture and `v0.2.0` Controls

### 1. Fail-Closed Persistent Storage

Production deployments configured via `wrangler.production.jsonc` bind `TenantApprovalDurableObject` as `APPROVALS_DO` for strongly consistent transactional ticket consumption and race-free hash-chained ledgers. Single-region deployments may bind a Workers KV namespace as `APPROVALS_KV`.

Set `REQUIRE_PERSISTENT_STORE = "true"` in production so unconfigured Workers fail closed with HTTP `503` instead of falling back to ephemeral memory.

### 2. Slack `X-Slack-Signature` HMAC-SHA256 + 300-Second Replay Window

`POST /v1/slack/interactions` enforces:

- Web Crypto HMAC-SHA256 verification of `X-Slack-Signature` (`v0=...`) using `SLACK_SIGNING_SECRET`.
- A strict 300-second `X-Slack-Request-Timestamp` replay window.
- Server-signed HMAC action tags bound to `(tenantId, ticketId)`.
- Optional per-tenant Slack workspace pinning (`SLACK_TENANT_TEAM_MAP`) and per-tenant webhooks (`SLACK_TENANT_WEBHOOKS`), plus self-service Slack configuration via `PUT /v1/tenant/slack`.

### 3. Single-Use Canonical `{ toolName, args }` Execution Tickets

Approved tickets remain locked until `POST /v1/approvals/:id/consume` verifies the exact canonical JSON SHA-256 fingerprint over `{ toolName, args }`:

- **Replay attempts:** Reusing an already consumed ticket fails with HTTP `409`.
- **Parameter tampering:** Modifying `toolName` or `args` after Slack approval fails with HTTP `403`.
- **Automatic secret redaction:** Sensitive fields (`apiKey`, `secret`, `password`, `authorization`, private key blocks, credentialed URIs, and bearer values) are scrubbed before storage or webhook dispatch.

### 4. Compliance Ledger Export (`GET /v1/ledger?format=jsonl`)

Export the tenant's SHA-256 hash-chained audit trail in NDJSON (`application/x-ndjson`) format:

```bash
curl -fsS \
  -H "Authorization: Bearer $RELAY_API_TOKEN" \
  "https://your-agentgate-relay.workers.dev/v1/ledger?format=jsonl" > agentgate-ledger.jsonl
```

### 5. Tenant Provisioning, Billing, and Token Rotation (`v0.2.0`)

- **Admin Tenant Provisioning:** `POST /v1/admin/tenants` and `DELETE /v1/admin/tenants/:id` authenticate with `ADMIN_API_TOKEN` and store SHA-256 token hashes only.
- **Billing Webhook Verification:** `POST /v1/billing/stripe-webhook` verifies `Stripe-Signature` using `STRIPE_WEBHOOK_SECRET` with a 300-second replay window and idempotent event tracking.
- **Single-Use Token Claim:** `POST /v1/billing/claim` delivers the tenant API token once after checkout and wipes the plaintext token immediately after retrieval.
- **Quota and Token Hygiene:** `GET /v1/usage` reports monthly ticket usage and `POST /v1/tenant/rotate-token` invalidates the previous token hash immediately.

## Onboarding Checklist

1. **Deploy or request access:**
   - Self-hosted: clone `https://github.com/randysalars/agentgate-relay`, set `RELAY_API_TOKEN`, `SLACK_SIGNING_SECRET`, and `SLACK_WEBHOOK_URL` via `wrangler secret put`, and deploy with `npx wrangler deploy -c wrangler.production.jsonc`.
   - Managed Team ($49/mo), Org ($199/mo), or Enterprise ($999/mo): subscribe via Stripe Checkout on `https://agentgate-relay.randy-232.workers.dev/#pricing`, then claim your single-use API token at `https://agentgate-relay.randy-232.workers.dev/v1/claim`.
2. **Connect `agentgate proxy`:**
   ```bash
   npx git+https://github.com/randysalars/agentgate-cli.git proxy \
     --mode http \
     --upstream-url http://127.0.0.1:3000/mcp \
     --approval-relay https://your-agentgate-relay.workers.dev \
     --approval-relay-token-env RELAY_API_TOKEN
   ```
3. **Verify compliance export:** Trigger a test approval, approve in Slack, confirm single-use consumption (`200`), verify replay rejection (`409`) and tamper rejection (`403`), and archive `GET /v1/ledger?format=jsonl`.

## Optional AI Agent & MCP Hardening Sprint

Teams rolling out multi-agent production guardrails can book the `$1,500` **AI Agent & MCP Hardening Sprint** via `agentops-kit`:

- Hub and intake: `https://agentops-kit.randy-232.workers.dev`
