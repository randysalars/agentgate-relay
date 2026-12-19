# agentgate-relay

Zero-dependency Cloudflare Workers Human-in-the-Loop (HITL) Approval Relay for [`agentgate-cli`](https://github.com/randysalars/agentgate-cli).

Routes high-risk AI agent and MCP tool calls to Slack Block Kit interactive approvals with single-use cryptographic execution tickets, strict multi-tenant isolation, automatic secret redaction, and a SHA-256 hash-chained audit ledger.

## Live Demo

- **Interactive Slack HITL Approval Simulator (Zero-Data-Leaving-Browser):** `https://agentgate-relay.randy-232.workers.dev`
- **Part of the Agent-Ops Suite:** [`agentops-kit`](https://github.com/randysalars/agentops-kit) | [`agentgate-cli`](https://github.com/randysalars/agentgate-cli) | [`swarmtrace-cli`](https://github.com/randysalars/swarmtrace-cli) | [`mcpcheck-cli`](https://github.com/randysalars/mcpcheck-cli)

## Security Architecture

- **Fail-Closed Auth:** All `/v1/*` routes reject unconfigured deployments with HTTP `503` and invalid Bearer credentials with constant-time HTTP `401`.
- **Multi-Tenant Isolation:** Configure single-tenant (`RELAY_API_TOKEN`) or multi-tenant (`RELAY_TENANT_TOKENS` JSON map). Every ticket and ledger record is strictly scoped to the authenticated `tenantId`.
- **Slack HMAC-SHA256 + Action Binding + Replay Guard:** `/v1/slack/interactions` verifies `X-Slack-Signature` (`v0=...`) using Web Crypto HMAC-SHA256, enforces a 300-second `X-Slack-Request-Timestamp` replay window, validates a server-signed HMAC action tag bound to `(tenantId, ticketId)`, and supports optional per-tenant workspace pinning (`SLACK_TENANT_TEAM_MAP`) and per-tenant webhooks (`SLACK_TENANT_WEBHOOKS`).
- **Single-Use Canonical Execution Tickets:** Consuming an approved ticket requires an exact canonical JSON SHA-256 match on `{ toolName, args }`. Replays fail with HTTP `409`; argument tampering fails with HTTP `403`.
- **Automatic Secret Redaction:** Sensitive keys (`apiKey`, `secret`, `password`, `authorization`, private key blocks, URI credentials, bearer values) are scrubbed before storage or webhook dispatch.
- **Abuse Guards:** 128 KiB request body cap (HTTP `413`), pre-auth IP and per-tenant fixed-window rate limits (HTTP `429` with `Retry-After`), HTTPS-only webhook validation blocking loopback and private IP ranges, and safe non-leaking HTTP `500` responses.
- **Zero External Runtime Dependencies:** Built strictly on Web Standards APIs (`fetch`, `crypto.subtle`, `URL`, `URLSearchParams`) for Cloudflare Workers and Node.js `>=20`.

## API Reference

| Method | Route | Auth | Purpose |
| --- | --- | --- | --- |
| `GET` | `/health` | Public | Liveness check (`status`, `service`, `version`) |
| `POST` | `/v1/approvals` | Bearer | Create a pending approval ticket and optionally post a Slack Block Kit card |
| `GET` | `/v1/approvals` | Bearer | List tenant approval tickets (optional `?status=pending\|approved\|denied\|consumed\|expired`) |
| `GET` | `/v1/approvals/:id` | Bearer | Fetch one tenant approval ticket |
| `POST` | `/v1/approvals/:id/approve` | Bearer | Approve a pending ticket |
| `POST` | `/v1/approvals/:id/deny` | Bearer | Deny a pending ticket |
| `POST` | `/v1/approvals/:id/consume` | Bearer | Consume an approved ticket once with exact `{ toolName, args }` fingerprint verification |
| `GET` | `/v1/ledger` | Bearer | Retrieve tenant hash-chained audit ledger (`?format=jsonl` for NDJSON export) |
| `GET` | `/v1/usage` | Bearer | Retrieve current tenant plan and monthly ticket quota usage |
| `PUT` | `/v1/tenant/slack` | Bearer | Configure tenant Slack webhook (`hooks.slack.com`) and optional workspace `slackTeamId` |
| `POST` | `/v1/tenant/rotate-token` | Bearer | Rotate tenant API token immediately (invalidates previous token hash) |
| `POST` | `/v1/slack/interactions` | Slack HMAC | Process Slack Block Kit Approve / Deny button callbacks |
| `POST` | `/v1/billing/stripe-webhook` | Stripe HMAC | Idempotently provision/suspend tenants from Stripe Checkout & subscription events |
| `POST` | `/v1/billing/claim` | Session + Email | Single-use post-checkout API token claim (wipes plaintext token immediately after retrieval) |
| `POST` | `/v1/admin/tenants` | Admin Bearer | Provision a tenant API token (stored as SHA-256 hash only) |
| `DELETE` | `/v1/admin/tenants/:id` | Admin Bearer | Revoke an active tenant |

## Self-Host on Cloudflare Workers (MIT Open-Core)

1. Run local tests:
   ```bash
   npm run check
   ```
2. Configure strongly consistent storage (recommended: bind `TenantApprovalDurableObject` as `APPROVALS_DO` in `wrangler.production.jsonc` for transactional single-use consumption and race-free hash-chained ledgers) or bind a Workers KV namespace as `APPROVALS_KV` for single-region deployments. Set `REQUIRE_PERSISTENT_STORE = "true"` in production so the Worker fails closed (`503`) if storage is unbound. Both values already live in `wrangler.production.jsonc`, so production deploys inherit them automatically:
   ```bash
   npx wrangler kv namespace create APPROVALS_KV
   ```
3. Set Worker secrets via Wrangler (never commit secrets to git):
   ```bash
   npx wrangler secret put RELAY_API_TOKEN
   npx wrangler secret put SLACK_SIGNING_SECRET
   npx wrangler secret put SLACK_WEBHOOK_URL
   ```
   For multi-tenant workspaces, set `RELAY_TENANT_TOKENS` to a JSON object mapping tenant IDs to Bearer secrets.
4. Deploy with strongly consistent Durable Objects (recommended for production, compatible with Cloudflare Workers Free & Paid SQLite DOs):
   ```bash
   npx wrangler deploy -c wrangler.production.jsonc
   ```
   Optional billing & operator admin secrets:
   ```bash
   npx wrangler secret put STRIPE_WEBHOOK_SECRET
   npx wrangler secret put ADMIN_API_TOKEN
   ```

### Wrangler Configuration

This repo ships two Wrangler configs, and they are not interchangeable:

- **`wrangler.jsonc` (default):** the config Wrangler loads for a bare `npx wrangler deploy`. It binds only the static `ASSETS` bundle, so the Worker falls back to the in-memory approval store and is **not** fail-closed. Use it for local previews and throwaway demos, not production.
- **`wrangler.production.jsonc` (production):** everything in the default config plus the `APPROVALS_DO` Durable Object binding and `REQUIRE_PERSISTENT_STORE = "true"`. This is the intended production deploy because it gives transactional single-use consumption, race-free hash-chained ledgers, and a hard `503` when storage is missing.

Deploying a bare `npx wrangler deploy` to production silently downgrades the Worker to ephemeral in-memory storage, so always pass the production config explicitly:

```bash
npx wrangler deploy -c wrangler.production.jsonc
```

The `Deploy AgentGate Relay to Cloudflare Workers` GitHub Actions workflow (`.github/workflows/deploy-worker.yml`) follows the same rule and deploys with `-c wrangler.production.jsonc` once the `CLOUDFLARE_API_TOKEN` and `CLOUDFLARE_ACCOUNT_ID` repo secrets are set.

## Plans & Support

- **MIT Self-Hosted:** Free open-core codebase. Deploy directly to your own Cloudflare account.
- **Hosted Team Relay ($49/mo or $490/yr):** Managed Cloudflare Edge relay, Durable Object persistence, Slack Block Kit routing, 30-day hash-chained ledger retention, and self-serve `/v1/claim` token onboarding ([Monthly via Stripe](https://buy.stripe.com/14AeVe92kf4Nehmcm72Fa0f) | [Annual 2 mo free](https://buy.stripe.com/8x2dRa92ke0J1uAdqb2Fa0l)).
- **Hosted Org Relay ($199/mo or $1,990/yr):** Multi-tenant routing, 90-day tamper-evident audit exports, priority onboarding, and custom policy packs ([Monthly via Stripe](https://buy.stripe.com/8x28wQ6Uc09Tehm1Ht2Fa0g) | [Annual 2 mo free](https://buy.stripe.com/14AfZi3I0e0J4GM3PB2Fa0m)).
- **Hosted Enterprise Relay ($999/mo):** Up to 1,000,000 tickets/mo, SOC2/ISO compliance report exports (`GET /v1/compliance/report`), dedicated hash-chained ledger, and priority onboarding ([Subscribe via Stripe](https://buy.stripe.com/8x23cw7Yg5ud4GM2Lx2Fa0k)).
- **Onboarding & Pricing Guide:** See [docs/hosted-relay-onboarding-and-pricing-guide.md](docs/hosted-relay-onboarding-and-pricing-guide.md) for plan qualification, Slack HMAC setup, and compliance ledger exports.

## License

MIT — see [LICENSE](./LICENSE).
