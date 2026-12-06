# AGENTS.md

Lean operating guide for AI CLI coding agents maintaining `agentgate-relay`.

## Architecture
- Pure Web Standards / Cloudflare Workers ESM (`>=20`) with zero external runtime dependencies.
- `src/security.js`: Constant-time Bearer token & Slack HMAC-SHA256 verification, 300-second replay window, per-tenant/IP rate limiting, 128 KiB body bounds, and secret redaction.
- `src/store.js`: Per-tenant isolated approval store (`MemoryApprovalStore` + `KvApprovalStore`) with single-use SHA-256 fingerprint consumption and hash-chained JSONL audit ledger.
- `src/slack.js`: Slack Block Kit interactive approval card builder, HMAC-verified interaction parser, and redirect-free HTTPS webhook dispatcher.
- `src/worker.js`: Cloudflare Worker fetch router with explicit route access policies, safe production error responses (zero stack traces), and static `ASSETS` fallback.
- `web/`: Client-side SaaS landing page and interactive Slack HITL Approval Simulator (`CSP: connect-src 'none'`, zero external CDN links).

## Verification Commands
```bash
npm test
npm run check
```

## Hard Guardrails
- Keep zero external runtime dependencies in `package.json`.
- Never log, return, or commit real secrets, API tokens, signing secrets, or stack traces.
- Every protected `/v1/*` route must authenticate server-side and enforce strict `tenantId` isolation.
- Never widen `web/_headers` CSP beyond `connect-src 'none'`.
- Run `npm run check` before committing any change.
