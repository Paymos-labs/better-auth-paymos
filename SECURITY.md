# Security Policy

## Supported Versions

| Version | Supported |
| --- | --- |
| `2.x` | Yes |

## Reporting a Vulnerability

If you discover a security vulnerability in `@paymos/better-auth`, email **security@paymos.io** with reproduction steps and affected version details. Please do not disclose vulnerabilities publicly before maintainers have had an opportunity to investigate and release a fix.

## Security Design and Invariants

- **Zero runtime dependencies:** `@paymos/better-auth` ships with `"dependencies": {}`, using only Node.js built-in modules (`node:crypto` and native `fetch`) with `better-auth` declared strictly as a peer dependency (`^1.0.0`).
- **Session-bound invoice routes and fail-closed IDOR defense:** `POST /paymos/invoices`, `GET /paymos/invoices/:id`, and `POST /paymos/invoices/:id/cancel` enforce authentication via Better Auth's `sessionMiddleware` (or a mandatory explicit `authorize` hook when `requireSession: false`). By default, `POST /paymos/invoices` binds `client_id` to `session.user.id` and rejects mismatched caller-supplied `client_id` values with HTTP `403` RFC 9457 `ProblemDetails`. Both `GET /paymos/invoices/:id` and `POST /paymos/invoices/:id/cancel` enforce fail-closed ownership (`invoice.order.client_id === expectedOwnerId`, rejecting foreign and unowned invoices before checkout URL checks or upstream cancellation) unless explicitly permitted via `allowCrossUserInvoiceAccess: true` or `{ allowed: true, allowCrossUser: true }` from `authorize`.
- **Server-side pricing enforcement:** `POST /paymos/invoices` fails closed with HTTP `403 open_amount_not_allowed` unless `resolveInvoice` computes the authoritative invoice payload on the server or `allowOpenAmounts: true` explicitly opts into browser-supplied amounts.
- **Strict request validation:** `POST /paymos/invoices` enforces the exact 8-field `CreateInvoiceRequest` allowlist (`project_id` matching `prj_*`, `amount`, `currency`, `external_order_id` rejecting `wgt_*`, optional `network`, `customer_fee_percent`, `client_id`, `products`) and rejects unknown fields (such as `description` or `callback_url`) fail-closed.
- **Locked API origin and route/scope enforcement:** `PaymosApiClient` locks API calls to `https://api.paymos.io` (loopback `http://127.0.0.1` and `http://[::1]` require explicit test-only `allowLoopbackHttp: true`). Request signing enforces lowercase key/secret pairing (`pk_live_*`/`rk_live_*` + `sk_live_*`, `pk_test_*`/`rk_test_*` + `sk_test_*`), rejects `wgt_*` keys, keeps `GET /v1/time` unsigned, restricts `/v1/balances`, `/v1/withdrawals*`, and `/v1/sandbox/withdrawals*` to `rk_*` payout keys, restricts invoice/channel/refund routes to `pk_*` payment keys, and restricts `/v1/sandbox/*` to test keys on both raw and multi-pass percent-decoded lowercase paths.
- **Hardened HTTP transport:** Redirects are never followed (`redirect: "manual"` with fail-closed `3xx` refusal). A single monotonic deadline spans headers, body streaming (`reader.cancel()` on stall), and retries, with bounded response sizing and prototype-safe JSON parsing.
- **Constant-time webhook verification:** `POST /paymos/webhook` reads raw bytes bounded at `<= 1 MiB` (`1_048_576` bytes), validates RFC 9110 header names, accepts ONLY the canonical `X-Webhook-Signature` header (rejecting duplicates and non-canonical aliases), evaluates every `(secret, v1)` pair via `crypto.timingSafeEqual` with zero early exit, supports zero-downtime dual-secret rotation (`webhookSecret` + `previousWebhookSecret`), and enforces a configurable `0..86400s` replay window.
- **Hosted Checkout URL allowlist:** Returned `payment_url` values are verified strictly against `https://checkout.paymos.io/invoice/{id}` and `https://pay.paymos.io/i/{id}` before being returned to clients.
- **RFC 9457 error envelopes and linear secret redaction:** All plugin error responses emit RFC 9457 `ProblemDetails` (`application/problem+json; charset=utf-8`, `X-Content-Type-Options: nosniff`, `Cache-Control: no-store`) with zero raw exception message leaks. `redactPaymosSecrets` runs in linear `O(N)` time across raw and multi-pass decoded escapes (defeating Pass-0 prefix blinding) with surrogate-safe truncation.
