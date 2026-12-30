# `@paymos/better-auth`

Zero-runtime-dependency [Better Auth](https://www.better-auth.com/docs/plugins/community-plugins) plugin for [Paymos](https://paymos.io) custodial crypto payments — authenticated invoice creation, retrieval, and cancellation bound to Better Auth sessions, constant-time `X-Webhook-Signature` verification with zero-downtime secret rotation, RFC 9457 `ProblemDetails` error responses, and a browser-safe Better Auth client plugin.

## Product Scope

- **Model:** Custodial crypto payment processor with unified double-entry merchant balances per asset kept separately in the Paymos ledger. No card processing, no bank off-ramps, no forced conversion, and no rolling reserves.
- **Supported Assets:** 4 stablecoins (`USDT`, `USDC`, `USD1`, `DAI`, 2 invoice decimal places) and gold-backed `XAUT` (6 invoice decimal places).
- **Supported Networks:** 13 mainnet deposit networks (`TRC20`, `ERC20`, `BEP20`, `POLYGON`, `ARBITRUM`, `OPTIMISM`, `BASE`, `TON`, `AVAX`, `SOL`, `NEAR`, `SUI`, `PLASMA`) and 11 withdrawal networks (`NEAR` and `SUI` are deposit-only).
- **Invoice Pricing Currencies:** 5 crypto assets and 45 ISO 4217 fiat currencies (`0` decimals for `JPY`, `KRW`, `VND`, `CLP`; `3` decimals for `BHD`, `KWD`; `2` decimals for the remaining 39).
- **Pricing:** Standard **1.0%** incoming processing fee per settled incoming transfer (floored/rounded down; configurable 0–100% payer pass-through), reduced down to **0.3%** on request for high-volume merchants. No Paymos withdrawal commission (disclosed subsidised network fee only). See [Paymos Pricing](https://paymos.io/pricing).
- **Onboarding:** Self-serve onboarding with no KYC/KYB gating Sandbox or Production at sign-up.
- **Single Shared API Host:** Both Production (`pk_live_*` / `rk_live_*`) and Sandbox (`pk_test_*` / `rk_test_*`) run on `https://api.paymos.io`.

## Installation

```bash
npm install @paymos/better-auth better-auth
```

Requires **Node.js >= 20** and `better-auth` `^1.0.0`. `@paymos/better-auth` has **zero runtime npm dependencies** (`"dependencies": {}`).

## Quick Start

### 1. Server Setup (`auth.ts`)

```ts
import { betterAuth } from "better-auth";
import { paymos, PaymosValidationError } from "@paymos/better-auth";

const PLANS = {
  pro_monthly: { title: "Pro Monthly", amount: "49.99", currency: "USD" },
} as const;

export const auth = betterAuth({
  database: /* your Better Auth adapter */,
  plugins: [
    paymos({
      apiKey: process.env.PAYMOS_API_KEY!, // pk_test_* or pk_live_*
      apiSecret: process.env.PAYMOS_API_SECRET!, // sk_test_* or sk_live_*
      defaultProjectId: process.env.PAYMOS_PROJECT_ID, // prj_*
      webhookSecret: process.env.PAYMOS_WEBHOOK_SECRET, // whsec_*
      previousWebhookSecret: process.env.PAYMOS_WEBHOOK_PREVIOUS_SECRET, // optional rotation secret
      resolveInvoice: async ({ session, input }) => {
        const plan = PLANS[input.planId as keyof typeof PLANS];
        if (!plan) {
          throw new PaymosValidationError("Unknown planId.", { field: "planId" });
        }
        return {
          amount: plan.amount,
          currency: plan.currency,
          external_order_id: `order_${session!.user.id}_${crypto.randomUUID()}`,
          products: [{ title: plan.title, quantity: 1, unit_amount: plan.amount }],
        };
      },
      onInvoicePaid: async (event) => {
        // Verify event.data.order.amount and event.data.order.currency against your stored order
        // before provisioning access idempotently using event.event_id
        console.log("Invoice settled:", event.data.invoice_id);
      },
      onEvent: async (event) => {
        // Optional catch-all listener for all 18 canonical Paymos webhook events
      },
    }),
  ],
});
```

> **Server-side pricing (fail-closed):** `POST /paymos/invoices` rejects browser-supplied amounts with `403 open_amount_not_allowed` by default. Supply `resolveInvoice` so your server computes `amount`, `currency`, `external_order_id`, and `products` from your own catalog/order record, or set `allowOpenAmounts: true` explicitly for donations and open-amount payments.

### 2. Client Setup (`auth-client.ts`)

Import `paymosClient` from the browser-safe `@paymos/better-auth/client` subpath (zero Node built-ins):

```ts
import { createAuthClient } from "better-auth/client";
import { paymosClient } from "@paymos/better-auth/client";

export const authClient = createAuthClient({
  baseURL: "https://your-app.example",
  plugins: [paymosClient()],
});

// Send only an opaque catalog/order identifier; the server resolves the price via resolveInvoice
const { data: invoice, error } = await authClient.paymos.createInvoice({
  planId: "pro_monthly",
});

// Redirect the payer to the verified Paymos Hosted Checkout URL
if (invoice) {
  window.location.assign(invoice.payment_url);
}
```

## Registered Better Auth Endpoints

All routes are mounted under your Better Auth `basePath` (default `/api/auth`):

| Method & Path | Auth | Behavior |
| --- | --- | --- |
| `POST /paymos/invoices` | Better Auth `sessionMiddleware` (or custom `authorize`) | Fail-closed by default (`403 open_amount_not_allowed`) unless `resolveInvoice` computes the invoice server-side or `allowOpenAmounts: true` opts into browser-supplied amounts. Validates the strict 8-field `CreateInvoiceRequest` allowlist (`project_id` `prj_*`, `amount`, `currency`, `external_order_id` rejecting `wgt_*`, optional `network`, `customer_fee_percent`, `client_id`, `products`), binds `client_id` to `session.user.id` unless explicitly allowed, rejects unknown fields, signs `POST /v1/invoices` via HMAC-SHA256, and verifies `payment_url`. |
| `GET /paymos/invoices/:id` | Better Auth `sessionMiddleware` (or custom `authorize`) | Fetches `GET /v1/invoices/{id}`, enforces fail-closed ownership (`order.client_id === expectedOwnerId`, rejecting foreign and unowned invoices unless `allowCrossUserInvoiceAccess: true` or `{ allowed: true, allowCrossUser: true }` from `authorize`), and validates `payment_url` strictly against `https://checkout.paymos.io/invoice/{id}` and `https://pay.paymos.io/i/{id}`. |
| `POST /paymos/invoices/:id/cancel` | Better Auth `sessionMiddleware` (or custom `authorize`) | Validates `reason` (1–500 characters, rejecting unknown fields), enforces the same fail-closed invoice ownership check before upstream cancellation (unless `allowCrossUserInvoiceAccess: true` or `{ allowed: true, allowCrossUser: true }` from `authorize`), and sends `POST /v1/invoices/{id}/cancel` with `{"reason": "..."}`. |
| `POST /paymos/webhook` | Public (HMAC-SHA256 verified) | Reads raw body bytes bounded `<= 1 MiB` (`1_048_576` bytes), verifies `X-Webhook-Signature` in constant time (`crypto.timingSafeEqual`) with dual-secret rotation and `0..86400s` replay tolerance, and dispatches typed event hooks. |

All error responses from plugin endpoints emit canonical **RFC 9457 `ProblemDetails`** (`Content-Type: application/problem+json; charset=utf-8`, `X-Content-Type-Options: nosniff`, `Cache-Control: no-store`, `type: https://paymos.io/docs/errors/codes#<code>`).

## Standalone Server & Utility Exports

Every core primitive is also exported directly for server routes, workers, and tests:

- `PaymosApiClient` — Locked `https://api.paymos.io` API client with canonical HMAC-SHA256 signing, unsigned `GET /v1/time`, redirect refusal (`redirect: "manual"`), monotonic timeout across headers and streaming body reads, bounded response size, and retry handling.
- `signPaymosRequest` — Canonical `Authorization: HMAC-SHA256 {api_key}:{base64_sig}` + `X-Request-Timestamp` signer (`""` body hash for empty bodies, RFC 3986 encode-before-sort queries, route-vs-scope/environment validation).
- `verifyPaymosWebhook` / `verifyPaymosWebhookSignature` — Constant-time `X-Webhook-Signature` verifier supporting dual-secret rotation, RFC 9110 header name validation, replay windows `0..86400s`, and 1 MiB payload caps.
- `validateCheckoutUrl` — Strict Hosted Checkout URL allowlist validator (`https://checkout.paymos.io/invoice/{id}` and `https://pay.paymos.io/i/{id}`).
- `redactPaymosSecrets` / `redactAndTruncate` — Linear `O(N)` multi-pass secret redactor with surrogate-safe truncation.
- `PaymosProblemDetails` — Immutable RFC 9457 `ProblemDetails` model and response builder.
- `PAYMOS_CATALOG` — Frozen catalog of Paymos assets, decimals, networks, 45 fiat currencies, 9 invoice statuses, and 18 webhook events.

## Documentation & Links

- [Paymos Overview](https://paymos.io/docs/overview)
- [Paymos Server SDKs](https://paymos.io/docs/server-sdks)
- [Paymos Webhooks](https://paymos.io/docs/webhooks)
- [Paymos Webhook Signature Verification](https://paymos.io/docs/webhooks/verify)
- [Supported Currencies and Networks](https://paymos.io/docs/supported-currencies)
- [Sandbox Testing Guide](https://paymos.io/docs/testing)
- [Paymos Error Codes](https://paymos.io/docs/errors/codes)
- [Paymos Pricing](https://paymos.io/pricing)
- [Source Repository](https://github.com/Paymos-labs/better-auth-paymos)
- [Issue Tracker](https://github.com/Paymos-labs/better-auth-paymos/issues)
- [Security Policy](https://github.com/Paymos-labs/better-auth-paymos/blob/main/SECURITY.md)
- [Changelog](https://github.com/Paymos-labs/better-auth-paymos/blob/main/CHANGELOG.md)
- [MIT License](https://github.com/Paymos-labs/better-auth-paymos/blob/main/LICENSE)

## License

MIT © 2026 Paymos Labs.
