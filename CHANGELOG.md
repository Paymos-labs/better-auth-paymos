# Changelog

All notable changes to `@paymos/better-auth` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.0.5] - 2027-01-01

- fix(plugins): enable npm OIDC trusted publishing across 28 npm packages [release:patch]
- ci(plugins): add npm OIDC publish workflows for 28 live npm packages

## [1.0.4] - 2027-01-01

- fix(plugins): enforce fail-closed auth, refund/lock guards, and invoice ownership across 23 plugins

## [1.0.3] - 2026-12-31

- fix(ecosystem): fix remaining 4 Tier-2 CI failures (better-auth, datocms, frappe, raycast)

## [1.0.2] - 2026-12-31

- fix(ecosystem): fix lockfile-less CI workflows, dynamic SemVer assertions, and canonical contract SHA-256 across 25 Tier-2 mirrors

## [1.0.1] - 2026-12-30

- fix(plugins,sdks): harden webhook env parity, retry storms, SSRF, redirects & release scripts (Waves 3-10)

## [1.0.0] - 2026-12-19

### Added

- Better Auth v1.x server plugin `paymos(options)` registering:
  - `POST /paymos/invoices` (authenticated via `sessionMiddleware` or configurable `authorize` hook; binds `client_id` to `session.user.id`; enforces strict 8-field `CreateInvoiceRequest` allowlist)
  - `GET /paymos/invoices/:id` (authenticated; fetches via `GET /v1/invoices/{id}`, enforces fail-closed ownership rejecting foreign and unowned invoices unless `allowCrossUserInvoiceAccess: true` or `{ allowed: true, allowCrossUser: true }` from `authorize`, and validates Hosted Checkout `payment_url` against `https://checkout.paymos.io/invoice/{id}` and `https://pay.paymos.io/i/{id}`)
  - `POST /paymos/invoices/:id/cancel` (authenticated; requires `reason` 1..500 characters, enforces fail-closed ownership before upstream cancellation unless cross-user access is explicitly allowed, and sends `{"reason": "..."}`)
  - `POST /paymos/webhook` (public; bounded `<= 1 MiB` raw body, constant-time `X-Webhook-Signature` verification with dual-secret rotation and `0..86400s` replay tolerance, typed event hooks, RFC 9457 `ProblemDetails`)
- Browser-safe Better Auth client plugin `paymosClient()` exported from both `@paymos/better-auth` and `@paymos/better-auth/client`.
- Standalone zero-dependency helpers: `PaymosApiClient`, `signPaymosRequest`, `verifyPaymosWebhook`, `validateCheckoutUrl`, `redactPaymosSecrets`, `PaymosProblemDetails`, and `PAYMOS_CATALOG`.
- Full 20/20 Paymos SDK conformance vector coverage, security test suite, and live Better Auth v1.x runtime integration tests.
- Community Plugins catalog submission snippet in `registry-entry/community-plugin-snippet.ts`.
