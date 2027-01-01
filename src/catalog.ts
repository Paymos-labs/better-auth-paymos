/**
 * Browser-safe Paymos catalog constants, asset/network/fiat allowlists,
 * Better Auth error code registry, and type guards.
 *
 * Source of truth: Paymos Merchant API v1 contract (`https://api.paymos.io`).
 */

export const PACKAGE_VERSION = "1.0.4" as const;

/** Single shared Paymos Merchant API host for both Sandbox (`pk_test_*`/`rk_test_*`) and Production (`pk_live_*`/`rk_live_*`). */
export const PAYMOS_API_BASE_URL = "https://api.paymos.io" as const;

/** Canonical Paymos Hosted Checkout origin (`https://checkout.paymos.io/invoice/{id}`). */
export const PAYMOS_CHECKOUT_ORIGIN = "https://checkout.paymos.io" as const;

/** Canonical Paymos short Hosted Checkout origin (`https://pay.paymos.io/i/{id}`). */
export const PAYMOS_PAY_ORIGIN = "https://pay.paymos.io" as const;

/** Canonical Paymos Merchant Dashboard origin. */
export const PAYMOS_APP_ORIGIN = "https://app.paymos.io" as const;

/** Canonical Paymos RFC 9457 ProblemDetails `type` base URI. */
export const PAYMOS_PROBLEM_TYPE_BASE = "https://paymos.io/docs/errors/codes#" as const;

/** Canonical unsigned system-time endpoint path. */
export const PAYMOS_TIME_PATH = "/v1/time" as const;

/** Canonical HTTP Authorization scheme for signed Paymos Merchant API requests. */
export const PAYMOS_AUTH_SCHEME = "HMAC-SHA256" as const;

/** Canonical request timestamp header for signed Paymos Merchant API requests. */
export const PAYMOS_REQUEST_TIMESTAMP_HEADER = "X-Request-Timestamp" as const;

/** Canonical webhook HMAC signature header (`t={unix},v1={64-lower-hex}[,v1=...]`). */
export const PAYMOS_WEBHOOK_SIGNATURE_HEADER = "X-Webhook-Signature" as const;

/** Canonical User-Agent string with the required `paymos-` prefix. */
export const PAYMOS_USER_AGENT = `paymos-better-auth/${PACKAGE_VERSION}` as const;

/** Transport and webhook safety bounds. */
export const DEFAULT_TIMEOUT_MS = 15_000;
export const MIN_TIMEOUT_MS = 100;
export const MAX_TIMEOUT_MS = 60_000;
export const DEFAULT_MAX_RETRIES = 2;
export const MAX_RETRIES_LIMIT = 10;
export const DEFAULT_BASE_DELAY_MS = 150;
export const DEFAULT_MAX_RETRY_DELAY_MS = 30_000;
export const DEFAULT_MAX_RESPONSE_BYTES = 10 * 1024 * 1024; // 10 MiB
export const DEFAULT_MAX_REQUEST_BODY_BYTES = 262_144; // 256 KiB for JSON API calls
export const DEFAULT_WEBHOOK_TOLERANCE_SECONDS = 300;
export const MIN_WEBHOOK_TOLERANCE_SECONDS = 0;
export const MAX_WEBHOOK_TOLERANCE_SECONDS = 86_400;
export const MAX_WEBHOOK_HEADER_BYTES = 4_096;
export const MAX_WEBHOOK_SIGNATURES = 16;
export const MAX_WEBHOOK_PAYLOAD_BYTES = 1_048_576; // 1 MiB
export const DEFAULT_WEBHOOK_BODY_READ_TIMEOUT_MS = 15_000;
export const MAX_ROTATION_SECRETS = 8;
export const MIN_UNIX_TIMESTAMP_SECONDS = 1;
export const MAX_UNIX_TIMESTAMP_SECONDS = 253_402_300_799; // 9999-12-31T23:59:59Z

/**
 * Supported Paymos stablecoins (4 assets, 2 invoice decimal places).
 * Gold-backed `XAUT` is tracked separately in {@link PAYMOS_GOLD_BACKED_ASSETS}.
 */
export const PAYMOS_STABLECOINS = Object.freeze(["USDT", "USDC", "USD1", "DAI"] as const);

/** Supported Paymos gold-backed asset (1 asset, 6 invoice decimal places). */
export const PAYMOS_GOLD_BACKED_ASSETS = Object.freeze(["XAUT"] as const);

/**
 * All 5 accepted Paymos crypto assets:
 * 4 stablecoins (`USDT`, `USDC`, `USD1`, `DAI`) and gold-backed `XAUT`.
 */
export const PAYMOS_CRYPTO_ASSETS = Object.freeze([
  ...PAYMOS_STABLECOINS,
  ...PAYMOS_GOLD_BACKED_ASSETS,
] as const);

/** Canonical invoice decimal precision per crypto asset (2dp stablecoins, 6dp gold-backed XAUT). */
export const PAYMOS_ASSET_DECIMALS = Object.freeze({
  USDT: 2,
  USDC: 2,
  USD1: 2,
  DAI: 2,
  XAUT: 6,
} as const);

/** All 13 mainnet networks supported for deposits (invoices). */
export const PAYMOS_DEPOSIT_NETWORKS = Object.freeze([
  "TRC20",
  "ERC20",
  "BEP20",
  "POLYGON",
  "ARBITRUM",
  "OPTIMISM",
  "BASE",
  "TON",
  "AVAX",
  "SOL",
  "NEAR",
  "SUI",
  "PLASMA",
] as const);

/**
 * All 11 mainnet networks supported for withdrawals and Payment Channels.
 * `NEAR` and `SUI` are deposit-only and are excluded from withdrawal routes.
 */
export const PAYMOS_WITHDRAWAL_NETWORKS = Object.freeze([
  "TRC20",
  "ERC20",
  "BEP20",
  "POLYGON",
  "ARBITRUM",
  "OPTIMISM",
  "BASE",
  "TON",
  "AVAX",
  "SOL",
  "PLASMA",
] as const);

/** Mainnet networks accepted for invoice deposits only (excluded from withdrawals). */
export const PAYMOS_DEPOSIT_ONLY_NETWORKS = Object.freeze(["NEAR", "SUI"] as const);

/**
 * Exact 45 ISO 4217 fiat currencies supported for Paymos invoice pricing,
 * mapped to minor-unit decimal places (4 zero-decimal, 2 three-decimal, 39 two-decimal).
 */
export const PAYMOS_FIAT_MINOR_UNITS = Object.freeze({
  // Zero-decimal fiat currencies (4)
  JPY: 0,
  KRW: 0,
  VND: 0,
  CLP: 0,
  // Three-decimal fiat currencies (2)
  BHD: 3,
  KWD: 3,
  // Two-decimal fiat currencies (39)
  USD: 2,
  EUR: 2,
  GBP: 2,
  CHF: 2,
  CAD: 2,
  AUD: 2,
  NZD: 2,
  PLN: 2,
  CZK: 2,
  DKK: 2,
  SEK: 2,
  NOK: 2,
  HUF: 2,
  RUB: 2,
  UAH: 2,
  GEL: 2,
  CNY: 2,
  HKD: 2,
  INR: 2,
  IDR: 2,
  MYR: 2,
  PHP: 2,
  THB: 2,
  PKR: 2,
  SGD: 2,
  BRL: 2,
  MXN: 2,
  ARS: 2,
  TRY: 2,
  AED: 2,
  ILS: 2,
  NGN: 2,
  ZAR: 2,
  BDT: 2,
  BMD: 2,
  LKR: 2,
  MMK: 2,
  SAR: 2,
  TWD: 2,
} as const);

/** All 45 supported ISO 4217 fiat currency codes. */
export const PAYMOS_FIAT_CURRENCIES: readonly PaymosFiatCurrency[] = Object.freeze(
  Object.keys(PAYMOS_FIAT_MINOR_UNITS) as PaymosFiatCurrency[],
);

/** Zero-decimal ISO 4217 fiat currencies (4). */
export const PAYMOS_ZERO_DECIMAL_FIAT_CURRENCIES = Object.freeze([
  "JPY",
  "KRW",
  "VND",
  "CLP",
] as const);

/** Three-decimal ISO 4217 fiat currencies (2). */
export const PAYMOS_THREE_DECIMAL_FIAT_CURRENCIES = Object.freeze(["BHD", "KWD"] as const);

/** All 50 supported invoice pricing currencies (5 crypto assets + 45 ISO 4217 fiats). */
export const PAYMOS_CURRENCIES = Object.freeze([
  ...PAYMOS_CRYPTO_ASSETS,
  ...PAYMOS_FIAT_CURRENCIES,
] as const);

/** Combined decimal precision map for all 50 supported Paymos currencies. */
export const PAYMOS_CURRENCY_DECIMALS = Object.freeze({
  ...PAYMOS_ASSET_DECIMALS,
  ...PAYMOS_FIAT_MINOR_UNITS,
} as const);

/** All 9 canonical Paymos invoice statuses. */
export const PAYMOS_INVOICE_STATUSES = Object.freeze([
  "awaiting_client",
  "awaiting_payment",
  "confirming",
  "underpaid_waiting",
  "paid",
  "paid_over",
  "underpaid",
  "expired",
  "cancelled",
] as const);

/** Terminal invoice statuses (5). */
export const PAYMOS_TERMINAL_INVOICE_STATUSES = Object.freeze([
  "paid",
  "paid_over",
  "underpaid",
  "expired",
  "cancelled",
] as const);

/** Canonical Paymos withdrawal statuses (7). */
export const PAYMOS_WITHDRAWAL_STATUSES = Object.freeze([
  "created",
  "pending_review",
  "signed",
  "cancelling",
  "completed",
  "failed",
  "cancelled",
] as const);

/** Server-calculated invoice refund modes. */
export const PAYMOS_REFUND_MODES = Object.freeze(["full", "overpayment"] as const);

/** Sandbox invoice simulation stages. */
export const PAYMOS_SIMULATE_INVOICE_STAGES = Object.freeze([
  "paid",
  "overpaid",
  "underpay",
  "cancel",
  "paid_late",
] as const);

/** Sandbox refund simulation terminal statuses. */
export const PAYMOS_SIMULATE_REFUND_STATUSES = Object.freeze([
  "completed",
  "failed",
  "cancelled",
] as const);

/** Sandbox payment-channel deposit simulation stages. */
export const PAYMOS_SIMULATE_DEPOSIT_STAGES = Object.freeze([
  "confirming",
  "reorged",
  "confirmed",
] as const);

/** Invoice webhook event types (9). */
export const PAYMOS_INVOICE_WEBHOOK_EVENTS = Object.freeze([
  "invoice.awaiting_payment",
  "invoice.confirming",
  "invoice.underpaid_waiting",
  "invoice.paid",
  "invoice.paid_over",
  "invoice.underpaid",
  "invoice.expired",
  "invoice.cancelled",
  "invoice.paid_late",
] as const);

/** Withdrawal webhook event types (6 — also emitted for invoice refunds with `data.type === "refund"`). */
export const PAYMOS_WITHDRAWAL_WEBHOOK_EVENTS = Object.freeze([
  "withdrawal.created",
  "withdrawal.processing",
  "withdrawal.completed",
  "withdrawal.failed",
  "withdrawal.cancelled",
  "withdrawal.completion_rewound",
] as const);

/** Payment channel deposit webhook event types (3). */
export const PAYMOS_PAYMENT_CHANNEL_WEBHOOK_EVENTS = Object.freeze([
  "payment_channel.deposit.confirming",
  "payment_channel.deposit.reorged",
  "payment_channel.deposit.confirmed",
] as const);

/** All 18 canonical Paymos webhook event types. */
export const PAYMOS_WEBHOOK_EVENTS = Object.freeze([
  ...PAYMOS_INVOICE_WEBHOOK_EVENTS,
  ...PAYMOS_WITHDRAWAL_WEBHOOK_EVENTS,
  ...PAYMOS_PAYMENT_CHANNEL_WEBHOOK_EVENTS,
] as const);

/** Canonical Paymos HTTP status-to-error category mapping from the SDK conformance contract. */
export const PAYMOS_HTTP_ERROR_CATEGORIES = Object.freeze({
  400: "validation",
  401: "authentication",
  403: "permission",
  404: "not_found",
  409: "conflict",
  410: "gone",
  429: "rate_limit",
  500: "server",
  503: "unavailable",
} as const);

/** Canonical Better Auth plugin error code definitions exposed via `$ERROR_CODES`. */
export const PAYMOS_ERROR_CODES = Object.freeze({
  UNAUTHORIZED: Object.freeze({
    code: "UNAUTHORIZED",
    message: "Authentication is required for this Paymos endpoint.",
  }),
  FORBIDDEN: Object.freeze({
    code: "FORBIDDEN",
    message: "You are not authorized to perform this Paymos operation.",
  }),
  FORBIDDEN_CLIENT_ID: Object.freeze({
    code: "FORBIDDEN_CLIENT_ID",
    message: "client_id must match the authenticated user session.",
  }),
  OPEN_AMOUNT_NOT_ALLOWED: Object.freeze({
    code: "OPEN_AMOUNT_NOT_ALLOWED",
    message: "Browser-supplied invoice amounts are disabled unless resolveInvoice or allowOpenAmounts is configured.",
  }),
  VALIDATION_FAILED: Object.freeze({
    code: "VALIDATION_FAILED",
    message: "Request validation failed.",
  }),
  UNKNOWN_FIELD: Object.freeze({
    code: "UNKNOWN_FIELD",
    message: "Request contains an unsupported field.",
  }),
  INVALID_JSON: Object.freeze({
    code: "INVALID_JSON",
    message: "Request body must be valid JSON.",
  }),
  UNSAFE_JSON_PAYLOAD: Object.freeze({
    code: "UNSAFE_JSON_PAYLOAD",
    message: "Request body contains forbidden object keys.",
  }),
  UNSUPPORTED_MEDIA_TYPE: Object.freeze({
    code: "UNSUPPORTED_MEDIA_TYPE",
    message: "Content-Type must be application/json.",
  }),
  PAYLOAD_TOO_LARGE: Object.freeze({
    code: "PAYLOAD_TOO_LARGE",
    message: "Request body exceeds the maximum allowed byte size.",
  }),
  REQUEST_TIMEOUT: Object.freeze({
    code: "REQUEST_TIMEOUT",
    message: "Timed out while reading the request body.",
  }),
  MISSING_SIGNATURE: Object.freeze({
    code: "MISSING_SIGNATURE",
    message: "Missing X-Webhook-Signature header.",
  }),
  MALFORMED_SIGNATURE_HEADER: Object.freeze({
    code: "MALFORMED_SIGNATURE_HEADER",
    message: "Malformed or non-canonical webhook signature header.",
  }),
  TIMESTAMP_SKEW: Object.freeze({
    code: "TIMESTAMP_SKEW",
    message: "Webhook timestamp is outside the allowed replay tolerance window.",
  }),
  INVALID_SIGNATURE: Object.freeze({
    code: "INVALID_SIGNATURE",
    message: "Webhook signature verification failed.",
  }),
  WEBHOOK_HANDLER_ERROR: Object.freeze({
    code: "WEBHOOK_HANDLER_ERROR",
    message: "Webhook event handler failed.",
  }),
  UNTRUSTED_CHECKOUT_URL: Object.freeze({
    code: "UNTRUSTED_CHECKOUT_URL",
    message: "Upstream invoice payment_url failed Hosted Checkout allowlist validation.",
  }),
  PAYMOS_NOT_CONFIGURED: Object.freeze({
    code: "PAYMOS_NOT_CONFIGURED",
    message: "Paymos API credentials are not configured on the server plugin.",
  }),
  UPSTREAM_ERROR: Object.freeze({
    code: "UPSTREAM_ERROR",
    message: "Paymos API request failed.",
  }),
} as const);

/** Frozen canonical Paymos product and protocol catalog. */
export const PAYMOS_CATALOG = Object.freeze({
  model: "custodial" as const,
  apiBaseUrl: PAYMOS_API_BASE_URL,
  checkoutOrigins: Object.freeze([PAYMOS_CHECKOUT_ORIGIN, PAYMOS_PAY_ORIGIN] as const),
  appOrigin: PAYMOS_APP_ORIGIN,
  authScheme: PAYMOS_AUTH_SCHEME,
  requestTimestampHeader: PAYMOS_REQUEST_TIMESTAMP_HEADER,
  webhookSignatureHeader: PAYMOS_WEBHOOK_SIGNATURE_HEADER,
  problemTypeBase: PAYMOS_PROBLEM_TYPE_BASE,
  fees: Object.freeze({
    incomingStandardPercent: "1.0%" as const,
    incomingHighVolumeFloorPercent: "0.3%" as const,
    payerPassThroughRange: "0-100%" as const,
    withdrawalPaymosCommission: "None (disclosed subsidised network fee only)" as const,
  }),
  onboarding:
    "Self-serve onboarding with no KYC/KYB gating Sandbox or Production at sign-up." as const,
  assetsSummary: "4 stablecoins (USDT, USDC, USD1, DAI) and gold-backed XAUT" as const,
  stablecoins: PAYMOS_STABLECOINS,
  goldBackedAssets: PAYMOS_GOLD_BACKED_ASSETS,
  cryptoAssets: PAYMOS_CRYPTO_ASSETS,
  assetDecimals: PAYMOS_ASSET_DECIMALS,
  depositNetworks: PAYMOS_DEPOSIT_NETWORKS,
  withdrawalNetworks: PAYMOS_WITHDRAWAL_NETWORKS,
  depositOnlyNetworks: PAYMOS_DEPOSIT_ONLY_NETWORKS,
  fiatCurrencies: PAYMOS_FIAT_CURRENCIES,
  fiatMinorUnits: PAYMOS_FIAT_MINOR_UNITS,
  zeroDecimalFiatCurrencies: PAYMOS_ZERO_DECIMAL_FIAT_CURRENCIES,
  threeDecimalFiatCurrencies: PAYMOS_THREE_DECIMAL_FIAT_CURRENCIES,
  currencies: PAYMOS_CURRENCIES,
  currencyDecimals: PAYMOS_CURRENCY_DECIMALS,
  invoiceStatuses: PAYMOS_INVOICE_STATUSES,
  terminalInvoiceStatuses: PAYMOS_TERMINAL_INVOICE_STATUSES,
  withdrawalStatuses: PAYMOS_WITHDRAWAL_STATUSES,
  refundModes: PAYMOS_REFUND_MODES,
  webhookEvents: PAYMOS_WEBHOOK_EVENTS,
  invoiceWebhookEvents: PAYMOS_INVOICE_WEBHOOK_EVENTS,
  withdrawalWebhookEvents: PAYMOS_WITHDRAWAL_WEBHOOK_EVENTS,
  paymentChannelWebhookEvents: PAYMOS_PAYMENT_CHANNEL_WEBHOOK_EVENTS,
  httpErrorCategories: PAYMOS_HTTP_ERROR_CATEGORIES,
  docs: Object.freeze({
    overview: "https://paymos.io/docs/overview" as const,
    serverSdks: "https://paymos.io/docs/server-sdks" as const,
    webhooks: "https://paymos.io/docs/webhooks" as const,
    webhookVerify: "https://paymos.io/docs/webhooks/verify" as const,
    supportedCurrencies: "https://paymos.io/docs/supported-currencies" as const,
    testing: "https://paymos.io/docs/testing" as const,
    errorCodes: "https://paymos.io/docs/errors/codes" as const,
    pricing: "https://paymos.io/pricing" as const,
  }),
});

export type PaymosStablecoin = (typeof PAYMOS_STABLECOINS)[number];
export type PaymosGoldBackedAsset = (typeof PAYMOS_GOLD_BACKED_ASSETS)[number];
export type PaymosCryptoAsset = (typeof PAYMOS_CRYPTO_ASSETS)[number];
export type PaymosDepositNetwork = (typeof PAYMOS_DEPOSIT_NETWORKS)[number];
export type PaymosWithdrawalNetwork = (typeof PAYMOS_WITHDRAWAL_NETWORKS)[number];
export type PaymosDepositOnlyNetwork = (typeof PAYMOS_DEPOSIT_ONLY_NETWORKS)[number];
export type PaymosFiatCurrency = keyof typeof PAYMOS_FIAT_MINOR_UNITS;
export type PaymosFiatMinorUnit = (typeof PAYMOS_FIAT_MINOR_UNITS)[PaymosFiatCurrency];
export type PaymosCurrency = PaymosCryptoAsset | PaymosFiatCurrency;
export type PaymosInvoiceStatus = (typeof PAYMOS_INVOICE_STATUSES)[number];
export type PaymosTerminalInvoiceStatus = (typeof PAYMOS_TERMINAL_INVOICE_STATUSES)[number];
export type PaymosWithdrawalStatus = (typeof PAYMOS_WITHDRAWAL_STATUSES)[number];
export type PaymosRefundMode = (typeof PAYMOS_REFUND_MODES)[number];
export type PaymosSimulateInvoiceStage = (typeof PAYMOS_SIMULATE_INVOICE_STAGES)[number];
export type PaymosSimulateRefundStatus = (typeof PAYMOS_SIMULATE_REFUND_STATUSES)[number];
export type PaymosSimulateDepositStage = (typeof PAYMOS_SIMULATE_DEPOSIT_STAGES)[number];
export type PaymosInvoiceWebhookEventType = (typeof PAYMOS_INVOICE_WEBHOOK_EVENTS)[number];
export type PaymosWithdrawalWebhookEventType = (typeof PAYMOS_WITHDRAWAL_WEBHOOK_EVENTS)[number];
export type PaymosPaymentChannelWebhookEventType =
  (typeof PAYMOS_PAYMENT_CHANNEL_WEBHOOK_EVENTS)[number];
export type PaymosKnownWebhookEventType = (typeof PAYMOS_WEBHOOK_EVENTS)[number];
export type PaymosWebhookEventType = PaymosKnownWebhookEventType | (string & {});
export type PaymosHttpErrorCategory =
  (typeof PAYMOS_HTTP_ERROR_CATEGORIES)[keyof typeof PAYMOS_HTTP_ERROR_CATEGORIES];

const STABLECOIN_SET: ReadonlySet<string> = new Set(PAYMOS_STABLECOINS);
const GOLD_BACKED_SET: ReadonlySet<string> = new Set(PAYMOS_GOLD_BACKED_ASSETS);
const CRYPTO_ASSET_SET: ReadonlySet<string> = new Set(PAYMOS_CRYPTO_ASSETS);
const FIAT_CURRENCY_SET: ReadonlySet<string> = new Set(PAYMOS_FIAT_CURRENCIES);
const CURRENCY_SET: ReadonlySet<string> = new Set(PAYMOS_CURRENCIES);
const DEPOSIT_NETWORK_SET: ReadonlySet<string> = new Set(PAYMOS_DEPOSIT_NETWORKS);
const WITHDRAWAL_NETWORK_SET: ReadonlySet<string> = new Set(PAYMOS_WITHDRAWAL_NETWORKS);
const DEPOSIT_ONLY_NETWORK_SET: ReadonlySet<string> = new Set(PAYMOS_DEPOSIT_ONLY_NETWORKS);
const INVOICE_STATUS_SET: ReadonlySet<string> = new Set(PAYMOS_INVOICE_STATUSES);
const TERMINAL_INVOICE_STATUS_SET: ReadonlySet<string> = new Set(PAYMOS_TERMINAL_INVOICE_STATUSES);
const WEBHOOK_EVENT_SET: ReadonlySet<string> = new Set(PAYMOS_WEBHOOK_EVENTS);

export function isPaymosStablecoin(value: string): value is PaymosStablecoin {
  return STABLECOIN_SET.has(value);
}

export function isPaymosGoldBackedAsset(value: string): value is PaymosGoldBackedAsset {
  return GOLD_BACKED_SET.has(value);
}

export function isPaymosCryptoAsset(value: string): value is PaymosCryptoAsset {
  return CRYPTO_ASSET_SET.has(value);
}

export function isPaymosFiatCurrency(value: string): value is PaymosFiatCurrency {
  return FIAT_CURRENCY_SET.has(value);
}

export function isPaymosCurrency(value: string): value is PaymosCurrency {
  return CURRENCY_SET.has(value);
}

export function isPaymosDepositNetwork(value: string): value is PaymosDepositNetwork {
  return DEPOSIT_NETWORK_SET.has(value);
}

export function isPaymosWithdrawalNetwork(value: string): value is PaymosWithdrawalNetwork {
  return WITHDRAWAL_NETWORK_SET.has(value);
}

export function isPaymosDepositOnlyNetwork(value: string): value is PaymosDepositOnlyNetwork {
  return DEPOSIT_ONLY_NETWORK_SET.has(value);
}

export function isPaymosInvoiceStatus(value: string): value is PaymosInvoiceStatus {
  return INVOICE_STATUS_SET.has(value);
}

export function isPaymosTerminalInvoiceStatus(
  value: string,
): value is PaymosTerminalInvoiceStatus {
  return TERMINAL_INVOICE_STATUS_SET.has(value);
}

export function isPaymosWebhookEventType(value: string): value is PaymosKnownWebhookEventType {
  return WEBHOOK_EVENT_SET.has(value);
}

/**
 * Returns the canonical invoice decimal precision for any supported Paymos currency:
 * - `0` for `JPY`, `KRW`, `VND`, `CLP`
 * - `3` for `BHD`, `KWD`
 * - `2` for the remaining 39 ISO 4217 fiats and all 4 stablecoins (`USDT`, `USDC`, `USD1`, `DAI`)
 * - `6` for gold-backed `XAUT`
 * Returns `undefined` for unsupported currency codes.
 */
export function getPaymosCurrencyDecimals(currency: string): 0 | 2 | 3 | 6 | undefined {
  if (typeof currency !== "string") {
    return undefined;
  }
  const normalized = currency.trim().toUpperCase();
  if (!isPaymosCurrency(normalized)) {
    return undefined;
  }
  return PAYMOS_CURRENCY_DECIMALS[normalized];
}

export function getPaymosHttpErrorCategory(status: number): PaymosHttpErrorCategory | undefined {
  if (Object.prototype.hasOwnProperty.call(PAYMOS_HTTP_ERROR_CATEGORIES, status)) {
    return PAYMOS_HTTP_ERROR_CATEGORIES[status as keyof typeof PAYMOS_HTTP_ERROR_CATEGORIES];
  }
  return undefined;
}
