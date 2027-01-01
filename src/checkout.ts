import {
  getPaymosCurrencyDecimals,
  isPaymosCryptoAsset,
  isPaymosCurrency,
  isPaymosDepositNetwork,
  PAYMOS_CHECKOUT_ORIGIN,
  PAYMOS_PAY_ORIGIN,
} from "./catalog.js";
import {
  hasUnsafeOwnKeys,
  isWellFormedUtf8String,
  PaymosValidationError,
  redactAndTruncate,
  toAsciiLowerCase,
  type ProblemErrorItem,
} from "./problem.js";
import type {
  CancelInvoiceRequest,
  CreateInvoiceRequest,
  PaymosInvoiceProduct,
} from "./types.js";

const MAX_CHECKOUT_URL_LENGTH = 2_048;
const NON_PRINTABLE_OR_WHITESPACE_RE = /[^\x21-\x7e]/;
const CONTROL_CHAR_RE = /[\u0000-\u001f\u007f-\u009f\u2028\u2029]/;
const INVOICE_ID_SEGMENT_RE = /^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$/;
const PROJECT_ID_RE = /^prj_[A-Za-z0-9][A-Za-z0-9_-]{0,127}$/;
const STRICT_CHECKOUT_URL_RE =
  /^https:\/\/(?:(checkout\.paymos\.io)\/(invoice)|(pay\.paymos\.io)\/(i))\/([A-Za-z0-9][A-Za-z0-9_-]{0,127})$/;
const EMBEDDED_SECRET_PREFIX_RE = /(?:^|[-_])(?:(?:pk|rk|sk|rs)_(?:live|test)_|(?:whsec|wgt)_)/i;
const CANONICAL_DECIMAL_RE = /^(?:0|[1-9]\d{0,19})(?:\.(\d{1,18}))?$/;

/** Exact 8-field allowlist for `POST /v1/invoices` (`CreateInvoiceRequest`). */
export const ALLOWED_CREATE_INVOICE_FIELDS: ReadonlySet<string> = new Set([
  "project_id",
  "amount",
  "currency",
  "external_order_id",
  "network",
  "customer_fee_percent",
  "client_id",
  "products",
]);

/** Exact product line-item field allowlist per `contract.json` `products_wire`. */
export const ALLOWED_PRODUCT_ITEM_FIELDS: ReadonlySet<string> = new Set([
  "title",
  "description",
  "quantity",
  "unit_amount",
]);

/** Exact allowlist for `POST /v1/invoices/{id}/cancel`. */
export const ALLOWED_CANCEL_INVOICE_FIELDS: ReadonlySet<string> = new Set(["reason"]);

export type CheckoutUrlFailureReason =
  | "empty_url"
  | "url_too_long"
  | "invalid_characters"
  | "invalid_scheme"
  | "forbidden_backslash"
  | "forbidden_query"
  | "forbidden_fragment"
  | "forbidden_percent_encoding"
  | "forbidden_traversal"
  | "forbidden_userinfo"
  | "forbidden_port"
  | "forbidden_trailing_dot"
  | "unknown_host"
  | "invalid_path"
  | "invalid_invoice_id"
  | "malformed_url";

export type CheckoutUrlValidationResult =
  | {
      readonly valid: true;
      readonly url: string;
      readonly origin: typeof PAYMOS_CHECKOUT_ORIGIN | typeof PAYMOS_PAY_ORIGIN;
      readonly host: "checkout.paymos.io" | "pay.paymos.io";
      readonly pathPrefix: "/invoice/" | "/i/";
      readonly kind: "canonical" | "short";
      readonly invoiceId: string;
      readonly canonicalUrl: string;
    }
  | {
      readonly valid: false;
      readonly reason: CheckoutUrlFailureReason;
      readonly message: string;
    };

export interface ValidateCreateInvoiceOptions {
  readonly defaultProjectId?: string | undefined;
  readonly allowProjectIdOverride?: boolean | undefined;
}

/**
 * Validates a Paymos invoice identifier (`inv_*` or safe alphanumeric segment).
 */
export function validateInvoiceId(rawId: unknown): string {
  if (
    typeof rawId !== "string" ||
    !INVOICE_ID_SEGMENT_RE.test(rawId) ||
    EMBEDDED_SECRET_PREFIX_RE.test(rawId)
  ) {
    throw new PaymosValidationError("Invalid Paymos invoice_id.", {
      code: "invalid_invoice_id",
      field: "id",
    });
  }
  return rawId;
}

/**
 * Validates a Paymos project identifier (`prj_*`).
 */
export function validateProjectId(rawProjectId: unknown, field = "project_id"): string {
  if (
    typeof rawProjectId !== "string" ||
    !PROJECT_ID_RE.test(rawProjectId) ||
    EMBEDDED_SECRET_PREFIX_RE.test(rawProjectId)
  ) {
    throw new PaymosValidationError('project_id must match the canonical "prj_*" format.', {
      code: "invalid_project_id",
      field,
    });
  }
  return rawProjectId;
}

/**
 * Strictly validates a Paymos Hosted Checkout URL against the canonical allowlist:
 * - `https://checkout.paymos.io/invoice/{id}`
 * - `https://pay.paymos.io/i/{id}`
 *
 * Fail-closed rejections:
 * - non-HTTPS schemes (`http:`, `javascript:`, `data:`, uppercase `HTTPS://`)
 * - `?` queries, `#` fragments, `%` percent-encoding, `..` traversal, `\` backslashes
 * - explicit ports (including `:443`), trailing host dot (`.`), userinfo/credentials (`@`)
 * - unknown hosts, mismatched host/prefix pairs, control chars, or embedded secret prefixes
 */
export function validateCheckoutUrl(rawUrl: unknown): CheckoutUrlValidationResult {
  if (typeof rawUrl !== "string" || rawUrl.length === 0) {
    return Object.freeze({
      valid: false,
      reason: "empty_url",
      message: "Hosted Checkout URL must be a non-empty string.",
    });
  }

  if (rawUrl.length > MAX_CHECKOUT_URL_LENGTH) {
    return Object.freeze({
      valid: false,
      reason: "url_too_long",
      message: "Hosted Checkout URL exceeds maximum allowed length (2048 characters).",
    });
  }

  if (!isWellFormedUtf8String(rawUrl) || NON_PRINTABLE_OR_WHITESPACE_RE.test(rawUrl)) {
    return Object.freeze({
      valid: false,
      reason: "invalid_characters",
      message:
        "Hosted Checkout URL must contain only printable ASCII characters without whitespace or control characters.",
    });
  }

  if (!rawUrl.startsWith("https://")) {
    return Object.freeze({
      valid: false,
      reason: "invalid_scheme",
      message: 'Hosted Checkout URL must start with lowercase "https://".',
    });
  }

  if (rawUrl.includes("\\")) {
    return Object.freeze({
      valid: false,
      reason: "forbidden_backslash",
      message: "Hosted Checkout URL must not contain backslashes.",
    });
  }

  if (rawUrl.includes("?")) {
    return Object.freeze({
      valid: false,
      reason: "forbidden_query",
      message: 'Hosted Checkout URL must not contain a query string ("?").',
    });
  }

  if (rawUrl.includes("#")) {
    return Object.freeze({
      valid: false,
      reason: "forbidden_fragment",
      message: 'Hosted Checkout URL must not contain a fragment ("#").',
    });
  }

  if (rawUrl.includes("%")) {
    return Object.freeze({
      valid: false,
      reason: "forbidden_percent_encoding",
      message: 'Hosted Checkout URL must not contain percent-encoded characters ("%").',
    });
  }

  if (rawUrl.includes("..")) {
    return Object.freeze({
      valid: false,
      reason: "forbidden_traversal",
      message: 'Hosted Checkout URL must not contain path traversal ("..").',
    });
  }

  const afterScheme = rawUrl.slice("https://".length);
  const slashIdx = afterScheme.indexOf("/");
  if (slashIdx <= 0) {
    return Object.freeze({
      valid: false,
      reason: "invalid_path",
      message:
        "Hosted Checkout URL must include an allowed path (/invoice/{id} or /i/{id}).",
    });
  }

  const authority = afterScheme.slice(0, slashIdx);
  if (authority.includes("@")) {
    return Object.freeze({
      valid: false,
      reason: "forbidden_userinfo",
      message: 'Hosted Checkout URL must not include userinfo or credentials ("@").',
    });
  }

  if (authority.includes(":")) {
    return Object.freeze({
      valid: false,
      reason: "forbidden_port",
      message: 'Hosted Checkout URL must not specify an explicit port (including ":443").',
    });
  }

  if (authority.endsWith(".")) {
    return Object.freeze({
      valid: false,
      reason: "forbidden_trailing_dot",
      message: 'Hosted Checkout URL hostname must not end with a trailing dot (".").',
    });
  }

  if (authority !== "checkout.paymos.io" && authority !== "pay.paymos.io") {
    return Object.freeze({
      valid: false,
      reason: "unknown_host",
      message:
        "Hosted Checkout URL host is not allowlisted. Allowed hosts are checkout.paymos.io and pay.paymos.io.",
    });
  }

  const match = STRICT_CHECKOUT_URL_RE.exec(rawUrl);
  if (!match) {
    return Object.freeze({
      valid: false,
      reason: "invalid_path",
      message:
        "Hosted Checkout URL must match https://checkout.paymos.io/invoice/{id} or https://pay.paymos.io/i/{id}.",
    });
  }

  const host = (match[1] ?? match[3]) as "checkout.paymos.io" | "pay.paymos.io";
  const pathPrefix = match[2] ? "/invoice/" : "/i/";
  const invoiceId = match[5]!;

  if (!INVOICE_ID_SEGMENT_RE.test(invoiceId) || EMBEDDED_SECRET_PREFIX_RE.test(invoiceId)) {
    return Object.freeze({
      valid: false,
      reason: "invalid_invoice_id",
      message: "Hosted Checkout URL invoice identifier is invalid.",
    });
  }

  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return Object.freeze({
      valid: false,
      reason: "malformed_url",
      message: "Hosted Checkout URL could not be parsed.",
    });
  }

  if (
    parsed.protocol !== "https:" ||
    parsed.hostname !== host ||
    parsed.port !== "" ||
    parsed.username !== "" ||
    parsed.password !== "" ||
    parsed.search !== "" ||
    parsed.hash !== "" ||
    parsed.pathname !== `${pathPrefix}${invoiceId}` ||
    parsed.href !== rawUrl
  ) {
    return Object.freeze({
      valid: false,
      reason: "malformed_url",
      message: "Hosted Checkout URL did not survive strict canonical URL normalization.",
    });
  }

  const origin = host === "checkout.paymos.io" ? PAYMOS_CHECKOUT_ORIGIN : PAYMOS_PAY_ORIGIN;
  return Object.freeze({
    valid: true,
    url: rawUrl,
    origin,
    host,
    pathPrefix,
    kind: host === "checkout.paymos.io" ? "canonical" : "short",
    invoiceId,
    canonicalUrl: `${PAYMOS_CHECKOUT_ORIGIN}/invoice/${invoiceId}`,
  });
}

export function isValidCheckoutUrl(rawUrl: unknown): rawUrl is string {
  return validateCheckoutUrl(rawUrl).valid;
}

export function assertCheckoutUrl(
  rawUrl: string,
  expectedInvoiceId?: string,
): Extract<CheckoutUrlValidationResult, { valid: true }> {
  const result = validateCheckoutUrl(rawUrl);
  if (!result.valid) {
    throw new PaymosValidationError(result.message, { code: result.reason });
  }
  if (expectedInvoiceId !== undefined && result.invoiceId !== expectedInvoiceId) {
    throw new PaymosValidationError(
      "Hosted Checkout URL invoice identifier does not match the requested invoice.",
      { code: "invoice_id_mismatch" },
    );
  }
  return result;
}

function validateDecimalString(
  rawValue: unknown,
  field: string,
  options: { readonly allowZero: boolean; readonly maxDecimals?: number | undefined },
): string {
  if (typeof rawValue !== "string") {
    throw new PaymosValidationError(`${field} must be a canonical decimal string.`, {
      code: "invalid_amount",
      field,
    });
  }
  const trimmed = rawValue.trim();
  const match = CANONICAL_DECIMAL_RE.exec(trimmed);
  if (!match || !Number.isFinite(Number(trimmed))) {
    throw new PaymosValidationError(
      `${field} must be a canonical decimal string (for example "49.99").`,
      { code: "invalid_amount", field },
    );
  }
  if (!options.allowZero && !/[1-9]/.test(trimmed)) {
    throw new PaymosValidationError(`${field} must be strictly greater than zero.`, {
      code: "invalid_amount",
      field,
    });
  }
  const fraction = match[1] ?? "";
  if (options.maxDecimals !== undefined && fraction.length > options.maxDecimals) {
    throw new PaymosValidationError(
      `${field} exceeds the maximum ${options.maxDecimals} decimal places for this currency.`,
      { code: "invalid_amount_precision", field },
    );
  }
  return trimmed;
}

function validateProductItem(rawItem: unknown, index: number): PaymosInvoiceProduct {
  const fieldPrefix = `products[${index}]`;
  if (rawItem === null || typeof rawItem !== "object" || Array.isArray(rawItem)) {
    throw new PaymosValidationError(`${fieldPrefix} must be an object.`, {
      code: "invalid_product",
      field: fieldPrefix,
    });
  }
  const record = rawItem as Record<string, unknown>;
  for (const key of Object.keys(record)) {
    if (!ALLOWED_PRODUCT_ITEM_FIELDS.has(key)) {
      const safeKey = redactAndTruncate(key, 64);
      throw new PaymosValidationError(`Unknown product field "${safeKey}" is not allowed.`, {
        code: "unknown_field",
        field: `${fieldPrefix}.${safeKey}`,
      });
    }
  }

  if (
    typeof record.title !== "string" ||
    record.title.trim().length === 0 ||
    record.title.length > 256 ||
    CONTROL_CHAR_RE.test(record.title)
  ) {
    throw new PaymosValidationError(
      `${fieldPrefix}.title must be a non-empty string (1 to 256 characters).`,
      { code: "invalid_product", field: `${fieldPrefix}.title` },
    );
  }

  if (
    typeof record.quantity !== "number" ||
    !Number.isSafeInteger(record.quantity) ||
    record.quantity < 1
  ) {
    throw new PaymosValidationError(`${fieldPrefix}.quantity must be a positive integer.`, {
      code: "invalid_product",
      field: `${fieldPrefix}.quantity`,
    });
  }

  const unitAmount = validateDecimalString(record.unit_amount, `${fieldPrefix}.unit_amount`, {
    allowZero: true,
  });

  // Per contract.json products_wire.omit_null_optional_item_fields: omit description when null/undefined.
  if (record.description !== undefined && record.description !== null) {
    if (
      typeof record.description !== "string" ||
      record.description.length > 1_000 ||
      CONTROL_CHAR_RE.test(record.description)
    ) {
      throw new PaymosValidationError(
        `${fieldPrefix}.description must be a string up to 1000 characters without control characters.`,
        { code: "invalid_product", field: `${fieldPrefix}.description` },
      );
    }
    return Object.freeze({
      title: record.title.trim(),
      description: record.description,
      quantity: record.quantity,
      unit_amount: unitAmount,
    });
  }

  return Object.freeze({
    title: record.title.trim(),
    quantity: record.quantity,
    unit_amount: unitAmount,
  });
}

/**
 * Validates and normalizes a Paymos `POST /v1/invoices` payload against the strict 8-field allowlist:
 * `project_id` (`prj_*`), `amount`, `currency`, `external_order_id` (rejecting `wgt_*`),
 * optional `network`, `customer_fee_percent`, `client_id`, and `products`.
 *
 * Unknown fields (such as `description` or `callback_url`) are rejected fail-closed.
 */
export function validateCreateInvoiceRequest(
  rawInput: unknown,
  options: ValidateCreateInvoiceOptions = {},
): CreateInvoiceRequest {
  if (rawInput === null || typeof rawInput !== "object" || Array.isArray(rawInput)) {
    throw new PaymosValidationError("Invoice request body must be a JSON object.", {
      code: "validation_failed",
    });
  }

  if (hasUnsafeOwnKeys(rawInput)) {
    throw new PaymosValidationError("Request body contains forbidden object keys.", {
      code: "unsafe_json_payload",
    });
  }

  const record = rawInput as Record<string, unknown>;
  const unknownFields: ProblemErrorItem[] = [];
  for (const key of Object.keys(record)) {
    if (!ALLOWED_CREATE_INVOICE_FIELDS.has(key)) {
      const safeKey = redactAndTruncate(key, 64);
      unknownFields.push({
        code: "unknown_field",
        field: safeKey,
        message: `Field "${safeKey}" is not in the Paymos CreateInvoiceRequest allowlist.`,
      });
    }
  }
  if (unknownFields.length > 0) {
    const [firstUnknown] = unknownFields;
    throw new PaymosValidationError(
      `Unsupported field "${firstUnknown?.field ?? "unknown"}" is not allowed on invoice creation.`,
      {
        code: "unknown_field",
        field: firstUnknown?.field ?? undefined,
        validationErrors: unknownFields,
      },
    );
  }

  const normalizedDefaultProjectId =
    typeof options.defaultProjectId === "string" && options.defaultProjectId.trim() !== ""
      ? options.defaultProjectId.trim()
      : undefined;
  if (
    normalizedDefaultProjectId !== undefined &&
    options.allowProjectIdOverride !== true &&
    typeof record.project_id === "string" &&
    record.project_id.trim() !== "" &&
    record.project_id.trim() !== normalizedDefaultProjectId
  ) {
    throw new PaymosValidationError(
      "Overriding the configured default Paymos project_id is not permitted.",
      { code: "forbidden_project_id", field: "project_id" },
    );
  }

  const resolvedProjectId =
    record.project_id === undefined ? options.defaultProjectId : record.project_id;
  const projectId = validateProjectId(resolvedProjectId, "project_id");

  if (typeof record.currency !== "string" || record.currency.trim() === "") {
    throw new PaymosValidationError("currency is required.", {
      code: "field_required",
      field: "currency",
    });
  }
  const currency = record.currency.trim().toUpperCase();
  if (!isPaymosCurrency(currency)) {
    throw new PaymosValidationError(
      "Unsupported currency. Expected one of 45 ISO 4217 fiats, 4 stablecoins (USDT, USDC, USD1, DAI), or gold-backed XAUT.",
      { code: "invalid_currency", field: "currency" },
    );
  }

  const maxDecimals = getPaymosCurrencyDecimals(currency);
  const amount = validateDecimalString(record.amount, "amount", {
    allowZero: false,
    maxDecimals,
  });

  if (
    typeof record.external_order_id !== "string" ||
    record.external_order_id.trim().length === 0 ||
    record.external_order_id.trim().length > 128 ||
    CONTROL_CHAR_RE.test(record.external_order_id)
  ) {
    throw new PaymosValidationError(
      "external_order_id is required and must be 1 to 128 characters without control characters.",
      { code: "invalid_external_order_id", field: "external_order_id" },
    );
  }
  const externalOrderId = record.external_order_id.trim();
  if (toAsciiLowerCase(externalOrderId).startsWith("wgt_")) {
    throw new PaymosValidationError(
      'external_order_id must not start with "wgt_" (reserved for Paymos widgets).',
      { code: "reserved_external_order_id", field: "external_order_id" },
    );
  }

  const normalized: {
    project_id: string;
    amount: string;
    currency: string;
    external_order_id: string;
    network?: string;
    customer_fee_percent?: number;
    client_id?: string;
    products?: readonly PaymosInvoiceProduct[] | null;
  } = {
    project_id: projectId,
    amount,
    currency,
    external_order_id: externalOrderId,
  };

  if (record.network !== undefined && record.network !== null) {
    if (typeof record.network !== "string" || record.network.trim() === "") {
      throw new PaymosValidationError("network must be a non-empty string when provided.", {
        code: "invalid_network",
        field: "network",
      });
    }
    const network = record.network.trim().toUpperCase();
    if (!isPaymosDepositNetwork(network)) {
      throw new PaymosValidationError(
        "Unsupported Paymos deposit network. Expected one of the 13 canonical mainnet networks.",
        { code: "invalid_network", field: "network" },
      );
    }
    if (!isPaymosCryptoAsset(currency)) {
      throw new PaymosValidationError(
        `network cannot be pinned on fiat-priced currency "${currency}"; omit network so the payer selects a network at Hosted Checkout.`,
        { code: "network_not_allowed_for_fiat", field: "network" },
      );
    }
    normalized.network = network;
  }

  if (record.customer_fee_percent !== undefined && record.customer_fee_percent !== null) {
    if (
      typeof record.customer_fee_percent !== "number" ||
      !Number.isInteger(record.customer_fee_percent) ||
      record.customer_fee_percent < 0 ||
      record.customer_fee_percent > 100
    ) {
      throw new PaymosValidationError(
        "customer_fee_percent must be an integer between 0 and 100.",
        { code: "invalid_customer_fee_percent", field: "customer_fee_percent" },
      );
    }
    normalized.customer_fee_percent = record.customer_fee_percent;
  }

  if (record.client_id !== undefined && record.client_id !== null) {
    if (
      typeof record.client_id !== "string" ||
      record.client_id.trim().length === 0 ||
      record.client_id.trim().length > 128 ||
      CONTROL_CHAR_RE.test(record.client_id)
    ) {
      throw new PaymosValidationError(
        "client_id must be a non-empty string up to 128 characters without control characters.",
        { code: "invalid_client_id", field: "client_id" },
      );
    }
    normalized.client_id = record.client_id.trim();
  }

  if (record.products !== undefined) {
    if (record.products === null) {
      normalized.products = null;
    } else if (Array.isArray(record.products)) {
      if (record.products.length < 1 || record.products.length > 50) {
        throw new PaymosValidationError("products must contain between 1 and 50 items.", {
          code: "invalid_products",
          field: "products",
        });
      }
      normalized.products = Object.freeze(
        record.products.map((item, idx) => validateProductItem(item, idx)),
      );
    } else {
      throw new PaymosValidationError(
        "products must be an array of 1 to 50 items, null, or omitted.",
        { code: "invalid_products", field: "products" },
      );
    }
  }

  return Object.freeze(normalized);
}

/**
 * Validates `POST /v1/invoices/{id}/cancel` JSON input (`{"reason": "..."}` 1..500 chars).
 */
export function validateCancelInvoiceRequest(rawInput: unknown): CancelInvoiceRequest {
  if (rawInput === null || typeof rawInput !== "object" || Array.isArray(rawInput)) {
    throw new PaymosValidationError('Cancellation request body must be a JSON object with "reason".', {
      code: "validation_failed",
      field: "reason",
    });
  }
  if (hasUnsafeOwnKeys(rawInput)) {
    throw new PaymosValidationError("Request body contains forbidden object keys.", {
      code: "unsafe_json_payload",
    });
  }
  const record = rawInput as Record<string, unknown>;
  for (const key of Object.keys(record)) {
    if (!ALLOWED_CANCEL_INVOICE_FIELDS.has(key)) {
      const safeKey = redactAndTruncate(key, 64);
      throw new PaymosValidationError(
        `Unsupported field "${safeKey}" is not allowed on invoice cancellation.`,
        { code: "unknown_field", field: safeKey },
      );
    }
  }

  if (
    typeof record.reason !== "string" ||
    record.reason.trim().length === 0 ||
    record.reason.length > 500 ||
    CONTROL_CHAR_RE.test(record.reason)
  ) {
    throw new PaymosValidationError(
      "Cancellation reason is required and must be 1 to 500 characters without control characters.",
      { code: "invalid_reason", field: "reason" },
    );
  }

  return Object.freeze({ reason: record.reason.trim() });
}
