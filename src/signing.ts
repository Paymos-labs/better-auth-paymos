import { createHash, createHmac } from "node:crypto";
import {
  PAYMOS_API_BASE_URL,
  PAYMOS_AUTH_SCHEME,
  PAYMOS_REQUEST_TIMESTAMP_HEADER,
  PAYMOS_TIME_PATH,
} from "./catalog.js";
import {
  isWellFormedUtf8String,
  PaymosConfigurationError,
  PaymosValidationError,
  toAsciiLowerCase,
} from "./problem.js";
import type { QueryParamsInput, QueryParamValue, QueryScalarValue } from "./types.js";

export type PaymosKeyScope = "payment" | "payout";
export type PaymosKeyEnvironment = "live" | "test";

export interface ParsedApiKeyPair {
  readonly scope: PaymosKeyScope;
  readonly environment: PaymosKeyEnvironment;
}

export interface SignPaymosRequestInput {
  readonly apiKey: string;
  readonly apiSecret: string;
  readonly timestamp?: string | number | undefined;
  readonly method: string;
  readonly path: string;
  readonly query?: string | QueryParamsInput | undefined;
  readonly body?: string | Uint8Array | undefined;
}

export interface SignedPaymosRequestResult {
  readonly timestamp: string;
  readonly method: string;
  readonly path: string;
  readonly query: string;
  readonly bodyHash: string;
  readonly canonicalString: string;
  readonly signature: string;
  readonly authorization: string;
  readonly scope: PaymosKeyScope;
  readonly environment: PaymosKeyEnvironment;
  readonly headers: Readonly<{
    Authorization: string;
    [PAYMOS_REQUEST_TIMESTAMP_HEADER]: string;
  }>;
}

export interface ApiBaseUrlOptions {
  /**
   * Explicitly permits loopback `http://127.0.0.1[:port]` or `http://[::1][:port]`
   * ONLY for automated local mock HTTP tests. Production callers MUST leave this `false`.
   */
  readonly allowLoopbackHttp?: boolean | undefined;
}

const MAX_URL_LENGTH = 2_048;
const MAX_DECODE_PASSES = 6;
const CONTROL_CHARS_RE = /[\u0000-\u001f\u007f-\u009f\u2028\u2029]/;
const PRINTABLE_ASCII_RE = /^[\x21-\x7e]+$/;
const ASCII_METHOD_RE = /^[A-Za-z]+$/;
const UNIX_TIMESTAMP_RE = /^[1-9]\d{0,11}$/;
const PERCENT_TRAVERSAL_RE = /%(?:25|2e|2f|5c|00|0a|0d|3f|23)/i;
const VALID_PERCENT_SEQ_RE = /%[0-9a-fA-F]{2}/g;
const DISALLOWED_URL_CHARS_RE = /[\u0000-\u0020\u007f-\uffff\\<>"'`]/;
const PATH_SEGMENT_RE = /^[A-Za-z0-9._~-]+$/;

// Exact lowercase Paymos API key & secret prefixes (explicitly rejecting `wgt_*` and unknown prefixes).
const PAYMENT_LIVE_KEY_RE = /^pk_live_[\x21-\x7e]+$/;
const PAYMENT_TEST_KEY_RE = /^pk_test_[\x21-\x7e]+$/;
const PAYOUT_LIVE_KEY_RE = /^rk_live_[\x21-\x7e]+$/;
const PAYOUT_TEST_KEY_RE = /^rk_test_[\x21-\x7e]+$/;
const SECRET_LIVE_RE = /^sk_live_[\x21-\x7e]+$/;
const SECRET_TEST_RE = /^sk_test_[\x21-\x7e]+$/;

function compareAscii(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

function decodePercentOnce(value: string): { decoded: string; changed: boolean } {
  let changed = false;
  const decoded = value.replace(VALID_PERCENT_SEQ_RE, (seq) => {
    changed = true;
    return String.fromCharCode(Number.parseInt(seq.slice(1), 16));
  });
  return { decoded, changed };
}

function hasMalformedPercentEscape(value: string): boolean {
  for (let i = 0; i < value.length; i += 1) {
    if (value.charCodeAt(i) === 0x25) {
      if (i + 2 >= value.length || !/^[0-9a-fA-F]{2}$/.test(value.slice(i + 1, i + 3))) {
        return true;
      }
    }
  }
  return false;
}

function hasDotOrSlashAnomaly(pathname: string): boolean {
  if (pathname.includes("\\") || pathname.includes("//")) {
    return true;
  }
  for (const segment of pathname.split("/")) {
    if (segment === "." || segment === "..") {
      return true;
    }
  }
  return false;
}

function validateAndDecodeApiPath(rawPath: string): {
  rawPath: string;
  rawLower: string;
  decodedNormalized: string;
} {
  if (
    typeof rawPath !== "string" ||
    rawPath.length === 0 ||
    rawPath.length > MAX_URL_LENGTH ||
    !rawPath.startsWith("/") ||
    !PRINTABLE_ASCII_RE.test(rawPath) ||
    rawPath.includes("?") ||
    rawPath.includes("#") ||
    rawPath.includes("\\")
  ) {
    throw new PaymosValidationError(
      "Request path must start with '/' and contain printable ASCII without '?', '#', '\\', or whitespace.",
    );
  }

  if (hasDotOrSlashAnomaly(rawPath) || PERCENT_TRAVERSAL_RE.test(rawPath)) {
    throw new PaymosValidationError(
      "Request path rejected due to dot-segment or percent-encoded traversal sequence.",
    );
  }

  if (hasMalformedPercentEscape(rawPath)) {
    throw new PaymosValidationError("Request path contains a malformed percent escape.");
  }

  let current = rawPath;
  for (let pass = 0; pass < MAX_DECODE_PASSES; pass += 1) {
    const { decoded, changed } = decodePercentOnce(current);
    if (!changed) break;
    current = decoded;
    if (
      !PRINTABLE_ASCII_RE.test(current) ||
      hasDotOrSlashAnomaly(current) ||
      PERCENT_TRAVERSAL_RE.test(current) ||
      current.includes("?") ||
      current.includes("#") ||
      hasMalformedPercentEscape(current)
    ) {
      throw new PaymosValidationError(
        "Request path rejected after multi-pass percent decoding.",
      );
    }
  }

  if (current.includes("%")) {
    throw new PaymosValidationError("Request path contains deeply nested percent encoding.");
  }

  const trimTrailingSlash = (s: string): string => {
    let out = s;
    while (out.length > 1 && out.endsWith("/")) {
      out = out.slice(0, -1);
    }
    return out;
  };

  return {
    rawPath,
    rawLower: trimTrailingSlash(toAsciiLowerCase(rawPath)),
    decodedNormalized: trimTrailingSlash(toAsciiLowerCase(current)),
  };
}

/**
 * Strictly validates an API request path (e.g. `/v1/invoices`, `/v1/balances`).
 * Rejects dot-segments, double slashes, backslashes, query/fragment injection,
 * control characters, malformed percent escapes, and multi-pass percent traversal.
 */
export function assertSafeApiPath(rawPath: string): string {
  return validateAndDecodeApiPath(rawPath).rawPath;
}

/**
 * Encodes a single Paymos API path segment safely while rejecting traversal or separator characters.
 */
export function encodePathSegment(segment: string, fieldName = "id"): string {
  if (
    typeof segment !== "string" ||
    segment.length === 0 ||
    segment.length > 256 ||
    segment === "." ||
    segment === ".." ||
    segment.includes("/") ||
    segment.includes("\\") ||
    segment.includes("?") ||
    segment.includes("#") ||
    segment.includes("%") ||
    !PATH_SEGMENT_RE.test(segment)
  ) {
    throw new PaymosValidationError(`Invalid path segment for "${fieldName}".`, {
      code: "invalid_path_segment",
      field: fieldName,
    });
  }
  return rfc3986Encode(segment);
}

/**
 * Validates exact lowercase Paymos API key and secret pairing:
 * - Production: `pk_live_*` or `rk_live_*` paired ONLY with `sk_live_*`
 * - Sandbox: `pk_test_*` or `rk_test_*` paired ONLY with `sk_test_*`
 * - Rejects `wgt_*`, uppercase prefixes, colons, whitespace, and mismatched live/test pairs.
 */
export function validateApiKeyPair(apiKey: string, apiSecret: string): ParsedApiKeyPair {
  const secrets = [
    typeof apiKey === "string" ? apiKey : undefined,
    typeof apiSecret === "string" ? apiSecret : undefined,
  ];

  if (
    typeof apiKey !== "string" ||
    apiKey.length === 0 ||
    !PRINTABLE_ASCII_RE.test(apiKey) ||
    apiKey.includes(":")
  ) {
    throw new PaymosValidationError(
      "apiKey must be a non-empty printable ASCII key without whitespace, control characters, or ':'.",
      { secrets },
    );
  }

  if (toAsciiLowerCase(apiKey).startsWith("wgt_")) {
    throw new PaymosValidationError(
      'Widget tokens ("wgt_*") cannot be used as Merchant API keys.',
      { code: "invalid_api_key", secrets },
    );
  }

  if (
    typeof apiSecret !== "string" ||
    apiSecret.length === 0 ||
    !PRINTABLE_ASCII_RE.test(apiSecret)
  ) {
    throw new PaymosValidationError(
      "apiSecret must be a non-empty printable ASCII secret without whitespace or control characters.",
      { secrets },
    );
  }

  let scope: PaymosKeyScope;
  let environment: PaymosKeyEnvironment;

  if (PAYMENT_LIVE_KEY_RE.test(apiKey)) {
    scope = "payment";
    environment = "live";
  } else if (PAYMENT_TEST_KEY_RE.test(apiKey)) {
    scope = "payment";
    environment = "test";
  } else if (PAYOUT_LIVE_KEY_RE.test(apiKey)) {
    scope = "payout";
    environment = "live";
  } else if (PAYOUT_TEST_KEY_RE.test(apiKey)) {
    scope = "payout";
    environment = "test";
  } else {
    throw new PaymosValidationError(
      "apiKey must use an exact lowercase Paymos prefix: pk_live_*, pk_test_*, rk_live_*, or rk_test_*.",
      { secrets },
    );
  }

  const secretEnvironment: PaymosKeyEnvironment | null = SECRET_LIVE_RE.test(apiSecret)
    ? "live"
    : SECRET_TEST_RE.test(apiSecret)
      ? "test"
      : null;

  if (secretEnvironment === null) {
    throw new PaymosValidationError(
      "apiSecret must use an exact lowercase Paymos prefix: sk_live_* or sk_test_*.",
      { secrets },
    );
  }

  if (secretEnvironment !== environment) {
    throw new PaymosValidationError(
      `Mismatched Paymos API key and secret environments (${environment} key cannot pair with ${secretEnvironment} secret).`,
      { secrets },
    );
  }

  return Object.freeze({ scope, environment });
}

function matchesRoutePrefix(normalizedPath: string, prefix: string): boolean {
  return normalizedPath === prefix || normalizedPath.startsWith(`${prefix}/`);
}

function assertScopeOnNormalizedPath(
  pair: ParsedApiKeyPair,
  normalizedPath: string,
  displayPath: string,
): void {
  if (!matchesRoutePrefix(normalizedPath, "/v1")) {
    throw new PaymosValidationError(`Route "${displayPath}" must target the /v1 Paymos API namespace.`);
  }

  if (matchesRoutePrefix(normalizedPath, PAYMOS_TIME_PATH)) {
    throw new PaymosValidationError(
      "GET /v1/time is an unsigned public endpoint; do not attach Authorization or X-Request-Timestamp headers.",
    );
  }

  if (matchesRoutePrefix(normalizedPath, "/v1/sandbox") && pair.environment !== "test") {
    throw new PaymosValidationError(
      "Sandbox routes (/v1/sandbox/...) require a test API key (pk_test_* or rk_test_*).",
    );
  }

  const isPayoutRoute =
    matchesRoutePrefix(normalizedPath, "/v1/balances") ||
    matchesRoutePrefix(normalizedPath, "/v1/withdrawals") ||
    matchesRoutePrefix(normalizedPath, "/v1/sandbox/withdrawals");

  if (isPayoutRoute && pair.scope !== "payout") {
    throw new PaymosValidationError(
      `Route "${displayPath}" requires a Payout key (rk_live_* or rk_test_*), not a Payment key.`,
    );
  }

  const isPaymentRoute =
    matchesRoutePrefix(normalizedPath, "/v1/invoices") ||
    matchesRoutePrefix(normalizedPath, "/v1/payment-channels") ||
    matchesRoutePrefix(normalizedPath, "/v1/payment-channel-deposits") ||
    matchesRoutePrefix(normalizedPath, "/v1/refunds") ||
    matchesRoutePrefix(normalizedPath, "/v1/sandbox/invoices") ||
    matchesRoutePrefix(normalizedPath, "/v1/sandbox/payment-channels") ||
    matchesRoutePrefix(normalizedPath, "/v1/sandbox/refunds");

  if (isPaymentRoute && pair.scope !== "payment") {
    throw new PaymosValidationError(
      `Route "${displayPath}" requires a Payment key (pk_live_* or pk_test_*), not a Payout key.`,
    );
  }
}

/**
 * Enforces Paymos key-scope and environment rules against BOTH the raw lowercase path AND
 * the multi-pass percent-decoded lowercase path:
 * - `/v1/time` is strictly unsigned.
 * - `/v1/sandbox/*` routes require test keys (`*_test_*`).
 * - `/v1/balances`, `/v1/withdrawals*`, `/v1/sandbox/withdrawals*` require Payout keys (`rk_*`).
 * - `/v1/invoices*`, `/v1/payment-channels*`, `/v1/payment-channel-deposits*`, `/v1/refunds*` require Payment keys (`pk_*`).
 */
export function assertKeyScopeForPath(pair: ParsedApiKeyPair, path: string): void {
  const { rawLower, decodedNormalized } = validateAndDecodeApiPath(path);
  assertScopeOnNormalizedPath(pair, rawLower, path);
  if (decodedNormalized !== rawLower) {
    assertScopeOnNormalizedPath(pair, decodedNormalized, path);
  }
}

/**
 * RFC 3986 percent-encoding (encodes `!`, `'`, `(`, `)`, `*` in addition to `encodeURIComponent`).
 */
export function rfc3986Encode(value: string): string {
  if (typeof value !== "string" || !isWellFormedUtf8String(value)) {
    throw new PaymosValidationError("Query component must be a well-formed UTF-8 string.");
  }
  return encodeURIComponent(value).replace(
    /[!'()*]/g,
    (character) => `%${character.charCodeAt(0).toString(16).toUpperCase()}`,
  );
}

function validateQueryKey(key: string): void {
  if (typeof key !== "string" || key === "" || CONTROL_CHARS_RE.test(key)) {
    throw new PaymosValidationError(
      "Query parameter key must be a non-empty string without control characters.",
    );
  }
}

function normalizeQueryScalar(key: string, value: unknown): string {
  if (typeof value === "string") {
    if (value === "" || CONTROL_CHARS_RE.test(value)) {
      throw new PaymosValidationError(`Invalid query parameter value for "${key}".`);
    }
    return value;
  }
  if (typeof value === "number") {
    if (!Number.isFinite(value)) {
      throw new PaymosValidationError(`Query parameter number must be finite for "${key}".`);
    }
    return String(value);
  }
  throw new PaymosValidationError(
    `Query parameter values must be strings or finite numbers for "${key}".`,
  );
}

/**
 * Builds a canonical Paymos query string using **RFC 3986 encode-before-sort** semantics:
 * 1. RFC 3986 percent-encodes every `(key, value)` pair BEFORE sorting.
 * 2. Sorts encoded pairs lexicographically by ASCII code units (`encodedKey`, then `encodedValue`).
 * 3. Prepends `?` when non-empty, or returns `""` when empty.
 */
export function buildCanonicalQuery(params?: QueryParamsInput | null): string {
  if (params === undefined || params === null) {
    return "";
  }
  if (typeof params !== "object") {
    throw new PaymosValidationError(
      "Query params must be a plain object, URLSearchParams, or [key, value] tuple array.",
    );
  }

  const encodedPairs: [string, string][] = [];

  if (params instanceof URLSearchParams) {
    for (const [key, value] of params.entries()) {
      validateQueryKey(key);
      const scalar = normalizeQueryScalar(key, value);
      encodedPairs.push([rfc3986Encode(key), rfc3986Encode(scalar)]);
    }
  } else if (Array.isArray(params)) {
    for (const entry of params) {
      if (!Array.isArray(entry) || entry.length !== 2) {
        throw new PaymosValidationError("Query param tuple must be a [key, value] pair.");
      }
      const key = entry[0] as string;
      const value = entry[1] as QueryScalarValue;
      validateQueryKey(key);
      const scalar = normalizeQueryScalar(key, value);
      encodedPairs.push([rfc3986Encode(key), rfc3986Encode(scalar)]);
    }
  } else {
    const record = params as Record<string, QueryParamValue>;
    for (const key of Object.keys(record)) {
      validateQueryKey(key);
      const raw = record[key];
      if (raw === undefined || raw === null) {
        continue;
      }
      if (Array.isArray(raw)) {
        if (raw.length === 0) {
          throw new PaymosValidationError(`Query filter array cannot be empty for "${key}".`);
        }
        const encodedKey = rfc3986Encode(key);
        for (const item of raw) {
          const scalar = normalizeQueryScalar(key, item);
          encodedPairs.push([encodedKey, rfc3986Encode(scalar)]);
        }
      } else {
        const scalar = normalizeQueryScalar(key, raw);
        encodedPairs.push([rfc3986Encode(key), rfc3986Encode(scalar)]);
      }
    }
  }

  if (encodedPairs.length === 0) {
    return "";
  }

  encodedPairs.sort((a, b) => compareAscii(a[0], b[0]) || compareAscii(a[1], b[1]));
  return `?${encodedPairs.map(([k, v]) => `${k}=${v}`).join("&")}`;
}

function normalizeRawQuery(query: string): string {
  if (query === "" || query === "?") {
    return "";
  }
  if (!PRINTABLE_ASCII_RE.test(query) || query.includes("#") || query.includes("\\")) {
    throw new PaymosValidationError(
      'Request query string must contain printable ASCII without whitespace, "#", or "\\".',
    );
  }
  const body = query.startsWith("?") ? query.slice(1) : query;
  if (body.length === 0 || body.includes("?")) {
    throw new PaymosValidationError('Request query string must not contain extra "?" characters.');
  }
  if (hasMalformedPercentEscape(body)) {
    throw new PaymosValidationError("Request query string contains a malformed percent escape.");
  }

  const pairs: [string, string][] = [];
  for (const segment of body.split("&")) {
    if (segment === "") {
      throw new PaymosValidationError("Request query string contains an empty parameter segment.");
    }
    const eqIdx = segment.indexOf("=");
    if (eqIdx < 1 || eqIdx === segment.length - 1) {
      throw new PaymosValidationError(
        "Request query string parameters must be non-empty canonical key=value pairs.",
      );
    }
    const encodedKey = segment.slice(0, eqIdx);
    const encodedVal = segment.slice(eqIdx + 1);
    if (encodedVal.includes("=")) {
      throw new PaymosValidationError(
        'Request query string values must RFC 3986 percent-encode "=" characters.',
      );
    }

    let decodedKey: string;
    let decodedVal: string;
    try {
      decodedKey = decodeURIComponent(encodedKey);
      decodedVal = decodeURIComponent(encodedVal);
    } catch {
      throw new PaymosValidationError(
        "Request query string contains invalid UTF-8 percent-encoding.",
      );
    }

    if (
      decodedKey === "" ||
      decodedVal === "" ||
      CONTROL_CHARS_RE.test(decodedKey) ||
      CONTROL_CHARS_RE.test(decodedVal)
    ) {
      throw new PaymosValidationError(
        "Request query string parameters must decode to non-empty strings without control characters.",
      );
    }

    if (rfc3986Encode(decodedKey) !== encodedKey || rfc3986Encode(decodedVal) !== encodedVal) {
      throw new PaymosValidationError(
        "Raw request query string is not canonically RFC 3986 encoded; pass an object or use buildCanonicalQuery().",
      );
    }

    pairs.push([encodedKey, encodedVal]);
  }

  for (let i = 1; i < pairs.length; i += 1) {
    const prev = pairs[i - 1]!;
    const curr = pairs[i]!;
    const keyCmp = compareAscii(prev[0], curr[0]);
    if (keyCmp > 0 || (keyCmp === 0 && compareAscii(prev[1], curr[1]) > 0)) {
      throw new PaymosValidationError(
        "Raw request query string is not canonically sorted; pass an object or use buildCanonicalQuery().",
      );
    }
  }

  return `?${body}`;
}

/**
 * Computes the canonical Paymos body hash:
 * lowercase hex SHA-256 of exact UTF-8 bytes, or **EMPTY STRING `""`** when empty
 * (never `sha256("") = e3b0c442...`).
 */
export function computeBodyHash(body?: string | Uint8Array | null): string {
  if (body === undefined || body === null) {
    return "";
  }
  if (typeof body === "string") {
    if (!isWellFormedUtf8String(body)) {
      throw new PaymosValidationError("Request body contains invalid UTF-8 surrogate code units.");
    }
    if (body.length === 0) return "";
    return createHash("sha256").update(Buffer.from(body, "utf8")).digest("hex");
  }
  if (body instanceof Uint8Array) {
    if (body.byteLength === 0) return "";
    return createHash("sha256").update(body).digest("hex");
  }
  throw new PaymosValidationError("Request body must be a string, Uint8Array, or undefined.");
}

function normalizeTimestamp(timestamp?: string | number): string {
  const resolved = timestamp === undefined ? Math.floor(Date.now() / 1000) : timestamp;
  if (typeof resolved === "number") {
    if (!Number.isSafeInteger(resolved) || resolved <= 0) {
      throw new PaymosValidationError(
        "Request timestamp must be a positive safe integer Unix timestamp.",
      );
    }
    const str = String(resolved);
    if (!UNIX_TIMESTAMP_RE.test(str)) {
      throw new PaymosValidationError(
        "Request timestamp must be a 1-12 digit positive Unix timestamp.",
      );
    }
    return str;
  }
  if (typeof resolved !== "string" || !UNIX_TIMESTAMP_RE.test(resolved)) {
    throw new PaymosValidationError(
      "Request timestamp must be a positive Unix timestamp string without leading zeros (1-12 digits).",
    );
  }
  return resolved;
}

/**
 * Signs a Paymos Merchant API request using canonical HMAC-SHA256:
 * - `Authorization: HMAC-SHA256 {api_key}:{base64_hmac_sha256}`
 * - `X-Request-Timestamp: {unix_seconds}`
 * - Canonical string: `{timestamp}\n{UPPERCASE_METHOD}\n{path}\n{query}\n{bodyHash}`
 * - Empty body produces `""` (never `sha256("")`).
 * - Enforces exact lowercase key/secret pairing (`pk_*`/`rk_*` + `sk_*`), rejects `wgt_*`,
 *   and enforces route scope and environment on raw + multi-pass percent-decoded lowercase paths.
 */
export function signPaymosRequest(input: SignPaymosRequestInput): SignedPaymosRequestResult {
  if (!input || typeof input !== "object") {
    throw new PaymosValidationError("Signing input must be an object.");
  }

  const pair = validateApiKeyPair(input.apiKey, input.apiSecret);

  if (typeof input.method !== "string" || !ASCII_METHOD_RE.test(input.method)) {
    throw new PaymosValidationError("HTTP method must be a non-empty ASCII alphabetic token.");
  }

  const safePath = assertSafeApiPath(input.path);
  assertKeyScopeForPath(pair, safePath);

  const timestamp = normalizeTimestamp(input.timestamp);
  const upperMethod = input.method.toUpperCase();
  const normalizedQuery =
    typeof input.query === "string"
      ? normalizeRawQuery(input.query)
      : buildCanonicalQuery(input.query);
  const bodyHash = computeBodyHash(input.body);
  const canonicalString = `${timestamp}\n${upperMethod}\n${safePath}\n${normalizedQuery}\n${bodyHash}`;

  const signature = createHmac("sha256", Buffer.from(input.apiSecret, "utf8"))
    .update(Buffer.from(canonicalString, "utf8"))
    .digest("base64");
  const authorization = `${PAYMOS_AUTH_SCHEME} ${input.apiKey}:${signature}`;

  return Object.freeze({
    timestamp,
    method: upperMethod,
    path: safePath,
    query: normalizedQuery,
    bodyHash,
    canonicalString,
    signature,
    authorization,
    scope: pair.scope,
    environment: pair.environment,
    headers: Object.freeze({
      Authorization: authorization,
      [PAYMOS_REQUEST_TIMESTAMP_HEADER]: timestamp,
    }),
  });
}

function validatePortString(rawPort: string | undefined): boolean {
  if (rawPort === undefined) return true;
  if (!/^[1-9]\d{0,4}$/.test(rawPort)) return false;
  const num = Number(rawPort);
  return Number.isInteger(num) && num >= 1 && num <= 65_535;
}

/**
 * Validates and normalizes the Paymos Merchant API base URL.
 *
 * Locked strictly to `https://api.paymos.io` by default.
 * Only permits explicit loopback literals `http://127.0.0.1[:port]` and `http://[::1][:port]`
 * when `options.allowLoopbackHttp === true` (for local mock test servers).
 */
export function normalizeApiBaseUrl(
  rawUrl: string = PAYMOS_API_BASE_URL,
  options: ApiBaseUrlOptions = {},
): string {
  if (
    typeof rawUrl !== "string" ||
    rawUrl.length === 0 ||
    rawUrl.length > MAX_URL_LENGTH ||
    !isWellFormedUtf8String(rawUrl) ||
    DISALLOWED_URL_CHARS_RE.test(rawUrl) ||
    rawUrl.includes("@") ||
    rawUrl.includes("?") ||
    rawUrl.includes("#") ||
    rawUrl.includes("%")
  ) {
    throw new PaymosConfigurationError(
      `API base URL must be strictly locked to ${PAYMOS_API_BASE_URL}.`,
    );
  }

  if (rawUrl === PAYMOS_API_BASE_URL || rawUrl === `${PAYMOS_API_BASE_URL}/`) {
    return PAYMOS_API_BASE_URL;
  }

  if (options.allowLoopbackHttp === true) {
    const loopbackMatch = /^http:\/\/(127\.0\.0\.1|\[::1\])(?::(\d{1,5}))?\/?$/.exec(rawUrl);
    if (loopbackMatch && validatePortString(loopbackMatch[2])) {
      const parsed = new URL(rawUrl);
      if (
        parsed.protocol === "http:" &&
        parsed.username === "" &&
        parsed.password === "" &&
        parsed.pathname === "/" &&
        parsed.search === "" &&
        parsed.hash === ""
      ) {
        return parsed.origin;
      }
    }
  }

  throw new PaymosConfigurationError(
    `API base URL must be strictly locked to ${PAYMOS_API_BASE_URL}.`,
  );
}
