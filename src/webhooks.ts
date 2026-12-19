import { createHmac, timingSafeEqual } from "node:crypto";
import {
  DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
  isPaymosWebhookEventType,
  MAX_ROTATION_SECRETS,
  MAX_UNIX_TIMESTAMP_SECONDS,
  MAX_WEBHOOK_HEADER_BYTES,
  MAX_WEBHOOK_PAYLOAD_BYTES,
  MAX_WEBHOOK_SIGNATURES,
  MAX_WEBHOOK_TOLERANCE_SECONDS,
  MIN_WEBHOOK_TOLERANCE_SECONDS,
  PAYMOS_WEBHOOK_SIGNATURE_HEADER,
} from "./catalog.js";
import {
  hasUnsafeOwnKeys,
  isWellFormedUtf8String,
  JsonNestingDepthError,
  PaymosValidationError,
  redactAndTruncate,
  safeJsonParse,
  toAsciiLowerCase,
  UnsafeJsonKeyError,
} from "./problem.js";
import type { PaymosWebhookEvent } from "./types.js";

export interface ParsedPaymosWebhookSignatureHeader {
  readonly timestamp: number;
  readonly signatures: readonly string[];
}

export type WebhookHeadersInput =
  | Headers
  | Readonly<Record<string, string | readonly string[] | undefined>>
  | readonly (readonly [string, string])[];

export interface VerifyPaymosWebhookSignatureInput {
  readonly secret: string | readonly string[] | null | undefined;
  readonly previousSecret?: string | null | undefined;
  readonly signatureHeader?: string | null | undefined;
  readonly headers?: WebhookHeadersInput | null | undefined;
  readonly rawBody: string | Uint8Array;
  readonly nowSeconds?: number | undefined;
  readonly toleranceSeconds?: number | undefined;
  readonly maxBodyBytes?: number | undefined;
}

export interface VerifyPaymosWebhookInput extends VerifyPaymosWebhookSignatureInput {
  readonly strictEventType?: boolean | undefined;
}

export type WebhookHeaderExtractionResult =
  | { readonly ok: true; readonly value: string }
  | {
      readonly ok: false;
      readonly reason:
        | "missing_signature"
        | "duplicate_header"
        | "forbidden_legacy_header"
        | "invalid_header_name"
        | "malformed_header";
      readonly message: string;
    };

export type WebhookVerificationFailureReason =
  | "invalid_input"
  | "empty_secret"
  | "invalid_body"
  | "payload_too_large"
  | "invalid_tolerance"
  | "invalid_timestamp"
  | "missing_signature"
  | "duplicate_header"
  | "forbidden_legacy_header"
  | "invalid_header_name"
  | "malformed_header"
  | "timestamp_skew"
  | "signature_mismatch";

export type WebhookVerificationResult =
  | {
      readonly valid: true;
      readonly timestamp: number;
      readonly matchedIndex: number;
      readonly matchedSecretIndex: number;
      readonly signatureCount: number;
      readonly skewSeconds: number;
    }
  | {
      readonly valid: false;
      readonly reason: WebhookVerificationFailureReason;
      readonly message: string;
      readonly timestamp?: number | undefined;
      readonly skewSeconds?: number | undefined;
    };

export interface BuildPaymosWebhookHeaderInput {
  readonly secret: string;
  readonly timestamp: number;
  readonly rawBody: string | Uint8Array;
  readonly previousSecret?: string | undefined;
}

export type ParseWebhookEventResult<TData = Record<string, unknown>> =
  | { readonly ok: true; readonly event: PaymosWebhookEvent<TData> }
  | { readonly ok: false; readonly reason: string; readonly message: string };

export type VerifyPaymosWebhookResult<TData = Record<string, unknown>> =
  | {
      readonly ok: true;
      readonly verification: Extract<WebhookVerificationResult, { valid: true }>;
      readonly event: PaymosWebhookEvent<TData>;
    }
  | {
      readonly ok: false;
      readonly stage: "signature" | "payload";
      readonly reason: string;
      readonly message: string;
    };

// Constructed cleanly so non-canonical legacy webhook alias headers are rejected fail-closed.
const FORBIDDEN_LEGACY_HEADERS: ReadonlySet<string> = new Set([
  ["x", "paymos", "signature"].join("-"),
  ["x", "paymos", "webhook"].join("-"),
]);

// RFC 9110 section 5.6.2 HTTP field-name token grammar (max 256 octets).
const RFC9110_FIELD_NAME_RE = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]{1,256}$/;
const STRUCTURED_JSON_MEDIA_TYPE_RE = /^application\/[a-z0-9!#$&^_.+-]+\+json$/;
const DUMMY_TIMING_HMAC_KEY = Buffer.from("paymos_better_auth_constant_time_dummy_key", "utf8");
const UNIX_TIMESTAMP_RE = /^[1-9]\d{0,11}$/;
const LOWER_HEX_64_RE = /^[0-9a-f]{64}$/;
const NON_PRINTABLE_ASCII_HEADER_RE = /[^\x20-\x7e]/;
const CONTROL_CHARS_RE = /[\u0000-\u001f\u007f-\u009f\u2028\u2029]/;
const WEBHOOK_SECRET_FORMAT_RE = /^whsec_[\x21-\x7e]{3,}$/;
const FETCH_HEADERS_DUPLICATE_T_RE = /(?:^|,\s*)t=/g;
const fatalUtf8Decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

function isStringOrBytes(value: unknown): value is string | Uint8Array {
  return typeof value === "string" || value instanceof Uint8Array;
}

function toRawBodyBuffer(rawBody: string | Uint8Array): Buffer {
  if (typeof rawBody === "string") {
    return Buffer.from(rawBody, "utf8");
  }
  if (Buffer.isBuffer(rawBody)) {
    return rawBody;
  }
  return Buffer.from(rawBody.buffer, rawBody.byteOffset, rawBody.byteLength);
}

/**
 * Validates an HTTP header field-name strictly against RFC 9110 §5.6.2 token syntax.
 */
export function isValidHttpHeaderName(name: unknown): name is string {
  return typeof name === "string" && RFC9110_FIELD_NAME_RE.test(name);
}

/**
 * Checks whether a secret matches the canonical Paymos `whsec_*` format.
 */
export function isPaymosWebhookSecretFormat(secret: unknown): secret is string {
  return typeof secret === "string" && WEBHOOK_SECRET_FORMAT_RE.test(secret);
}

/**
 * Validates that an HTTP `Content-Type` header is `application/json` or `application/*+json`
 * with an optional single `charset=utf-8` parameter and no comma-joined duplicate headers.
 */
export function isJsonWebhookContentType(headerValue: string | null | undefined): boolean {
  if (typeof headerValue !== "string" || headerValue.trim() === "") {
    return false;
  }
  if (headerValue.includes(",")) {
    return false;
  }
  const parts = headerValue.split(";");
  const essence = toAsciiLowerCase(parts[0]!.trim());
  if (essence !== "application/json" && !STRUCTURED_JSON_MEDIA_TYPE_RE.test(essence)) {
    return false;
  }

  let charsetCount = 0;
  for (let i = 1; i < parts.length; i += 1) {
    const param = parts[i]!.trim();
    if (param === "") {
      continue;
    }
    const eqIdx = param.indexOf("=");
    if (eqIdx < 1) {
      return false;
    }
    const rawName = param.slice(0, eqIdx).trim();
    const rawVal = param.slice(eqIdx + 1).trim();
    if (!RFC9110_FIELD_NAME_RE.test(rawName) || rawVal === "") {
      return false;
    }
    let unquoted = rawVal;
    if (rawVal.startsWith('"')) {
      if (rawVal.length < 2 || !rawVal.endsWith('"')) {
        return false;
      }
      unquoted = rawVal.slice(1, -1);
      if (unquoted.includes('"') || CONTROL_CHARS_RE.test(unquoted)) {
        return false;
      }
    } else if (!RFC9110_FIELD_NAME_RE.test(rawVal)) {
      return false;
    }
    if (toAsciiLowerCase(rawName) === "charset") {
      charsetCount += 1;
      if (charsetCount > 1 || toAsciiLowerCase(unquoted) !== "utf-8") {
        return false;
      }
    }
  }

  return true;
}

/**
 * Strictly extracts ONLY the canonical `X-Webhook-Signature` header (case-insensitive ASCII).
 *
 * Fail-closed rejections:
 * - RFC 9110 §5.6.2 invalid header names
 * - Non-canonical legacy webhook alias headers (even alongside `X-Webhook-Signature`)
 * - Duplicate `X-Webhook-Signature` entries (including Fetch `Headers` comma-joined duplicates)
 * - Missing or empty values
 */
export function extractWebhookSignatureHeader(
  headers: WebhookHeadersInput | null | undefined,
): WebhookHeaderExtractionResult {
  if (headers === undefined || headers === null) {
    return Object.freeze({
      ok: false,
      reason: "missing_signature",
      message: `Missing ${PAYMOS_WEBHOOK_SIGNATURE_HEADER} header.`,
    });
  }

  const targetLower = toAsciiLowerCase(PAYMOS_WEBHOOK_SIGNATURE_HEADER);

  if (typeof Headers !== "undefined" && headers instanceof Headers) {
    for (const forbidden of FORBIDDEN_LEGACY_HEADERS) {
      if (headers.has(forbidden)) {
        return Object.freeze({
          ok: false,
          reason: "forbidden_legacy_header",
          message: `Non-canonical webhook signature header is forbidden; send ONLY ${PAYMOS_WEBHOOK_SIGNATURE_HEADER}.`,
        });
      }
    }
    const val = headers.get(PAYMOS_WEBHOOK_SIGNATURE_HEADER);
    if (val === null || val.trim() === "") {
      return Object.freeze({
        ok: false,
        reason: "missing_signature",
        message: `Missing ${PAYMOS_WEBHOOK_SIGNATURE_HEADER} header.`,
      });
    }
    const tMatches = val.match(FETCH_HEADERS_DUPLICATE_T_RE);
    if (val.includes(", ") || (tMatches !== null && tMatches.length > 1)) {
      return Object.freeze({
        ok: false,
        reason: "duplicate_header",
        message: `Duplicate ${PAYMOS_WEBHOOK_SIGNATURE_HEADER} headers are forbidden.`,
      });
    }
    return Object.freeze({ ok: true, value: val });
  }

  if (Array.isArray(headers)) {
    let foundValue: string | undefined;
    let matchCount = 0;

    for (const entry of headers) {
      if (
        !Array.isArray(entry) ||
        entry.length !== 2 ||
        typeof entry[0] !== "string" ||
        typeof entry[1] !== "string"
      ) {
        return Object.freeze({
          ok: false,
          reason: "malformed_header",
          message: "Webhook header tuples must be [string, string] pairs.",
        });
      }
      if (!isValidHttpHeaderName(entry[0])) {
        return Object.freeze({
          ok: false,
          reason: "invalid_header_name",
          message: "Header name violates RFC 9110 token syntax.",
        });
      }
      const keyLower = toAsciiLowerCase(entry[0]);
      if (FORBIDDEN_LEGACY_HEADERS.has(keyLower)) {
        return Object.freeze({
          ok: false,
          reason: "forbidden_legacy_header",
          message: `Non-canonical webhook signature header is forbidden; send ONLY ${PAYMOS_WEBHOOK_SIGNATURE_HEADER}.`,
        });
      }
      if (keyLower === targetLower) {
        matchCount += 1;
        if (matchCount > 1) {
          return Object.freeze({
            ok: false,
            reason: "duplicate_header",
            message: `Duplicate ${PAYMOS_WEBHOOK_SIGNATURE_HEADER} headers are forbidden.`,
          });
        }
        foundValue = entry[1];
      }
    }

    if (foundValue === undefined || foundValue.trim() === "") {
      return Object.freeze({
        ok: false,
        reason: "missing_signature",
        message: `Missing ${PAYMOS_WEBHOOK_SIGNATURE_HEADER} header.`,
      });
    }
    return Object.freeze({ ok: true, value: foundValue });
  }

  if (typeof headers !== "object") {
    return Object.freeze({
      ok: false,
      reason: "malformed_header",
      message: "Webhook headers must be a Headers instance, plain object, or [name, value] array.",
    });
  }

  const record = headers as Readonly<Record<string, string | readonly string[] | undefined>>;
  let foundValue: string | readonly string[] | undefined;
  let matchCount = 0;

  for (const key of Object.keys(record)) {
    if (!isValidHttpHeaderName(key)) {
      return Object.freeze({
        ok: false,
        reason: "invalid_header_name",
        message: "Header name violates RFC 9110 token syntax.",
      });
    }
    const keyLower = toAsciiLowerCase(key);
    if (FORBIDDEN_LEGACY_HEADERS.has(keyLower) && record[key] !== undefined) {
      return Object.freeze({
        ok: false,
        reason: "forbidden_legacy_header",
        message: `Non-canonical webhook signature header is forbidden; send ONLY ${PAYMOS_WEBHOOK_SIGNATURE_HEADER}.`,
      });
    }
    if (keyLower === targetLower) {
      matchCount += 1;
      if (matchCount > 1) {
        return Object.freeze({
          ok: false,
          reason: "duplicate_header",
          message: `Duplicate ${PAYMOS_WEBHOOK_SIGNATURE_HEADER} headers are forbidden.`,
        });
      }
      foundValue = record[key];
    }
  }

  if (foundValue === undefined) {
    return Object.freeze({
      ok: false,
      reason: "missing_signature",
      message: `Missing ${PAYMOS_WEBHOOK_SIGNATURE_HEADER} header.`,
    });
  }

  if (Array.isArray(foundValue)) {
    if (foundValue.length === 0) {
      return Object.freeze({
        ok: false,
        reason: "missing_signature",
        message: `Missing ${PAYMOS_WEBHOOK_SIGNATURE_HEADER} header.`,
      });
    }
    if (foundValue.length > 1) {
      return Object.freeze({
        ok: false,
        reason: "duplicate_header",
        message: `Duplicate ${PAYMOS_WEBHOOK_SIGNATURE_HEADER} header values are forbidden.`,
      });
    }
    const [single] = foundValue;
    if (typeof single !== "string" || single.trim() === "") {
      return Object.freeze({
        ok: false,
        reason: "missing_signature",
        message: `Missing ${PAYMOS_WEBHOOK_SIGNATURE_HEADER} header.`,
      });
    }
    return Object.freeze({ ok: true, value: single });
  }

  if (typeof foundValue !== "string" || foundValue.trim() === "") {
    return Object.freeze({
      ok: false,
      reason: "missing_signature",
      message: `Missing ${PAYMOS_WEBHOOK_SIGNATURE_HEADER} header.`,
    });
  }

  return Object.freeze({ ok: true, value: foundValue });
}

/**
 * Strictly parses a Paymos `X-Webhook-Signature` header (`t={unix},v1={64-lower-hex}[,v1=...]`).
 */
export function parsePaymosWebhookSignatureHeader(
  header: string | null | undefined,
): ParsedPaymosWebhookSignatureHeader | null {
  if (
    typeof header !== "string" ||
    header.length === 0 ||
    header.length > MAX_WEBHOOK_HEADER_BYTES ||
    Buffer.byteLength(header, "utf8") > MAX_WEBHOOK_HEADER_BYTES ||
    NON_PRINTABLE_ASCII_HEADER_RE.test(header) ||
    header.trim() === ""
  ) {
    return null;
  }

  let timestamp: number | undefined;
  let timestampCount = 0;
  const signatures: string[] = [];

  for (const rawPart of header.split(",")) {
    if (rawPart.length === 0 || rawPart !== rawPart.trim()) {
      return null;
    }
    const eqIdx = rawPart.indexOf("=");
    if (eqIdx < 1) {
      return null;
    }
    const key = rawPart.slice(0, eqIdx);
    const value = rawPart.slice(eqIdx + 1);
    if (
      key === "" ||
      value === "" ||
      value.includes("=") ||
      /\s/.test(key) ||
      /\s/.test(value)
    ) {
      return null;
    }

    if (key === "t") {
      timestampCount += 1;
      if (timestampCount > 1 || !UNIX_TIMESTAMP_RE.test(value)) {
        return null;
      }
      const parsedTs = Number(value);
      if (
        !Number.isSafeInteger(parsedTs) ||
        parsedTs <= 0 ||
        parsedTs > MAX_UNIX_TIMESTAMP_SECONDS
      ) {
        return null;
      }
      timestamp = parsedTs;
    } else if (key === "v1") {
      if (!LOWER_HEX_64_RE.test(value) || signatures.length >= MAX_WEBHOOK_SIGNATURES) {
        return null;
      }
      signatures.push(value);
    } else {
      return null;
    }
  }

  if (timestamp === undefined || timestampCount !== 1 || signatures.length === 0) {
    return null;
  }

  return Object.freeze({
    timestamp,
    signatures: Object.freeze(signatures),
  });
}

function collectCandidateSecrets(
  secret: string | readonly string[] | null | undefined,
  previousSecret?: string | null | undefined,
): string[] | null {
  const unique: string[] = [];
  const seen = new Set<string>();

  const add = (candidate: unknown): boolean => {
    if (typeof candidate !== "string") return false;
    if (candidate.trim() === "" || CONTROL_CHARS_RE.test(candidate)) {
      return false;
    }
    if (!seen.has(candidate)) {
      seen.add(candidate);
      unique.push(candidate);
    }
    return true;
  };

  if (typeof secret === "string") {
    if (!add(secret)) return null;
  } else if (Array.isArray(secret)) {
    if (secret.length === 0 || secret.length > MAX_ROTATION_SECRETS) {
      return null;
    }
    for (const item of secret) {
      if (!add(item)) return null;
    }
  } else if (secret !== undefined && secret !== null) {
    return null;
  }

  if (previousSecret !== undefined && previousSecret !== null && previousSecret !== "") {
    if (!add(previousSecret)) return null;
  }

  if (unique.length === 0 || unique.length > MAX_ROTATION_SECRETS) {
    return null;
  }
  return unique;
}

/**
 * Computes a lowercase 64-char hex HMAC-SHA256 webhook signature over `{timestamp}.{rawBody}`.
 */
export function signPaymosWebhookPayload(
  secret: string,
  timestamp: number,
  rawBody: string | Uint8Array,
): string {
  if (typeof secret !== "string" || secret.trim() === "" || CONTROL_CHARS_RE.test(secret)) {
    throw new PaymosValidationError(
      "Webhook secret must be a non-empty string without control characters.",
      { secrets: typeof secret === "string" ? [secret] : [] },
    );
  }
  if (
    typeof timestamp !== "number" ||
    !Number.isSafeInteger(timestamp) ||
    timestamp <= 0 ||
    timestamp > MAX_UNIX_TIMESTAMP_SECONDS
  ) {
    throw new PaymosValidationError(
      "Webhook timestamp must be a positive safe integer Unix timestamp.",
    );
  }
  if (!isStringOrBytes(rawBody)) {
    throw new PaymosValidationError("Webhook rawBody must be a string or Uint8Array.");
  }
  if (typeof rawBody === "string" && !isWellFormedUtf8String(rawBody)) {
    throw new PaymosValidationError("Webhook rawBody contains invalid UTF-8 surrogate code units.");
  }

  const byteLen =
    typeof rawBody === "string" ? Buffer.byteLength(rawBody, "utf8") : rawBody.byteLength;
  if (byteLen > MAX_WEBHOOK_PAYLOAD_BYTES) {
    throw new PaymosValidationError(
      `Webhook payload exceeds maximum allowed size (${MAX_WEBHOOK_PAYLOAD_BYTES} bytes).`,
      { code: "payload_too_large" },
    );
  }

  const payload = Buffer.concat([Buffer.from(`${timestamp}.`, "utf8"), toRawBodyBuffer(rawBody)]);
  return createHmac("sha256", Buffer.from(secret, "utf8")).update(payload).digest("hex");
}

/**
 * Builds a canonical `X-Webhook-Signature` header (`t={unix},v1={hex}[,v1={hex}]`).
 */
export function buildPaymosWebhookSignatureHeader(input: BuildPaymosWebhookHeaderInput): string {
  const primary = signPaymosWebhookPayload(input.secret, input.timestamp, input.rawBody);
  const parts = [`t=${input.timestamp}`, `v1=${primary}`];
  if (typeof input.previousSecret === "string" && input.previousSecret.trim() !== "") {
    const secondary = signPaymosWebhookPayload(
      input.previousSecret,
      input.timestamp,
      input.rawBody,
    );
    parts.push(`v1=${secondary}`);
  }
  return parts.join(",");
}

/**
 * Constant-time Paymos `X-Webhook-Signature` verifier.
 *
 * Evaluates ALL `(secret, v1)` pairs using `crypto.timingSafeEqual` with ZERO early exit.
 * Supports dual-secret rotation (`secret` + `previousSecret`), replay tolerance `0..86400s`
 * (default `300s`), RFC 9110 header name validation, strict single `X-Webhook-Signature` header,
 * and a 1 MiB (`1_048_576`-byte) payload cap.
 */
export function verifyPaymosWebhookSignature(
  input: VerifyPaymosWebhookSignatureInput,
): WebhookVerificationResult {
  if (!input || typeof input !== "object") {
    return Object.freeze({
      valid: false,
      reason: "invalid_input",
      message: "Webhook verification input must be an object.",
    });
  }

  if (!isStringOrBytes(input.rawBody)) {
    return Object.freeze({
      valid: false,
      reason: "invalid_body",
      message: "Webhook rawBody must be a string or Uint8Array.",
    });
  }

  if (typeof input.rawBody === "string" && !isWellFormedUtf8String(input.rawBody)) {
    return Object.freeze({
      valid: false,
      reason: "invalid_body",
      message: "Webhook rawBody contains invalid UTF-8 surrogate code units.",
    });
  }

  const maxBodyBytes =
    input.maxBodyBytes === undefined ? MAX_WEBHOOK_PAYLOAD_BYTES : input.maxBodyBytes;
  if (
    !Number.isSafeInteger(maxBodyBytes) ||
    maxBodyBytes < 1 ||
    maxBodyBytes > MAX_WEBHOOK_PAYLOAD_BYTES
  ) {
    return Object.freeze({
      valid: false,
      reason: "invalid_body",
      message: `maxBodyBytes must be an integer between 1 and ${MAX_WEBHOOK_PAYLOAD_BYTES}.`,
    });
  }

  if (
    (typeof input.rawBody === "string" && input.rawBody.length > maxBodyBytes) ||
    (input.rawBody instanceof Uint8Array && input.rawBody.byteLength > maxBodyBytes)
  ) {
    return Object.freeze({
      valid: false,
      reason: "payload_too_large",
      message: `Webhook payload exceeds maximum allowed size (${maxBodyBytes} bytes).`,
    });
  }

  const rawBodyBuf = toRawBodyBuffer(input.rawBody);
  if (rawBodyBuf.byteLength > maxBodyBytes) {
    return Object.freeze({
      valid: false,
      reason: "payload_too_large",
      message: `Webhook payload exceeds maximum allowed size (${maxBodyBytes} bytes).`,
    });
  }

  const toleranceSeconds =
    input.toleranceSeconds === undefined
      ? DEFAULT_WEBHOOK_TOLERANCE_SECONDS
      : input.toleranceSeconds;
  if (
    typeof toleranceSeconds !== "number" ||
    !Number.isSafeInteger(toleranceSeconds) ||
    toleranceSeconds < MIN_WEBHOOK_TOLERANCE_SECONDS ||
    toleranceSeconds > MAX_WEBHOOK_TOLERANCE_SECONDS
  ) {
    return Object.freeze({
      valid: false,
      reason: "invalid_tolerance",
      message: `Replay tolerance must be an integer between ${MIN_WEBHOOK_TOLERANCE_SECONDS} and ${MAX_WEBHOOK_TOLERANCE_SECONDS} seconds.`,
    });
  }

  const nowSeconds =
    input.nowSeconds === undefined ? Math.floor(Date.now() / 1000) : input.nowSeconds;
  if (
    typeof nowSeconds !== "number" ||
    !Number.isSafeInteger(nowSeconds) ||
    nowSeconds <= 0 ||
    nowSeconds > MAX_UNIX_TIMESTAMP_SECONDS
  ) {
    return Object.freeze({
      valid: false,
      reason: "invalid_timestamp",
      message: "Reference Unix timestamp must be a positive safe integer.",
    });
  }

  let rawHeader: string;
  const hasHeaders = input.headers !== undefined && input.headers !== null;
  const extractedFromHeaders = hasHeaders ? extractWebhookSignatureHeader(input.headers) : null;

  if (
    extractedFromHeaders !== null &&
    !extractedFromHeaders.ok &&
    (extractedFromHeaders.reason === "forbidden_legacy_header" ||
      extractedFromHeaders.reason === "duplicate_header" ||
      extractedFromHeaders.reason === "invalid_header_name" ||
      extractedFromHeaders.reason === "malformed_header")
  ) {
    return Object.freeze({
      valid: false,
      reason: extractedFromHeaders.reason,
      message: extractedFromHeaders.message,
    });
  }

  if (input.signatureHeader !== undefined && input.signatureHeader !== null) {
    if (typeof input.signatureHeader !== "string" || input.signatureHeader.trim() === "") {
      return Object.freeze({
        valid: false,
        reason: "missing_signature",
        message: `Missing ${PAYMOS_WEBHOOK_SIGNATURE_HEADER} header.`,
      });
    }
    if (
      extractedFromHeaders !== null &&
      extractedFromHeaders.ok &&
      extractedFromHeaders.value !== input.signatureHeader
    ) {
      return Object.freeze({
        valid: false,
        reason: "duplicate_header",
        message: `Conflicting ${PAYMOS_WEBHOOK_SIGNATURE_HEADER} values between signatureHeader and headers.`,
      });
    }
    rawHeader = input.signatureHeader;
  } else {
    const extracted = extractedFromHeaders ?? extractWebhookSignatureHeader(input.headers);
    if (!extracted.ok) {
      return Object.freeze({
        valid: false,
        reason: extracted.reason,
        message: extracted.message,
      });
    }
    rawHeader = extracted.value;
  }

  const parsed = parsePaymosWebhookSignatureHeader(rawHeader);
  if (!parsed) {
    return Object.freeze({
      valid: false,
      reason: "malformed_header",
      message: `Malformed ${PAYMOS_WEBHOOK_SIGNATURE_HEADER} header (expected t={unix},v1={64-lower-hex}).`,
    });
  }

  const skewSeconds = Math.abs(nowSeconds - parsed.timestamp);
  if (skewSeconds > toleranceSeconds) {
    return Object.freeze({
      valid: false,
      reason: "timestamp_skew",
      message: `Webhook timestamp skew (${skewSeconds}s) exceeds tolerance (${toleranceSeconds}s).`,
      timestamp: parsed.timestamp,
      skewSeconds,
    });
  }

  const signedPayload = Buffer.concat([Buffer.from(`${parsed.timestamp}.`, "utf8"), rawBodyBuf]);
  const candidateBuffers = parsed.signatures.map((sig) => Buffer.from(sig, "hex"));

  const candidateSecrets = collectCandidateSecrets(input.secret, input.previousSecret);
  if (!candidateSecrets) {
    const dummyExpected = createHmac("sha256", DUMMY_TIMING_HMAC_KEY)
      .update(signedPayload)
      .digest();
    for (const candidateBuf of candidateBuffers) {
      if (candidateBuf.byteLength === dummyExpected.byteLength) {
        timingSafeEqual(dummyExpected, candidateBuf);
      }
    }
    return Object.freeze({
      valid: false,
      reason: "empty_secret",
      message: "Webhook signing secret is required.",
      timestamp: parsed.timestamp,
      skewSeconds,
    });
  }

  let matchedIndex = -1;
  let matchedSecretIndex = -1;

  for (let secretIndex = 0; secretIndex < candidateSecrets.length; secretIndex += 1) {
    const expectedBuf = createHmac("sha256", Buffer.from(candidateSecrets[secretIndex]!, "utf8"))
      .update(signedPayload)
      .digest();

    for (let sigIndex = 0; sigIndex < candidateBuffers.length; sigIndex += 1) {
      const candidateBuf = candidateBuffers[sigIndex]!;
      const isMatch =
        candidateBuf.byteLength === expectedBuf.byteLength &&
        timingSafeEqual(expectedBuf, candidateBuf);
      if (isMatch && matchedIndex === -1) {
        matchedIndex = sigIndex;
        matchedSecretIndex = secretIndex;
      }
    }
  }

  if (matchedIndex !== -1) {
    return Object.freeze({
      valid: true,
      timestamp: parsed.timestamp,
      matchedIndex,
      matchedSecretIndex,
      signatureCount: parsed.signatures.length,
      skewSeconds,
    });
  }

  return Object.freeze({
    valid: false,
    reason: "signature_mismatch",
    message: "Webhook signature did not match payload bytes.",
    timestamp: parsed.timestamp,
    skewSeconds,
  });
}

/**
 * Decodes raw UTF-8 bytes, parses JSON with nesting-depth and prototype-pollution guards,
 * and validates the canonical Paymos webhook envelope (`event_id`, `event_type`, `version`,
 * `occurred_at`, `data`).
 */
export function parsePaymosWebhookEvent<TData = Record<string, unknown>>(
  rawBody: string | Uint8Array,
  options: { readonly maxBodyBytes?: number | undefined; readonly strictEventType?: boolean | undefined } = {},
): ParseWebhookEventResult<TData> {
  if (!isStringOrBytes(rawBody)) {
    return Object.freeze({
      ok: false,
      reason: "invalid_body",
      message: "Webhook rawBody must be a string or Uint8Array.",
    });
  }

  const maxBodyBytes = options.maxBodyBytes ?? MAX_WEBHOOK_PAYLOAD_BYTES;
  if (!Number.isSafeInteger(maxBodyBytes) || maxBodyBytes < 1 || maxBodyBytes > MAX_WEBHOOK_PAYLOAD_BYTES) {
    return Object.freeze({
      ok: false,
      reason: "invalid_body",
      message: `maxBodyBytes must be an integer between 1 and ${MAX_WEBHOOK_PAYLOAD_BYTES}.`,
    });
  }

  const byteLen =
    typeof rawBody === "string" ? Buffer.byteLength(rawBody, "utf8") : rawBody.byteLength;
  if (byteLen > maxBodyBytes) {
    return Object.freeze({
      ok: false,
      reason: "payload_too_large",
      message: `Webhook payload exceeds maximum allowed size (${maxBodyBytes} bytes).`,
    });
  }

  let jsonText: string;
  if (typeof rawBody === "string") {
    if (!isWellFormedUtf8String(rawBody)) {
      return Object.freeze({
        ok: false,
        reason: "invalid_utf8",
        message: "Webhook payload contains invalid UTF-8 surrogate code units.",
      });
    }
    jsonText = rawBody;
  } else {
    try {
      jsonText = fatalUtf8Decoder.decode(rawBody);
    } catch {
      return Object.freeze({
        ok: false,
        reason: "invalid_utf8",
        message: "Webhook payload is not valid UTF-8.",
      });
    }
  }

  let parsed: unknown;
  try {
    parsed = safeJsonParse(jsonText);
  } catch (err) {
    if (err instanceof UnsafeJsonKeyError) {
      return Object.freeze({
        ok: false,
        reason: "unsafe_json_payload",
        message: "Webhook payload contains forbidden prototype-polluting keys.",
      });
    }
    if (err instanceof JsonNestingDepthError) {
      return Object.freeze({
        ok: false,
        reason: "invalid_json",
        message: "Webhook payload exceeds maximum allowed JSON nesting depth.",
      });
    }
    return Object.freeze({
      ok: false,
      reason: "invalid_json",
      message: "Webhook payload is not valid JSON.",
    });
  }

  if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
    return Object.freeze({
      ok: false,
      reason: "validation_error",
      message: "Webhook payload must be a JSON object.",
    });
  }
  if (hasUnsafeOwnKeys(parsed)) {
    return Object.freeze({
      ok: false,
      reason: "unsafe_json_payload",
      message: "Webhook payload contains forbidden prototype-polluting keys.",
    });
  }

  const rec = parsed as Record<string, unknown>;
  if (typeof rec.event_id !== "string" || rec.event_id.trim() === "") {
    return Object.freeze({
      ok: false,
      reason: "validation_error",
      message: "Webhook payload is missing required string field event_id.",
    });
  }
  if (typeof rec.event_type !== "string" || rec.event_type.trim() === "") {
    return Object.freeze({
      ok: false,
      reason: "validation_error",
      message: "Webhook payload is missing required string field event_type.",
    });
  }
  const knownEventType = isPaymosWebhookEventType(rec.event_type);
  if (options.strictEventType === true && !knownEventType) {
    return Object.freeze({
      ok: false,
      reason: "validation_error",
      message: "Webhook event_type is not in the canonical Paymos webhook event catalog.",
    });
  }
  if (typeof rec.version !== "number" || !Number.isSafeInteger(rec.version) || rec.version < 1) {
    return Object.freeze({
      ok: false,
      reason: "validation_error",
      message: "Webhook payload is missing required positive integer field version.",
    });
  }
  if (
    typeof rec.occurred_at !== "number" ||
    !Number.isSafeInteger(rec.occurred_at) ||
    rec.occurred_at < 0 ||
    rec.occurred_at > MAX_UNIX_TIMESTAMP_SECONDS
  ) {
    return Object.freeze({
      ok: false,
      reason: "validation_error",
      message: "Webhook payload is missing required Unix timestamp field occurred_at.",
    });
  }
  if (rec.data === null || typeof rec.data !== "object" || Array.isArray(rec.data)) {
    return Object.freeze({
      ok: false,
      reason: "validation_error",
      message: "Webhook payload is missing required object field data.",
    });
  }

  return Object.freeze({
    ok: true,
    event: Object.freeze({
      event_id: rec.event_id,
      event_type: rec.event_type,
      known_event_type: knownEventType,
      version: rec.version,
      occurred_at: rec.occurred_at,
      data: rec.data as TData,
    }),
  });
}

/**
 * Verifies the Paymos `X-Webhook-Signature` HMAC over raw bytes FIRST, then strictly decodes UTF-8,
 * parses JSON safely, and validates the Paymos webhook envelope in one fail-closed call.
 */
export function verifyPaymosWebhook<TData = Record<string, unknown>>(
  input: VerifyPaymosWebhookInput,
): VerifyPaymosWebhookResult<TData> {
  const redactionList: (string | null | undefined)[] = [];
  if (input && typeof input === "object") {
    if (typeof input.secret === "string") {
      redactionList.push(input.secret);
    } else if (Array.isArray(input.secret)) {
      for (const s of input.secret) redactionList.push(s);
    }
    if (typeof input.previousSecret === "string") {
      redactionList.push(input.previousSecret);
    }
    if (typeof input.signatureHeader === "string") {
      redactionList.push(input.signatureHeader);
    }
  }

  const verification = verifyPaymosWebhookSignature(input);
  if (!verification.valid) {
    return Object.freeze({
      ok: false,
      stage: "signature",
      reason: verification.reason,
      message: redactAndTruncate(verification.message, 240, redactionList),
    });
  }

  const parsed = parsePaymosWebhookEvent<TData>(input.rawBody, {
    maxBodyBytes: input.maxBodyBytes,
    strictEventType: input.strictEventType,
  });
  if (!parsed.ok) {
    return Object.freeze({
      ok: false,
      stage: "payload",
      reason: parsed.reason,
      message: redactAndTruncate(parsed.message, 240, redactionList),
    });
  }

  return Object.freeze({
    ok: true,
    verification,
    event: parsed.event,
  });
}
