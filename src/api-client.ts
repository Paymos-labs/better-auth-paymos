import {
  DEFAULT_BASE_DELAY_MS,
  DEFAULT_MAX_RESPONSE_BYTES,
  DEFAULT_MAX_RETRIES,
  DEFAULT_MAX_RETRY_DELAY_MS,
  DEFAULT_TIMEOUT_MS,
  isPaymosCryptoAsset,
  isPaymosWithdrawalNetwork,
  MAX_RETRIES_LIMIT,
  MAX_TIMEOUT_MS,
  MAX_UNIX_TIMESTAMP_SECONDS,
  MIN_TIMEOUT_MS,
  MIN_UNIX_TIMESTAMP_SECONDS,
  PAYMOS_API_BASE_URL,
  PAYMOS_DEPOSIT_ONLY_NETWORKS,
  PAYMOS_REFUND_MODES,
  PAYMOS_REQUEST_TIMESTAMP_HEADER,
  PAYMOS_SIMULATE_DEPOSIT_STAGES,
  PAYMOS_SIMULATE_INVOICE_STAGES,
  PAYMOS_SIMULATE_REFUND_STATUSES,
  PAYMOS_TIME_PATH,
  PAYMOS_USER_AGENT,
  type PaymosSimulateDepositStage,
  type PaymosSimulateInvoiceStage,
  type PaymosSimulateRefundStatus,
} from "./catalog.js";
import {
  assertCheckoutUrl,
  validateCancelInvoiceRequest,
  validateCreateInvoiceRequest,
  validateInvoiceId,
  validateProjectId,
} from "./checkout.js";
import {
  hasUnsafeOwnKeys,
  PaymosApiError,
  PaymosConfigurationError,
  PaymosError,
  PaymosTransportError,
  PaymosValidationError,
  redactAndTruncate,
  safeJsonParse,
} from "./problem.js";
import {
  assertKeyScopeForPath,
  assertSafeApiPath,
  buildCanonicalQuery,
  encodePathSegment,
  normalizeApiBaseUrl,
  signPaymosRequest,
  validateApiKeyPair,
  type ParsedApiKeyPair,
} from "./signing.js";
import type {
  ConfirmInvoicePaymentRequest,
  CreateInvoiceRequest,
  CreatePaymentChannelRequest,
  CreateRefundRequest,
  CreateWithdrawalRequest,
  ListInvoicesParams,
  PaymosBalance,
  PaymosInvoice,
  PaymosInvoiceListPage,
  PaymosPaymentChannel,
  PaymosPaymentChannelDeposit,
  PaymosPaymentChannelDepositListPage,
  PaymosPaymentChannelListPage,
  PaymosRefund,
  PaymosRefundListPage,
  PaymosServerTimeResponse,
  PaymosWithdrawal,
  PaymosWithdrawalListPage,
  QueryParamsInput,
  SimulatePaymentChannelDepositRequest,
} from "./types.js";

export interface PaymosApiClientOptions {
  readonly apiKey: string;
  readonly apiSecret: string;
  /** Locked strictly to `https://api.paymos.io` unless `allowLoopbackHttp: true` is set for tests. */
  readonly baseUrl?: string | undefined;
  /** Explicit test-only opt-in for `http://127.0.0.1[:port]` or `http://[::1][:port]`. NEVER default. */
  readonly allowLoopbackHttp?: boolean | undefined;
  /** Single monotonic deadline across headers, body stream, and retries (ms). Defaults to `15000`. */
  readonly timeoutMs?: number | undefined;
  /** Maximum retries per contract.json retry policy (`0..10`). Defaults to `2`. */
  readonly maxRetries?: number | undefined;
  readonly baseDelayMs?: number | undefined;
  readonly maxRetryDelayMs?: number | undefined;
  readonly maxResponseBytes?: number | undefined;
  readonly userAgent?: string | undefined;
  readonly fetch?: typeof globalThis.fetch | undefined;
  readonly clock?: (() => number) | undefined;
  readonly sleep?: ((ms: number, signal?: AbortSignal) => Promise<void>) | undefined;
}

export interface PaymosRequestOptions {
  readonly method: string;
  readonly path: string;
  readonly query?: QueryParamsInput | undefined;
  readonly body?: unknown;
  readonly authenticated?: boolean | undefined;
  readonly maxRetries?: number | undefined;
  readonly timeoutMs?: number | undefined;
  readonly signal?: AbortSignal | undefined;
}

const SAFE_IDEMPOTENT_METHODS: ReadonlySet<string> = new Set(["GET", "HEAD", "OPTIONS"]);
const DEPOSIT_ONLY_NETWORK_SET: ReadonlySet<string> = new Set(PAYMOS_DEPOSIT_ONLY_NETWORKS);
const REFUND_MODE_SET: ReadonlySet<string> = new Set(PAYMOS_REFUND_MODES);
const SIMULATE_INVOICE_STAGE_SET: ReadonlySet<string> = new Set(PAYMOS_SIMULATE_INVOICE_STAGES);
const SIMULATE_REFUND_STATUS_SET: ReadonlySet<string> = new Set(PAYMOS_SIMULATE_REFUND_STATUSES);
const SIMULATE_DEPOSIT_STAGE_SET: ReadonlySet<string> = new Set(PAYMOS_SIMULATE_DEPOSIT_STAGES);
const FORBIDDEN_REFUND_FIELDS = [
  "amount",
  "currency",
  "network",
  "destination_address",
  "address",
  "parts",
] as const;
const ALLOWED_CREATE_PAYMENT_CHANNEL_FIELDS: ReadonlySet<string> = new Set([
  "project_id",
  "external_id",
]);
const ALLOWED_CREATE_WITHDRAWAL_FIELDS: ReadonlySet<string> = new Set([
  "destination_address",
  "network",
  "currency",
  "amount",
  "external_order_id",
]);
const ASCII_HTTP_METHOD_RE = /^[A-Za-z]+$/;
const CONTROL_CHAR_RE = /[\u0000-\u001f\u007f-\u009f\u2028\u2029]/;
const DECIMAL_AMOUNT_RE = /^(?:0|[1-9]\d{0,19})(?:\.\d{1,18})?$/;
const CANONICAL_INT_TOKEN_RE = /^(?:0|[1-9]\d{0,18})$/;
const fatalUtf8Decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

function shouldRetryStatus(method: string, status: number): boolean {
  if (status === 429) {
    return method === "POST" || SAFE_IDEMPOTENT_METHODS.has(method);
  }
  return status >= 500 && status <= 599 && SAFE_IDEMPOTENT_METHODS.has(method);
}

function parseRetryAfterMs(
  headerValue: string | null,
  nowMs: number,
  maxDelayMs: number,
): number | null {
  if (!headerValue) return null;
  const trimmed = headerValue.trim();
  if (/^\d+$/.test(trimmed)) {
    const seconds = Number(trimmed);
    if (!Number.isFinite(seconds) || seconds < 0) return maxDelayMs;
    const ms = seconds * 1000;
    return !Number.isFinite(ms) || ms > maxDelayMs ? maxDelayMs : ms;
  }
  if (/^[+-]?\d/.test(trimmed) || !/[A-Za-z]{3}/.test(trimmed)) {
    return null;
  }
  const parsedMs = Date.parse(trimmed);
  if (!Number.isFinite(parsedMs) || !Number.isFinite(nowMs)) {
    return null;
  }
  return Math.min(Math.max(0, parsedMs - nowMs), maxDelayMs);
}

function defaultSleep(ms: number, signal?: AbortSignal): Promise<void> {
  if (ms <= 0) return Promise.resolve();
  return new Promise((resolve, reject) => {
    if (signal?.aborted) {
      reject(signal.reason ?? new Error("Request aborted."));
      return;
    }
    const timer = setTimeout(() => {
      signal?.removeEventListener("abort", onAbort);
      resolve();
    }, ms);
    if (typeof timer.unref === "function") {
      timer.unref();
    }
    const onAbort = (): void => {
      clearTimeout(timer);
      reject(signal?.reason ?? new Error("Request aborted."));
    };
    signal?.addEventListener("abort", onAbort, { once: true });
  });
}

async function cancelBodySafely(response: Response): Promise<void> {
  try {
    await response.body?.cancel();
  } catch {
    // Ignore stream cancellation errors.
  }
}

async function readBoundedResponseText(
  response: Response,
  maxResponseBytes: number,
  signal: AbortSignal,
  secrets: readonly string[],
): Promise<string> {
  if (signal.aborted) {
    await cancelBodySafely(response);
    throw new Error("aborted");
  }

  const declaredLen = response.headers.get("content-length");
  if (declaredLen !== null && /^\d+$/.test(declaredLen.trim())) {
    const declaredBytes = Number(declaredLen.trim());
    if (Number.isFinite(declaredBytes) && declaredBytes > maxResponseBytes) {
      await cancelBodySafely(response);
      throw new PaymosTransportError(
        `Paymos API response exceeded maximum allowed size (${maxResponseBytes} bytes).`,
        { code: "response_too_large", secrets },
      );
    }
  }

  if (!response.body || typeof response.body.getReader !== "function") {
    const buf = new Uint8Array(await response.arrayBuffer());
    if (signal.aborted) {
      throw new Error("aborted");
    }
    if (buf.byteLength > maxResponseBytes) {
      throw new PaymosTransportError(
        `Paymos API response exceeded maximum allowed size (${maxResponseBytes} bytes).`,
        { code: "response_too_large", secrets },
      );
    }
    try {
      return fatalUtf8Decoder.decode(buf);
    } catch {
      throw new PaymosTransportError("Paymos API response contained invalid UTF-8.", {
        code: "invalid_response",
        secrets,
      });
    }
  }

  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let totalBytes = 0;

  const onAbort = (): void => {
    void reader.cancel().catch(() => {
      // Ignore cancellation errors on abort.
    });
  };
  if (signal.aborted) {
    onAbort();
  } else {
    signal.addEventListener("abort", onAbort, { once: true });
  }

  try {
    for (;;) {
      if (signal.aborted) {
        await reader.cancel().catch(() => undefined);
        throw new Error("aborted");
      }
      const { done, value } = await reader.read();
      if (signal.aborted) {
        await reader.cancel().catch(() => undefined);
        throw new Error("aborted");
      }
      if (done) break;
      if (value && value.byteLength > 0) {
        totalBytes += value.byteLength;
        if (totalBytes > maxResponseBytes) {
          await reader.cancel().catch(() => undefined);
          throw new PaymosTransportError(
            `Paymos API response exceeded maximum allowed size (${maxResponseBytes} bytes).`,
            { code: "response_too_large", secrets },
          );
        }
        chunks.push(value);
      }
    }
  } finally {
    signal.removeEventListener("abort", onAbort);
    try {
      reader.releaseLock();
    } catch {
      // Ignore release errors on cancelled readers.
    }
  }

  const combined = Buffer.concat(chunks, totalBytes);
  try {
    return fatalUtf8Decoder.decode(combined);
  } catch {
    throw new PaymosTransportError("Paymos API response contained invalid UTF-8.", {
      code: "invalid_response",
      secrets,
    });
  }
}

function requireNonEmptyString(value: unknown, field: string): string {
  if (typeof value !== "string" || value.trim() === "" || CONTROL_CHAR_RE.test(value)) {
    throw new PaymosValidationError(`${field} must be a non-empty string.`, {
      code: "validation_failed",
      field,
    });
  }
  return value.trim();
}

function parseServerTimePayload(rawJsonText: string): PaymosServerTimeResponse {
  let parsed: unknown;
  try {
    parsed = safeJsonParse(rawJsonText);
  } catch {
    throw new PaymosTransportError("Paymos /v1/time returned malformed or unsafe JSON.", {
      code: "invalid_response",
    });
  }
  if (
    parsed === null ||
    typeof parsed !== "object" ||
    Array.isArray(parsed) ||
    hasUnsafeOwnKeys(parsed)
  ) {
    throw new PaymosTransportError("Paymos /v1/time response must be a JSON object.", {
      code: "invalid_response",
    });
  }
  const serverTime = (parsed as Record<string, unknown>).server_time;
  if (
    typeof serverTime !== "number" ||
    !Number.isSafeInteger(serverTime) ||
    serverTime < MIN_UNIX_TIMESTAMP_SECONDS ||
    serverTime > MAX_UNIX_TIMESTAMP_SECONDS ||
    !CANONICAL_INT_TOKEN_RE.test(String(serverTime))
  ) {
    throw new PaymosTransportError("Paymos /v1/time returned an invalid server_time.", {
      code: "invalid_response",
    });
  }
  return Object.freeze({ server_time: serverTime });
}

function assertValidInvoiceCheckoutUrl(invoice: PaymosInvoice, expectedId?: string): PaymosInvoice {
  if (!invoice || typeof invoice !== "object" || typeof invoice.payment_url !== "string") {
    throw new PaymosTransportError(
      "Paymos API invoice response is missing a valid payment_url.",
      { code: "untrusted_checkout_url" },
    );
  }
  const targetId =
    expectedId ?? (typeof invoice.invoice_id === "string" ? invoice.invoice_id : undefined);
  try {
    assertCheckoutUrl(invoice.payment_url, targetId);
  } catch {
    throw new PaymosTransportError(
      "Upstream invoice payment_url failed Hosted Checkout allowlist validation.",
      { code: "untrusted_checkout_url" },
    );
  }
  return invoice;
}

/**
 * Zero-dependency Paymos Merchant API v1 client backed by native Node `crypto` and `fetch`.
 *
 * Security invariants:
 * - Single locked origin `https://api.paymos.io` (loopback `127.0.0.1` / `[::1]` only on explicit test opt-in)
 * - Strict key-scope/environment validation on raw + multi-pass percent-decoded lowercase paths
 * - `redirect: "manual"` with fail-closed 3xx refusal
 * - Single monotonic deadline spanning request headers, body stream (`reader.cancel()` on stall), and retries
 * - Bounded streaming response size and prototype-safe JSON decoding
 */
export class PaymosApiClient {
  readonly #apiKey: string;
  readonly #apiSecret: string;
  readonly #keyPair: ParsedApiKeyPair;
  readonly baseUrl: string;
  readonly #timeoutMs: number;
  readonly #maxRetries: number;
  readonly #baseDelayMs: number;
  readonly #maxRetryDelayMs: number;
  readonly #maxResponseBytes: number;
  readonly #userAgent: string;
  readonly #fetchImpl: typeof globalThis.fetch;
  readonly #clock: () => number;
  readonly #sleep: (ms: number, signal?: AbortSignal) => Promise<void>;

  readonly invoices: {
    readonly create: (input: CreateInvoiceRequest) => Promise<PaymosInvoice>;
    readonly get: (invoiceId: string) => Promise<PaymosInvoice>;
    readonly list: (params?: ListInvoicesParams) => Promise<PaymosInvoiceListPage>;
    readonly cancel: (invoiceId: string, reason: string) => Promise<PaymosInvoice>;
    readonly confirmPayment: (
      invoiceId: string,
      input: ConfirmInvoicePaymentRequest,
    ) => Promise<PaymosInvoice>;
  };

  readonly paymentChannels: {
    readonly create: (input: CreatePaymentChannelRequest) => Promise<PaymosPaymentChannel>;
    readonly get: (paymentChannelId: string) => Promise<PaymosPaymentChannel>;
    readonly list: (query?: QueryParamsInput) => Promise<PaymosPaymentChannelListPage>;
    readonly block: (paymentChannelId: string) => Promise<PaymosPaymentChannel>;
    readonly unblock: (paymentChannelId: string) => Promise<PaymosPaymentChannel>;
  };

  readonly paymentChannelDeposits: {
    readonly get: (depositId: string) => Promise<PaymosPaymentChannelDeposit>;
    readonly list: (query?: QueryParamsInput) => Promise<PaymosPaymentChannelDepositListPage>;
  };

  readonly refunds: {
    readonly create: (input: CreateRefundRequest) => Promise<PaymosRefund>;
    readonly get: (refundId: string) => Promise<PaymosRefund>;
    readonly list: (query?: QueryParamsInput) => Promise<PaymosRefundListPage>;
  };

  readonly withdrawals: {
    readonly create: (input: CreateWithdrawalRequest) => Promise<PaymosWithdrawal>;
    readonly get: (withdrawalId: string) => Promise<PaymosWithdrawal>;
    readonly list: (query?: QueryParamsInput) => Promise<PaymosWithdrawalListPage>;
    readonly cancel: (withdrawalId: string, reason: string) => Promise<PaymosWithdrawal>;
  };

  readonly balances: {
    readonly get: () => Promise<PaymosBalance[]>;
  };

  readonly sandbox: {
    readonly simulateInvoicePayment: (
      invoiceId: string,
      stage: PaymosSimulateInvoiceStage,
    ) => Promise<PaymosInvoice>;
    readonly simulateWithdrawalCompletion: (withdrawalId: string) => Promise<PaymosWithdrawal>;
    readonly simulateRefund: (
      refundId: string,
      status: PaymosSimulateRefundStatus,
    ) => Promise<PaymosRefund>;
    readonly simulatePaymentChannelDeposit: (
      paymentChannelId: string,
      input: SimulatePaymentChannelDepositRequest,
    ) => Promise<PaymosPaymentChannelDeposit>;
  };

  constructor(options: PaymosApiClientOptions) {
    if (!options || typeof options !== "object") {
      throw new PaymosConfigurationError("PaymosApiClient options are required.");
    }

    const keyPair = validateApiKeyPair(options.apiKey, options.apiSecret);
    this.#apiKey = options.apiKey;
    this.#apiSecret = options.apiSecret;
    this.#keyPair = keyPair;

    this.baseUrl = normalizeApiBaseUrl(options.baseUrl ?? PAYMOS_API_BASE_URL, {
      allowLoopbackHttp: options.allowLoopbackHttp,
    });

    const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
    if (
      typeof timeoutMs !== "number" ||
      !Number.isSafeInteger(timeoutMs) ||
      timeoutMs < MIN_TIMEOUT_MS ||
      timeoutMs > MAX_TIMEOUT_MS
    ) {
      throw new PaymosConfigurationError(
        `timeoutMs must be an integer between ${MIN_TIMEOUT_MS} and ${MAX_TIMEOUT_MS}.`,
      );
    }
    this.#timeoutMs = timeoutMs;

    const maxRetries = options.maxRetries ?? DEFAULT_MAX_RETRIES;
    if (
      typeof maxRetries !== "number" ||
      !Number.isSafeInteger(maxRetries) ||
      maxRetries < 0 ||
      maxRetries > MAX_RETRIES_LIMIT
    ) {
      throw new PaymosConfigurationError(
        `maxRetries must be an integer between 0 and ${MAX_RETRIES_LIMIT}.`,
      );
    }
    this.#maxRetries = maxRetries;

    const baseDelayMs = options.baseDelayMs ?? DEFAULT_BASE_DELAY_MS;
    if (typeof baseDelayMs !== "number" || !Number.isSafeInteger(baseDelayMs) || baseDelayMs < 0) {
      throw new PaymosConfigurationError("baseDelayMs must be a non-negative safe integer.");
    }
    this.#baseDelayMs = baseDelayMs;

    const maxRetryDelayMs = options.maxRetryDelayMs ?? DEFAULT_MAX_RETRY_DELAY_MS;
    if (
      typeof maxRetryDelayMs !== "number" ||
      !Number.isSafeInteger(maxRetryDelayMs) ||
      maxRetryDelayMs < 0
    ) {
      throw new PaymosConfigurationError("maxRetryDelayMs must be a non-negative safe integer.");
    }
    this.#maxRetryDelayMs = maxRetryDelayMs;

    const maxResponseBytes = options.maxResponseBytes ?? DEFAULT_MAX_RESPONSE_BYTES;
    if (
      typeof maxResponseBytes !== "number" ||
      !Number.isSafeInteger(maxResponseBytes) ||
      maxResponseBytes < 32
    ) {
      throw new PaymosConfigurationError("maxResponseBytes must be a safe integer >= 32.");
    }
    this.#maxResponseBytes = maxResponseBytes;

    const userAgent = options.userAgent ?? PAYMOS_USER_AGENT;
    if (
      typeof userAgent !== "string" ||
      userAgent.trim() === "" ||
      CONTROL_CHAR_RE.test(userAgent) ||
      !userAgent.startsWith("paymos-")
    ) {
      throw new PaymosConfigurationError(
        'userAgent must start with "paymos-" and contain no control characters.',
      );
    }
    this.#userAgent = userAgent;

    const fetchImpl = options.fetch ?? globalThis.fetch;
    if (typeof fetchImpl !== "function") {
      throw new PaymosConfigurationError("A Fetch implementation is required.");
    }
    this.#fetchImpl = fetchImpl;
    this.#clock = options.clock ?? Date.now;
    this.#sleep = options.sleep ?? defaultSleep;

    this.invoices = Object.freeze({
      create: async (input: CreateInvoiceRequest): Promise<PaymosInvoice> => {
        const validated = validateCreateInvoiceRequest(input);
        const invoice = await this.request<PaymosInvoice>({
          method: "POST",
          path: "/v1/invoices",
          body: validated,
        });
        return assertValidInvoiceCheckoutUrl(invoice);
      },
      get: async (invoiceId: string): Promise<PaymosInvoice> => {
        const safeId = validateInvoiceId(invoiceId);
        const invoice = await this.request<PaymosInvoice>({
          method: "GET",
          path: `/v1/invoices/${encodePathSegment(safeId, "invoice_id")}`,
        });
        return assertValidInvoiceCheckoutUrl(invoice, safeId);
      },
      list: async (params: ListInvoicesParams = {}): Promise<PaymosInvoiceListPage> => {
        const query: Record<string, string | number | readonly string[]> = {};
        if (typeof params.project_id === "string" && params.project_id.trim() !== "") {
          query.project_id = params.project_id.trim();
        }
        if (Array.isArray(params.status) && params.status.length > 0) {
          query.status = params.status;
        } else if (typeof params.status === "string" && params.status.trim() !== "") {
          query.status = params.status.trim();
        }
        if (
          typeof params.external_order_id === "string" &&
          params.external_order_id.trim() !== ""
        ) {
          query.external_order_id = params.external_order_id.trim();
        }
        if (typeof params.created_from === "number" && Number.isFinite(params.created_from)) {
          query.created_from = Math.floor(params.created_from);
        }
        if (typeof params.created_to === "number" && Number.isFinite(params.created_to)) {
          query.created_to = Math.floor(params.created_to);
        }
        if (typeof params.limit === "number" && Number.isFinite(params.limit)) {
          query.limit = Math.floor(params.limit);
        }
        if (typeof params.cursor === "string" && params.cursor.trim() !== "") {
          query.cursor = params.cursor.trim();
        }
        return this.request<PaymosInvoiceListPage>({
          method: "GET",
          path: "/v1/invoices",
          query,
        });
      },
      cancel: async (invoiceId: string, reason: string): Promise<PaymosInvoice> => {
        const safeId = validateInvoiceId(invoiceId);
        const validated = validateCancelInvoiceRequest({ reason });
        const invoice = await this.request<PaymosInvoice>({
          method: "POST",
          path: `/v1/invoices/${encodePathSegment(safeId, "invoice_id")}/cancel`,
          body: validated,
        });
        if (typeof invoice?.payment_url === "string") {
          assertValidInvoiceCheckoutUrl(invoice, safeId);
        }
        return invoice;
      },
      confirmPayment: async (
        invoiceId: string,
        input: ConfirmInvoicePaymentRequest,
      ): Promise<PaymosInvoice> => {
        const safeId = validateInvoiceId(invoiceId);
        const currency = requireNonEmptyString(input?.currency, "currency").toUpperCase();
        const network = requireNonEmptyString(input?.network, "network").toUpperCase();
        return this.request<PaymosInvoice>({
          method: "POST",
          path: `/v1/invoices/${encodePathSegment(safeId, "invoice_id")}/confirm-payment`,
          body: { currency, network },
        });
      },
    });

    this.paymentChannels = Object.freeze({
      create: async (input: CreatePaymentChannelRequest): Promise<PaymosPaymentChannel> => {
        if (input === null || typeof input !== "object" || Array.isArray(input)) {
          throw new PaymosValidationError("paymentChannels.create input must be a plain object.");
        }
        if (hasUnsafeOwnKeys(input)) {
          throw new PaymosValidationError("paymentChannels.create input contains forbidden object keys.", {
            code: "unsafe_json_payload",
          });
        }
        for (const key of Object.keys(input)) {
          if (!ALLOWED_CREATE_PAYMENT_CHANNEL_FIELDS.has(key)) {
            const safeKey = redactAndTruncate(key, 64);
            throw new PaymosValidationError(
              `Unknown field "${safeKey}" is not allowed on paymentChannels.create (only project_id and external_id are supported).`,
              { code: "unknown_field", field: safeKey },
            );
          }
        }
        const projectId = validateProjectId(input.project_id, "project_id");
        const externalId = requireNonEmptyString(input.external_id, "external_id");
        return this.request<PaymosPaymentChannel>({
          method: "POST",
          path: "/v1/payment-channels",
          body: { project_id: projectId, external_id: externalId },
        });
      },
      get: async (paymentChannelId: string): Promise<PaymosPaymentChannel> => {
        const safeId = encodePathSegment(
          requireNonEmptyString(paymentChannelId, "payment_channel_id"),
          "payment_channel_id",
        );
        return this.request<PaymosPaymentChannel>({
          method: "GET",
          path: `/v1/payment-channels/${safeId}`,
        });
      },
      list: async (query?: QueryParamsInput): Promise<PaymosPaymentChannelListPage> =>
        this.request<PaymosPaymentChannelListPage>({
          method: "GET",
          path: "/v1/payment-channels",
          query,
        }),
      block: async (paymentChannelId: string): Promise<PaymosPaymentChannel> => {
        const safeId = encodePathSegment(
          requireNonEmptyString(paymentChannelId, "payment_channel_id"),
          "payment_channel_id",
        );
        return this.request<PaymosPaymentChannel>({
          method: "POST",
          path: `/v1/payment-channels/${safeId}/block`,
        });
      },
      unblock: async (paymentChannelId: string): Promise<PaymosPaymentChannel> => {
        const safeId = encodePathSegment(
          requireNonEmptyString(paymentChannelId, "payment_channel_id"),
          "payment_channel_id",
        );
        return this.request<PaymosPaymentChannel>({
          method: "POST",
          path: `/v1/payment-channels/${safeId}/unblock`,
        });
      },
    });

    this.paymentChannelDeposits = Object.freeze({
      get: async (depositId: string): Promise<PaymosPaymentChannelDeposit> => {
        const safeId = encodePathSegment(
          requireNonEmptyString(depositId, "deposit_id"),
          "deposit_id",
        );
        return this.request<PaymosPaymentChannelDeposit>({
          method: "GET",
          path: `/v1/payment-channel-deposits/${safeId}`,
        });
      },
      list: async (query?: QueryParamsInput): Promise<PaymosPaymentChannelDepositListPage> =>
        this.request<PaymosPaymentChannelDepositListPage>({
          method: "GET",
          path: "/v1/payment-channel-deposits",
          query,
        }),
    });

    this.refunds = Object.freeze({
      create: async (input: CreateRefundRequest): Promise<PaymosRefund> => {
        if (!input || typeof input !== "object") {
          throw new PaymosValidationError("refunds.create input is required.");
        }
        const rawRecord = input as unknown as Record<string, unknown>;
        for (const forbidden of FORBIDDEN_REFUND_FIELDS) {
          if (
            Object.prototype.hasOwnProperty.call(rawRecord, forbidden) &&
            rawRecord[forbidden] !== undefined
          ) {
            throw new PaymosValidationError(
              `Refunds are server-calculated and must not include "${forbidden}".`,
              { code: "forbidden_refund_field", field: forbidden },
            );
          }
        }
        const invoiceId = validateInvoiceId(input.invoice_id);
        const mode = requireNonEmptyString(input.mode, "mode");
        if (!REFUND_MODE_SET.has(mode)) {
          throw new PaymosValidationError('Refund mode must be "full" or "overpayment".', {
            field: "mode",
          });
        }
        const externalOrderId = requireNonEmptyString(input.external_order_id, "external_order_id");
        if (externalOrderId.length > 200) {
          throw new PaymosValidationError("Refund external_order_id must be <= 200 characters.", {
            field: "external_order_id",
          });
        }
        return this.request<PaymosRefund>({
          method: "POST",
          path: "/v1/refunds",
          body: { invoice_id: invoiceId, mode, external_order_id: externalOrderId },
        });
      },
      get: async (refundId: string): Promise<PaymosRefund> => {
        const safeId = encodePathSegment(
          requireNonEmptyString(refundId, "refund_id"),
          "refund_id",
        );
        return this.request<PaymosRefund>({
          method: "GET",
          path: `/v1/refunds/${safeId}`,
        });
      },
      list: async (query?: QueryParamsInput): Promise<PaymosRefundListPage> =>
        this.request<PaymosRefundListPage>({
          method: "GET",
          path: "/v1/refunds",
          query,
        }),
    });

    this.withdrawals = Object.freeze({
      create: async (input: CreateWithdrawalRequest): Promise<PaymosWithdrawal> => {
        if (input === null || typeof input !== "object" || Array.isArray(input)) {
          throw new PaymosValidationError("withdrawals.create input must be a plain object.");
        }
        if (hasUnsafeOwnKeys(input)) {
          throw new PaymosValidationError("withdrawals.create input contains forbidden object keys.", {
            code: "unsafe_json_payload",
          });
        }
        for (const key of Object.keys(input)) {
          if (!ALLOWED_CREATE_WITHDRAWAL_FIELDS.has(key)) {
            const safeKey = redactAndTruncate(key, 64);
            throw new PaymosValidationError(
              `Unknown field "${safeKey}" is not allowed on withdrawals.create.`,
              { code: "unknown_field", field: safeKey },
            );
          }
        }
        const destinationAddress = requireNonEmptyString(
          input.destination_address,
          "destination_address",
        );
        const network = requireNonEmptyString(input.network, "network").toUpperCase();
        if (DEPOSIT_ONLY_NETWORK_SET.has(network)) {
          throw new PaymosValidationError(
            `Network "${network}" is deposit-only on Paymos and does not support withdrawals.`,
            { field: "network" },
          );
        }
        if (!isPaymosWithdrawalNetwork(network)) {
          throw new PaymosValidationError(
            "Unsupported Paymos withdrawal network. Expected one of the 11 canonical withdrawal networks.",
            { code: "invalid_network", field: "network" },
          );
        }
        const currency = requireNonEmptyString(input.currency, "currency").toUpperCase();
        if (!isPaymosCryptoAsset(currency)) {
          throw new PaymosValidationError(
            "Unsupported withdrawal currency. Expected one of 4 stablecoins (USDT, USDC, USD1, DAI) or gold-backed XAUT.",
            { code: "invalid_currency", field: "currency" },
          );
        }
        const amount = requireNonEmptyString(input.amount, "amount");
        if (!DECIMAL_AMOUNT_RE.test(amount) || !/[1-9]/.test(amount)) {
          throw new PaymosValidationError("amount must be a positive canonical decimal string.", {
            field: "amount",
          });
        }
        const externalOrderId = requireNonEmptyString(input.external_order_id, "external_order_id");
        return this.request<PaymosWithdrawal>({
          method: "POST",
          path: "/v1/withdrawals",
          body: {
            destination_address: destinationAddress,
            network,
            currency,
            amount,
            external_order_id: externalOrderId,
          },
        });
      },
      get: async (withdrawalId: string): Promise<PaymosWithdrawal> => {
        const safeId = encodePathSegment(
          requireNonEmptyString(withdrawalId, "withdrawal_id"),
          "withdrawal_id",
        );
        return this.request<PaymosWithdrawal>({
          method: "GET",
          path: `/v1/withdrawals/${safeId}`,
        });
      },
      list: async (query?: QueryParamsInput): Promise<PaymosWithdrawalListPage> =>
        this.request<PaymosWithdrawalListPage>({
          method: "GET",
          path: "/v1/withdrawals",
          query,
        }),
      cancel: async (withdrawalId: string, reason: string): Promise<PaymosWithdrawal> => {
        const safeId = encodePathSegment(
          requireNonEmptyString(withdrawalId, "withdrawal_id"),
          "withdrawal_id",
        );
        const validated = validateCancelInvoiceRequest({ reason });
        return this.request<PaymosWithdrawal>({
          method: "POST",
          path: `/v1/withdrawals/${safeId}/cancel`,
          body: validated,
        });
      },
    });

    this.balances = Object.freeze({
      get: async (): Promise<PaymosBalance[]> => this.getBalances(),
    });

    this.sandbox = Object.freeze({
      simulateInvoicePayment: async (
        invoiceId: string,
        stage: PaymosSimulateInvoiceStage,
      ): Promise<PaymosInvoice> => {
        const safeId = validateInvoiceId(invoiceId);
        if (!SIMULATE_INVOICE_STAGE_SET.has(stage)) {
          throw new PaymosValidationError("Invalid sandbox invoice simulation stage.");
        }
        return this.request<PaymosInvoice>({
          method: "POST",
          path: `/v1/sandbox/invoices/${encodePathSegment(safeId, "invoice_id")}/simulate-payment`,
          body: { stage },
        });
      },
      simulateWithdrawalCompletion: async (withdrawalId: string): Promise<PaymosWithdrawal> => {
        const safeId = encodePathSegment(
          requireNonEmptyString(withdrawalId, "withdrawal_id"),
          "withdrawal_id",
        );
        return this.request<PaymosWithdrawal>({
          method: "POST",
          path: `/v1/sandbox/withdrawals/${safeId}/simulate-completion`,
        });
      },
      simulateRefund: async (
        refundId: string,
        status: PaymosSimulateRefundStatus,
      ): Promise<PaymosRefund> => {
        const safeId = encodePathSegment(
          requireNonEmptyString(refundId, "refund_id"),
          "refund_id",
        );
        if (!SIMULATE_REFUND_STATUS_SET.has(status)) {
          throw new PaymosValidationError("Invalid sandbox refund simulation status.");
        }
        return this.request<PaymosRefund>({
          method: "POST",
          path: `/v1/sandbox/refunds/${safeId}/simulate`,
          body: { status },
        });
      },
      simulatePaymentChannelDeposit: async (
        paymentChannelId: string,
        input: SimulatePaymentChannelDepositRequest,
      ): Promise<PaymosPaymentChannelDeposit> => {
        const safeId = encodePathSegment(
          requireNonEmptyString(paymentChannelId, "payment_channel_id"),
          "payment_channel_id",
        );
        const amount = requireNonEmptyString(input?.amount, "amount");
        const currency = requireNonEmptyString(input?.currency, "currency").toUpperCase();
        const network = requireNonEmptyString(input?.network, "network").toUpperCase();
        const body: Record<string, unknown> = { amount, currency, network };
        if (input?.stage !== undefined) {
          if (!SIMULATE_DEPOSIT_STAGE_SET.has(input.stage)) {
            throw new PaymosValidationError("Invalid sandbox deposit simulation stage.");
          }
          body.stage = input.stage as PaymosSimulateDepositStage;
        }
        return this.request<PaymosPaymentChannelDeposit>({
          method: "POST",
          path: `/v1/sandbox/payment-channels/${safeId}/simulate-deposit`,
          body,
        });
      },
    });
  }

  get keyScope(): ParsedApiKeyPair["scope"] {
    return this.#keyPair.scope;
  }

  get keyEnvironment(): ParsedApiKeyPair["environment"] {
    return this.#keyPair.environment;
  }

  #getSecrets(): readonly string[] {
    return [this.#apiKey, this.#apiSecret];
  }

  toJSON(): Record<string, unknown> {
    return {
      name: "PaymosApiClient",
      baseUrl: this.baseUrl,
      scope: this.#keyPair.scope,
      environment: this.#keyPair.environment,
      timeoutMs: this.#timeoutMs,
      maxRetries: this.#maxRetries,
      maxResponseBytes: this.#maxResponseBytes,
    };
  }

  /** Unsigned `GET /v1/time` — sends ZERO `Authorization` or `X-Request-Timestamp` headers. */
  async getTime(): Promise<PaymosServerTimeResponse> {
    const raw = await this.request<unknown>({
      method: "GET",
      path: PAYMOS_TIME_PATH,
      authenticated: false,
    });
    return parseServerTimePayload(JSON.stringify(raw));
  }

  /** `GET /v1/balances` — requires a Payout key (`rk_live_*` or `rk_test_*`). */
  async getBalances(): Promise<PaymosBalance[]> {
    return this.request<PaymosBalance[]>({
      method: "GET",
      path: "/v1/balances",
    });
  }

  /**
   * Executes a Paymos Merchant API v1 request with:
   * - strict path/scope/environment validation
   * - canonical HMAC-SHA256 signing (except unsigned `/v1/time`)
   * - `redirect: "manual"` + 3xx refusal
   * - single monotonic deadline across headers, streaming body read (`reader.cancel()`), and retries
   * - bounded response size and prototype-safe JSON parsing
   */
  async request<T = Record<string, unknown>>(options: PaymosRequestOptions): Promise<T> {
    if (typeof options.method !== "string" || !ASCII_HTTP_METHOD_RE.test(options.method)) {
      throw new PaymosValidationError("HTTP method must be a non-empty ASCII alphabetic token.");
    }
    const safePath = assertSafeApiPath(options.path);
    const method = options.method.toUpperCase();
    if ((method === "GET" || method === "HEAD") && options.body !== undefined) {
      throw new PaymosValidationError(`HTTP ${method} requests must not include a request body.`);
    }

    const authenticated = options.authenticated !== false;
    if (authenticated) {
      assertKeyScopeForPath(this.#keyPair, safePath);
    } else if (safePath !== PAYMOS_TIME_PATH || method !== "GET") {
      throw new PaymosValidationError(
        `Only GET ${PAYMOS_TIME_PATH} may be called without HMAC-SHA256 authentication.`,
      );
    }

    const queryString = options.query ? buildCanonicalQuery(options.query) : "";
    const bodyString = options.body === undefined ? "" : JSON.stringify(options.body);
    const url = `${this.baseUrl}${safePath}${queryString}`;

    const maxRetries = options.maxRetries ?? this.#maxRetries;
    if (
      !Number.isSafeInteger(maxRetries) ||
      maxRetries < 0 ||
      maxRetries > MAX_RETRIES_LIMIT
    ) {
      throw new PaymosConfigurationError(
        `Request maxRetries must be an integer between 0 and ${MAX_RETRIES_LIMIT}.`,
      );
    }

    const totalTimeoutMs = options.timeoutMs ?? this.#timeoutMs;
    if (
      !Number.isSafeInteger(totalTimeoutMs) ||
      totalTimeoutMs < MIN_TIMEOUT_MS ||
      totalTimeoutMs > MAX_TIMEOUT_MS
    ) {
      throw new PaymosConfigurationError(
        `timeoutMs must be an integer between ${MIN_TIMEOUT_MS} and ${MAX_TIMEOUT_MS}.`,
      );
    }

    const secrets = this.#getSecrets();
    // Single monotonic deadline covering all headers, body streaming, and retries.
    const deadlineMs = performance.now() + totalTimeoutMs;
    let attempt = 0;

    for (;;) {
      if (options.signal?.aborted) {
        throw new PaymosTransportError("Paymos request was cancelled.", {
          code: "aborted",
          secrets,
        });
      }

      const remainingMs = Math.ceil(deadlineMs - performance.now());
      if (remainingMs <= 0) {
        throw new PaymosTransportError(
          `Paymos request timed out after ${totalTimeoutMs}ms.`,
          { code: "timeout", secrets },
        );
      }

      const headers = new Headers({
        Accept: "application/json",
        "Accept-Encoding": "identity",
        "User-Agent": this.#userAgent,
      });

      if (authenticated) {
        const timestamp = Math.floor(this.#clock() / 1000);
        const signed = signPaymosRequest({
          apiKey: this.#apiKey,
          apiSecret: this.#apiSecret,
          timestamp,
          method,
          path: safePath,
          query: queryString,
          body: bodyString,
        });
        headers.set("Authorization", signed.headers.Authorization);
        headers.set(PAYMOS_REQUEST_TIMESTAMP_HEADER, signed.headers[PAYMOS_REQUEST_TIMESTAMP_HEADER]);
      }

      if (bodyString !== "") {
        headers.set("Content-Type", "application/json");
      }

      const controller = new AbortController();
      let timedOut = false;

      const onExternalAbort = (): void => {
        controller.abort();
      };
      options.signal?.addEventListener("abort", onExternalAbort, { once: true });

      const timer = setTimeout(() => {
        timedOut = true;
        controller.abort();
      }, remainingMs);
      if (typeof timer.unref === "function") {
        timer.unref();
      }

      let retryDelayMs: number | undefined;

      try {
        const init: RequestInit = {
          method,
          headers,
          redirect: "manual",
          signal: controller.signal,
        };
        if (bodyString !== "") {
          init.body = bodyString;
        }

        const response = await this.#fetchImpl(url, init);

        if (
          response.type === "opaqueredirect" ||
          (response.status >= 300 && response.status < 400)
        ) {
          await cancelBodySafely(response);
          throw new PaymosTransportError(
            `Paymos API refused unexpected HTTP ${response.status || "3xx"} redirect.`,
            { code: "redirect_refused", secrets },
          );
        }

        if (shouldRetryStatus(method, response.status) && attempt < maxRetries) {
          const retryAfter = parseRetryAfterMs(
            response.headers.get("retry-after"),
            this.#clock(),
            this.#maxRetryDelayMs,
          );
          await cancelBodySafely(response);
          const backoff = this.#baseDelayMs * 2 ** attempt;
          attempt += 1;
          retryDelayMs = Math.min(Math.max(backoff, retryAfter ?? 0), this.#maxRetryDelayMs);
        } else {
          const rawText = await readBoundedResponseText(
            response,
            this.#maxResponseBytes,
            controller.signal,
            secrets,
          );

          if (!response.ok) {
            throw new PaymosApiError(response.status, rawText, response.headers, { secrets });
          }

          if (rawText.trim() === "") {
            return {} as T;
          }

          try {
            const parsed = safeJsonParse(rawText);
            if (hasUnsafeOwnKeys(parsed)) {
              throw new PaymosTransportError("Paymos API returned unsafe JSON keys.", {
                code: "invalid_response",
                secrets,
              });
            }
            return parsed as T;
          } catch (parseErr) {
            if (parseErr instanceof PaymosError) throw parseErr;
            throw new PaymosTransportError("Paymos API returned invalid or unsafe JSON.", {
              code: "invalid_response",
              secrets,
            });
          }
        }
      } catch (err) {
        if (
          err instanceof PaymosApiError ||
          err instanceof PaymosValidationError ||
          err instanceof PaymosConfigurationError ||
          (err instanceof PaymosTransportError &&
            (err.code === "redirect_refused" ||
              err.code === "response_too_large" ||
              err.code === "invalid_response"))
        ) {
          throw err;
        }
        if (timedOut) {
          throw new PaymosTransportError(
            `Paymos request timed out after ${totalTimeoutMs}ms.`,
            { code: "timeout", secrets },
          );
        }
        if (options.signal?.aborted) {
          throw new PaymosTransportError("Paymos request was cancelled.", {
            code: "aborted",
            secrets,
          });
        }
        if (attempt >= maxRetries || !SAFE_IDEMPOTENT_METHODS.has(method)) {
          throw new PaymosTransportError("Paymos API transport request failed.", {
            code: "network_error",
            secrets,
          });
        }
        const backoff = this.#baseDelayMs * 2 ** attempt;
        attempt += 1;
        retryDelayMs = Math.min(backoff, this.#maxRetryDelayMs);
      } finally {
        clearTimeout(timer);
        options.signal?.removeEventListener("abort", onExternalAbort);
      }

      if (retryDelayMs !== undefined) {
        const remainingForRetry = Math.floor(deadlineMs - performance.now());
        if (remainingForRetry <= 0) {
          throw new PaymosTransportError(
            `Paymos request timed out after ${totalTimeoutMs}ms.`,
            { code: "timeout", secrets },
          );
        }
        const boundedSleepMs = Math.min(retryDelayMs, remainingForRetry);
        try {
          await this.#sleep(boundedSleepMs, options.signal);
        } catch {
          throw new PaymosTransportError("Paymos request retry sleep was cancelled.", {
            code: "aborted",
            secrets,
          });
        }
      }
    }
  }
}

Object.defineProperty(PaymosApiClient.prototype, Symbol.for("nodejs.util.inspect.custom"), {
  value: function inspectPaymosApiClient(this: PaymosApiClient): Record<string, unknown> {
    return this.toJSON();
  },
  configurable: true,
  writable: true,
});
