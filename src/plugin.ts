import type { BetterAuthPlugin } from "better-auth";
import { createAuthEndpoint, getSessionFromCtx, sessionMiddleware } from "better-auth/api";
import {
  DEFAULT_MAX_REQUEST_BODY_BYTES,
  DEFAULT_WEBHOOK_BODY_READ_TIMEOUT_MS,
  DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
  getPaymosHttpErrorCategory,
  MAX_TIMEOUT_MS,
  MAX_WEBHOOK_PAYLOAD_BYTES,
  MAX_WEBHOOK_TOLERANCE_SECONDS,
  MIN_TIMEOUT_MS,
  MIN_WEBHOOK_TOLERANCE_SECONDS,
  PACKAGE_VERSION,
  PAYMOS_ERROR_CODES,
} from "./catalog.js";
import {
  PaymosApiClient,
  type PaymosApiClientOptions,
} from "./api-client.js";
import {
  assertCheckoutUrl,
  validateCancelInvoiceRequest,
  validateCreateInvoiceRequest,
  validateInvoiceId,
  validateProjectId,
} from "./checkout.js";
import { encodePathSegment } from "./signing.js";
import {
  createProblemDetails,
  hasUnsafeOwnKeys,
  JsonNestingDepthError,
  PaymosApiError,
  PaymosConfigurationError,
  PaymosProblemDetails,
  PaymosTransportError,
  PaymosValidationError,
  safeJsonParse,
  UnsafeJsonKeyError,
  type ProblemErrorItem,
} from "./problem.js";
import type {
  BetterAuthSessionPayload,
  CreateInvoiceRequest,
  PaymosAuthorizeContext,
  PaymosAuthorizeHook,
  PaymosInvoice,
  PaymosResolveInvoiceHook,
  PaymosWebhookAckResponse,
  PaymosWebhookEvent,
  PaymosWebhookEventHandler,
  PaymosWebhookHookContext,
} from "./types.js";
import {
  isJsonWebhookContentType,
  verifyPaymosWebhook,
} from "./webhooks.js";

export interface PaymosPluginOptions {
  /** Paymos Payment API key (`pk_live_*` or `pk_test_*`). Optional if `client` is supplied or only webhooks are used. */
  readonly apiKey?: string | undefined;
  /** Paymos API secret (`sk_live_*` or `sk_test_*`) matching `apiKey` environment. */
  readonly apiSecret?: string | undefined;
  /** Optional pre-configured {@link PaymosApiClient} instance. */
  readonly client?: PaymosApiClient | undefined;
  /** Optional default `prj_*` project ID used when `project_id` is omitted on `POST /paymos/invoices`. */
  readonly defaultProjectId?: string | undefined;
  /**
   * When `false` (default) and `defaultProjectId` is configured, `POST /paymos/invoices`
   * rejects any caller-supplied `project_id` that does not match `defaultProjectId` with HTTP 403 (`forbidden_project_id`).
   */
  readonly allowProjectIdOverride?: boolean | undefined;
  /** Optional explicit Paymos environment (`"production"`/`"live"` or `"sandbox"`/`"test"`). */
  readonly environment?: string | undefined;
  /** Primary Paymos `whsec_*` webhook signing secret (or array of up to 8 active secrets). */
  readonly webhookSecret?: string | readonly string[] | undefined;
  /** Optional previous `whsec_*` secret for zero-downtime secret rotation. */
  readonly previousWebhookSecret?: string | undefined;
  /** Replay window tolerance in seconds (`0..86400`). Defaults to `300`. */
  readonly webhookToleranceSeconds?: number | undefined;
  /** Maximum raw webhook body size in bytes (`1..1048576`). Defaults to `1048576` (1 MiB). */
  readonly webhookMaxBodyBytes?: number | undefined;
  /** Streaming read timeout for incoming webhook payloads in ms (`100..60000`). Defaults to `15000`. */
  readonly webhookBodyReadTimeoutMs?: number | undefined;
  /** When `true`, rejects unknown webhook `event_type` values outside the 18 canonical Paymos events. Defaults to `false`. */
  readonly webhookStrictEventType?: boolean | undefined;
  /** When `true` (default), enforces `application/json` / `+json` `Content-Type` on `POST /paymos/webhook`. */
  readonly webhookRequireJsonContentType?: boolean | undefined;
  /** Maximum incoming JSON body size for invoice endpoints in bytes. Defaults to `262144` (256 KiB). */
  readonly maxRequestBodyBytes?: number | undefined;
  /** Locked strictly to `https://api.paymos.io` unless `allowLoopbackHttp: true` is set for local mock tests. */
  readonly baseUrl?: string | undefined;
  /** Explicit test-only opt-in for `http://127.0.0.1[:port]` or `http://[::1][:port]`. NEVER default. */
  readonly allowLoopbackHttp?: boolean | undefined;
  /** Single monotonic timeout budget for Paymos API requests in ms. Defaults to `15000`. */
  readonly timeoutMs?: number | undefined;
  /** Maximum retries for Paymos API requests (`0..10`). Defaults to `2`. */
  readonly maxRetries?: number | undefined;
  /** Maximum Paymos API response bytes. Defaults to 10 MiB. */
  readonly maxResponseBytes?: number | undefined;
  /** Optional custom `fetch` implementation forwarded to {@link PaymosApiClient}. */
  readonly fetch?: typeof globalThis.fetch | undefined;
  /** Optional clock returning Unix epoch milliseconds (forwarded to client signing and webhook verification). */
  readonly clock?: (() => number) | undefined;
  /**
   * Require a valid Better Auth session via `sessionMiddleware` on invoice endpoints.
   * Defaults to `true`. Setting `false` requires a custom `authorize` hook (fail-closed).
   */
  readonly requireSession?: boolean | undefined;
  /** Optional authorization hook evaluated on invoice endpoints (`create_invoice`, `get_invoice`, `cancel_invoice`). */
  readonly authorize?: PaymosAuthorizeHook | undefined;
  readonly resolveInvoice?: PaymosResolveInvoiceHook | undefined;
  readonly allowOpenAmounts?: boolean | undefined;
  /**
   * When `false` (default), `POST /paymos/invoices` binds `client_id` to `session.user.id` and rejects
   * any caller-supplied `client_id` that does not match `session.user.id`.
   */
  readonly allowClientIdOverride?: boolean | undefined;
  /**
   * When `false` (default), both `GET /paymos/invoices/:id` and `POST /paymos/invoices/:id/cancel`
   * enforce fail-closed invoice ownership (`invoice.order.client_id === expectedOwnerId`), rejecting
   * foreign and unowned invoices unless `allowCrossUserInvoiceAccess: true` or `{ allowed: true, allowCrossUser: true }` from `authorize`.
   */
  readonly allowCrossUserInvoiceAccess?: boolean | undefined;
  /** Catch-all verified webhook event handler invoked after any specific event hook. */
  readonly onEvent?: PaymosWebhookEventHandler | undefined;
  /** Typed webhook event handlers for canonical Paymos events. */
  readonly onInvoiceAwaitingPayment?: PaymosWebhookEventHandler | undefined;
  readonly onInvoiceConfirming?: PaymosWebhookEventHandler | undefined;
  readonly onInvoiceUnderpaidWaiting?: PaymosWebhookEventHandler | undefined;
  readonly onInvoicePaid?: PaymosWebhookEventHandler | undefined;
  readonly onInvoicePaidOver?: PaymosWebhookEventHandler | undefined;
  readonly onInvoiceUnderpaid?: PaymosWebhookEventHandler | undefined;
  readonly onInvoiceExpired?: PaymosWebhookEventHandler | undefined;
  readonly onInvoiceCancelled?: PaymosWebhookEventHandler | undefined;
  readonly onInvoicePaidLate?: PaymosWebhookEventHandler | undefined;
  readonly onWithdrawalCreated?: PaymosWebhookEventHandler | undefined;
  readonly onWithdrawalProcessing?: PaymosWebhookEventHandler | undefined;
  readonly onWithdrawalCompleted?: PaymosWebhookEventHandler | undefined;
  readonly onWithdrawalFailed?: PaymosWebhookEventHandler | undefined;
  readonly onWithdrawalCancelled?: PaymosWebhookEventHandler | undefined;
  readonly onWithdrawalCompletionRewound?: PaymosWebhookEventHandler | undefined;
  readonly onPaymentChannelDepositConfirming?: PaymosWebhookEventHandler | undefined;
  readonly onPaymentChannelDepositReorged?: PaymosWebhookEventHandler | undefined;
  readonly onPaymentChannelDepositConfirmed?: PaymosWebhookEventHandler | undefined;
  /** Optional observer invoked when webhook verification or handling fails. */
  readonly onWebhookError?: ((info: { readonly code: string; readonly status: number }) => void) | undefined;
}

const fatalUtf8Decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

type PaymosWebhookEnvironment = "live" | "test";

function classifyWebhookSecretPrefix(secret: unknown): PaymosWebhookEnvironment | null {
  if (typeof secret !== "string") {
    return null;
  }
  const trimmed = secret.trim();
  if (/^whsec_live_/i.test(trimmed)) {
    return "live";
  }
  if (/^whsec_test_/i.test(trimmed)) {
    return "test";
  }
  return null;
}

function parseExplicitPluginEnvironment(
  rawValue: unknown,
): { readonly present: boolean; readonly value: PaymosWebhookEnvironment | null } {
  if (rawValue === undefined || rawValue === null) {
    return { present: false, value: null };
  }
  if (typeof rawValue !== "string") {
    return { present: true, value: null };
  }
  const normalized = rawValue.trim().toLowerCase();
  if (normalized === "") {
    return { present: false, value: null };
  }
  if (normalized === "live" || normalized === "production" || normalized === "prod") {
    return { present: true, value: "live" };
  }
  if (normalized === "test" || normalized === "sandbox") {
    return { present: true, value: "test" };
  }
  return { present: true, value: null };
}

function resolvePluginWebhookEnvironment(
  options: PaymosPluginOptions,
  apiClient: PaymosApiClient | null,
): PaymosWebhookEnvironment | null {
  const parsedEnv = parseExplicitPluginEnvironment(options.environment);
  if (parsedEnv.present && parsedEnv.value === null) {
    throw new PaymosConfigurationError(
      'paymos() environment must be "production"/"live" or "sandbox"/"test".',
    );
  }

  const detected = new Set<PaymosWebhookEnvironment>();
  if (parsedEnv.value !== null) {
    detected.add(parsedEnv.value);
  }
  if (apiClient) {
    detected.add(apiClient.keyEnvironment);
  }

  const allSecrets: unknown[] = [];
  if (Array.isArray(options.webhookSecret)) {
    allSecrets.push(...options.webhookSecret);
  } else if (options.webhookSecret !== undefined) {
    allSecrets.push(options.webhookSecret);
  }
  if (options.previousWebhookSecret !== undefined) {
    allSecrets.push(options.previousWebhookSecret);
  }

  let firstSecretEnv: PaymosWebhookEnvironment | null = null;
  for (const secret of allSecrets) {
    const env = classifyWebhookSecretPrefix(secret);
    if (env !== null) {
      if (firstSecretEnv === null) {
        firstSecretEnv = env;
      }
      detected.add(env);
    }
  }

  if (detected.has("live") && detected.has("test")) {
    throw new PaymosConfigurationError(
      "Paymos webhook signing secret prefix (whsec_live_*/whsec_test_*) conflicts with the configured Paymos API key or environment.",
    );
  }

  return parsedEnv.value ?? apiClient?.keyEnvironment ?? firstSecretEnv ?? null;
}

type ReadIncomingBodyResult =
  | { readonly ok: true; readonly bytes: Buffer }
  | { readonly ok: false; readonly reason: "payload_too_large" | "request_timeout" | "request_aborted" };

async function readBoundedIncomingRequestBody(
  request: Request,
  maxBytes: number,
  timeoutMs: number,
): Promise<ReadIncomingBodyResult> {
  const declaredLen = request.headers.get("content-length");
  if (declaredLen !== null && /^\d+$/.test(declaredLen.trim())) {
    const declaredBytes = Number(declaredLen.trim());
    if (Number.isFinite(declaredBytes) && declaredBytes > maxBytes) {
      try {
        await request.body?.cancel();
      } catch {
        // Ignore cancellation failures.
      }
      return { ok: false, reason: "payload_too_large" };
    }
  }

  if (!request.body || typeof request.body.getReader !== "function") {
    let fallbackTimedOut = false;
    let fallbackTimer: ReturnType<typeof setTimeout> | undefined;
    try {
      const buf = await Promise.race([
        request.arrayBuffer().then((ab) => Buffer.from(ab)),
        new Promise<never>((_resolve, reject) => {
          fallbackTimer = setTimeout(() => {
            fallbackTimedOut = true;
            reject(new Error("timeout"));
          }, timeoutMs);
          if (typeof fallbackTimer.unref === "function") {
            fallbackTimer.unref();
          }
        }),
      ]);
      if (buf.byteLength > maxBytes) {
        return { ok: false, reason: "payload_too_large" };
      }
      return { ok: true, bytes: buf };
    } catch {
      return { ok: false, reason: fallbackTimedOut ? "request_timeout" : "request_aborted" };
    } finally {
      if (fallbackTimer !== undefined) {
        clearTimeout(fallbackTimer);
      }
    }
  }

  const reader = request.body.getReader();
  const chunks: Uint8Array[] = [];
  let totalBytes = 0;
  let timedOut = false;
  const deadlineMs = performance.now() + timeoutMs;

  const timer = setTimeout(() => {
    timedOut = true;
    void reader.cancel().catch(() => {
      // Ignore cancellation failures during timeout.
    });
  }, timeoutMs);
  if (typeof timer.unref === "function") {
    timer.unref();
  }

  try {
    for (;;) {
      if (timedOut || performance.now() >= deadlineMs) {
        timedOut = true;
        await reader.cancel().catch(() => undefined);
        return { ok: false, reason: "request_timeout" };
      }
      const { done, value } = await reader.read();
      if (timedOut || performance.now() >= deadlineMs) {
        timedOut = true;
        await reader.cancel().catch(() => undefined);
        return { ok: false, reason: "request_timeout" };
      }
      if (done) break;
      if (value && value.byteLength > 0) {
        totalBytes += value.byteLength;
        if (totalBytes > maxBytes) {
          await reader.cancel().catch(() => undefined);
          return { ok: false, reason: "payload_too_large" };
        }
        chunks.push(value);
      }
    }
  } catch {
    return { ok: false, reason: timedOut ? "request_timeout" : "request_aborted" };
  } finally {
    clearTimeout(timer);
    try {
      reader.releaseLock();
    } catch {
      // Ignore release errors on cancelled streams.
    }
  }

  return { ok: true, bytes: Buffer.concat(chunks, totalBytes) };
}

function buildStaticProblemResponse(
  status: number,
  code: string,
  title: string,
  detail: string,
  extra?: {
    readonly field?: string | null | undefined;
    readonly errors?: readonly ProblemErrorItem[] | undefined;
  },
): Response {
  const problem = createProblemDetails({
    status,
    code,
    title,
    detail,
    ...(extra?.field !== undefined ? { field: extra.field } : {}),
    ...(extra?.errors !== undefined ? { errors: extra.errors } : {}),
  });
  return problem.toResponse();
}

function mapBodyReadFailureToResponse(
  reason: "payload_too_large" | "request_timeout" | "request_aborted",
): Response {
  switch (reason) {
    case "payload_too_large":
      return buildStaticProblemResponse(
        413,
        "payload_too_large",
        "Payload Too Large",
        "Request body exceeds the maximum allowed byte size.",
      );
    case "request_timeout":
      return buildStaticProblemResponse(
        408,
        "request_timeout",
        "Request Timeout",
        "Timed out while reading the request body.",
      );
    case "request_aborted":
      return buildStaticProblemResponse(
        400,
        "request_aborted",
        "Bad Request",
        "Request body stream was aborted before completion.",
      );
  }
}

function mapValidationCodeToDetail(code: string): string {
  switch (code) {
    case "unknown_field":
      return "Request contains an unsupported field.";
    case "unsafe_json_payload":
      return "Request body contains forbidden object keys.";
    case "invalid_project_id":
      return 'project_id must match the canonical "prj_*" format.';
    case "invalid_invoice_id":
      return "Invalid Paymos invoice identifier.";
    case "field_required":
      return "A required field is missing.";
    case "invalid_currency":
      return "Unsupported Paymos currency code.";
    case "invalid_amount":
      return "Amount must be a positive canonical decimal string.";
    case "invalid_amount_precision":
      return "Amount exceeds the allowed decimal precision for this currency.";
    case "invalid_external_order_id":
      return "external_order_id must be 1 to 128 printable characters.";
    case "reserved_external_order_id":
      return 'external_order_id cannot start with "wgt_".';
    case "invalid_network":
      return "Unsupported Paymos deposit network.";
    case "network_not_allowed_for_fiat":
      return "network cannot be pinned on fiat-priced invoices.";
    case "invalid_customer_fee_percent":
      return "customer_fee_percent must be an integer between 0 and 100.";
    case "invalid_client_id":
      return "client_id must be 1 to 128 printable characters.";
    case "invalid_products":
    case "invalid_product":
      return "products must contain 1 to 50 valid Paymos product items.";
    case "invalid_reason":
      return "Cancellation reason is required and must be 1 to 500 characters.";
    default:
      return "Request validation failed.";
  }
}

function mapUpstreamStatusToTitle(status: number): string {
  switch (status) {
    case 400:
      return "Bad Request";
    case 401:
      return "Unauthorized";
    case 403:
      return "Forbidden";
    case 404:
      return "Not Found";
    case 409:
      return "Conflict";
    case 410:
      return "Gone";
    case 429:
      return "Too Many Requests";
    case 502:
      return "Bad Gateway";
    case 503:
      return "Service Unavailable";
    case 504:
      return "Gateway Timeout";
    default:
      return status >= 500 ? "Upstream Service Error" : "Request Error";
  }
}

function assertUpstreamCheckoutUrl(rawUrl: unknown, expectedInvoiceId?: string): void {
  try {
    if (typeof rawUrl !== "string") {
      throw new Error("missing");
    }
    assertCheckoutUrl(rawUrl, expectedInvoiceId);
  } catch {
    throw new PaymosTransportError(
      "Upstream invoice payment_url failed Hosted Checkout allowlist validation.",
      { code: "untrusted_checkout_url" },
    );
  }
}

function mapErrorToProblemResponse(thrown: unknown): Response {
  if (thrown instanceof PaymosValidationError) {
    const safeCode = thrown.code || "validation_failed";
    if (safeCode === "forbidden_project_id") {
      return buildStaticProblemResponse(
        403,
        "forbidden_project_id",
        "Forbidden",
        "Overriding the configured default Paymos project_id is not permitted.",
        {
          field: thrown.field ?? "project_id",
        },
      );
    }
    return buildStaticProblemResponse(
      400,
      safeCode,
      "Bad Request",
      mapValidationCodeToDetail(safeCode),
      {
        field: thrown.field,
        errors: thrown.validationErrors,
      },
    );
  }

  if (thrown instanceof PaymosApiError) {
    // Never leak upstream merchant credential errors (401/403) or internal upstream 5xx as client auth failures.
    if (
      thrown.status === 401 ||
      thrown.status === 403 ||
      thrown.status === 500 ||
      thrown.status === 502 ||
      thrown.status === 504
    ) {
      return buildStaticProblemResponse(
        502,
        "upstream_error",
        "Bad Gateway",
        "Paymos upstream request failed.",
      );
    }
    const status =
      Number.isInteger(thrown.status) && thrown.status >= 400 && thrown.status <= 599
        ? thrown.status
        : 502;
    const code =
      thrown.problem?.code ?? getPaymosHttpErrorCategory(status) ?? "upstream_error";
    const title = mapUpstreamStatusToTitle(status);
    const detail = thrown.problem?.detail || "Paymos API request failed.";
    return buildStaticProblemResponse(status, code, title, detail, {
      field: thrown.problem?.field,
      errors: thrown.problem?.errors,
    });
  }

  if (thrown instanceof PaymosTransportError) {
    if (thrown.code === "untrusted_checkout_url") {
      return buildStaticProblemResponse(
        502,
        "untrusted_checkout_url",
        "Bad Gateway",
        "Upstream invoice payment_url failed Hosted Checkout allowlist validation.",
      );
    }
    if (thrown.code === "timeout") {
      return buildStaticProblemResponse(
        504,
        "upstream_timeout",
        "Gateway Timeout",
        "Upstream Paymos API request timed out.",
      );
    }
    return buildStaticProblemResponse(
      502,
      "upstream_error",
      "Bad Gateway",
      "Unable to complete upstream Paymos API request.",
    );
  }

  if (thrown instanceof PaymosConfigurationError) {
    return buildStaticProblemResponse(
      500,
      "paymos_not_configured",
      "Internal Server Error",
      "Paymos plugin configuration error.",
    );
  }

  return buildStaticProblemResponse(
    500,
    "internal_error",
    "Internal Server Error",
    "Unexpected server error while processing Paymos request.",
  );
}

function mapWebhookFailureToProblem(
  stage: "signature" | "payload",
  reasonCode: string,
): { readonly status: number; readonly code: string; readonly title: string; readonly detail: string } {
  if (stage === "signature") {
    switch (reasonCode) {
      case "payload_too_large":
        return {
          status: 413,
          code: "payload_too_large",
          title: "Payload Too Large",
          detail: "Webhook payload exceeds the maximum allowed 1 MiB size limit.",
        };
      case "missing_signature":
        return {
          status: 400,
          code: "missing_signature",
          title: "Bad Request",
          detail: "Missing required X-Webhook-Signature header.",
        };
      case "forbidden_legacy_header":
      case "duplicate_header":
      case "invalid_header_name":
      case "malformed_header":
        return {
          status: 400,
          code: "malformed_header",
          title: "Bad Request",
          detail: "Malformed or non-canonical X-Webhook-Signature header.",
        };
      case "timestamp_skew":
        return {
          status: 401,
          code: "timestamp_skew",
          title: "Unauthorized",
          detail: "Webhook timestamp is outside the allowed replay tolerance window.",
        };
      default:
        return {
          status: 401,
          code: "invalid_signature",
          title: "Unauthorized",
          detail: "Webhook signature verification failed.",
        };
    }
  }

  switch (reasonCode) {
    case "payload_too_large":
      return {
        status: 413,
        code: "payload_too_large",
        title: "Payload Too Large",
        detail: "Webhook payload exceeds the maximum allowed 1 MiB size limit.",
      };
    case "invalid_utf8":
      return {
        status: 400,
        code: "invalid_utf8",
        title: "Bad Request",
        detail: "Webhook payload is not valid UTF-8.",
      };
    case "unsafe_json_payload":
      return {
        status: 400,
        code: "unsafe_json_payload",
        title: "Bad Request",
        detail: "Webhook payload contains forbidden object keys.",
      };
    case "invalid_json":
      return {
        status: 400,
        code: "invalid_json",
        title: "Bad Request",
        detail: "Webhook payload is not valid JSON.",
      };
    default:
      return {
        status: 400,
        code: "validation_failed",
        title: "Bad Request",
        detail: "Webhook event envelope validation failed.",
      };
  }
}

async function readJsonPayloadFromEndpointContext(
  ctx: { readonly request?: Request | undefined; readonly body?: unknown },
  maxBytes: number,
  timeoutMs: number,
): Promise<{ readonly ok: true; readonly value: unknown } | { readonly ok: false; readonly response: Response }> {
  if (ctx.request) {
    const contentType = ctx.request.headers.get("content-type");
    if (!isJsonWebhookContentType(contentType)) {
      return {
        ok: false,
        response: buildStaticProblemResponse(
          415,
          "unsupported_media_type",
          "Unsupported Media Type",
          "Content-Type must be application/json.",
        ),
      };
    }

    const bodyRead = await readBoundedIncomingRequestBody(ctx.request, maxBytes, timeoutMs);
    if (!bodyRead.ok) {
      return { ok: false, response: mapBodyReadFailureToResponse(bodyRead.reason) };
    }

    let text: string;
    try {
      text = fatalUtf8Decoder.decode(bodyRead.bytes);
    } catch {
      return {
        ok: false,
        response: buildStaticProblemResponse(
          400,
          "invalid_utf8",
          "Bad Request",
          "Request body is not valid UTF-8.",
        ),
      };
    }

    try {
      const parsed = safeJsonParse(text);
      return { ok: true, value: parsed };
    } catch (parseErr) {
      if (parseErr instanceof UnsafeJsonKeyError) {
        return {
          ok: false,
          response: buildStaticProblemResponse(
            400,
            "unsafe_json_payload",
            "Bad Request",
            "Request body contains forbidden object keys.",
          ),
        };
      }
      if (parseErr instanceof JsonNestingDepthError) {
        return {
          ok: false,
          response: buildStaticProblemResponse(
            400,
            "invalid_json",
            "Bad Request",
            "Request body exceeds maximum allowed JSON nesting depth.",
          ),
        };
      }
      return {
        ok: false,
        response: buildStaticProblemResponse(
          400,
          "invalid_json",
          "Bad Request",
          "Request body is not valid JSON.",
        ),
      };
    }
  }

  if (ctx.body !== undefined) {
    return { ok: true, value: ctx.body };
  }

  return {
    ok: false,
    response: buildStaticProblemResponse(
      400,
      "invalid_json",
      "Bad Request",
      "Request body is required.",
    ),
  };
}

function resolveSpecificWebhookHandler(
  options: PaymosPluginOptions,
  eventType: string,
): PaymosWebhookEventHandler | undefined {
  switch (eventType) {
    case "invoice.awaiting_payment":
      return options.onInvoiceAwaitingPayment;
    case "invoice.confirming":
      return options.onInvoiceConfirming;
    case "invoice.underpaid_waiting":
      return options.onInvoiceUnderpaidWaiting;
    case "invoice.paid":
      return options.onInvoicePaid;
    case "invoice.paid_over":
      return options.onInvoicePaidOver;
    case "invoice.underpaid":
      return options.onInvoiceUnderpaid;
    case "invoice.expired":
      return options.onInvoiceExpired;
    case "invoice.cancelled":
      return options.onInvoiceCancelled;
    case "invoice.paid_late":
      return options.onInvoicePaidLate;
    case "withdrawal.created":
      return options.onWithdrawalCreated;
    case "withdrawal.processing":
      return options.onWithdrawalProcessing;
    case "withdrawal.completed":
      return options.onWithdrawalCompleted;
    case "withdrawal.failed":
      return options.onWithdrawalFailed;
    case "withdrawal.cancelled":
      return options.onWithdrawalCancelled;
    case "withdrawal.completion_rewound":
      return options.onWithdrawalCompletionRewound;
    case "payment_channel.deposit.confirming":
      return options.onPaymentChannelDepositConfirming;
    case "payment_channel.deposit.reorged":
      return options.onPaymentChannelDepositReorged;
    case "payment_channel.deposit.confirmed":
      return options.onPaymentChannelDepositConfirmed;
    default:
      return undefined;
  }
}

async function resolveSessionSafe(
  ctx: Parameters<typeof getSessionFromCtx>[0],
  requireSession: boolean,
): Promise<BetterAuthSessionPayload | null> {
  const existing = (ctx.context as { session?: BetterAuthSessionPayload | null }).session;
  if (existing && typeof existing === "object" && existing.user && typeof existing.user.id === "string") {
    return existing;
  }
  if (requireSession) {
    return null;
  }
  try {
    const resolved = (await getSessionFromCtx(ctx)) as BetterAuthSessionPayload | null;
    if (resolved && resolved.user && typeof resolved.user.id === "string") {
      return resolved;
    }
  } catch {
    // Ignore session resolution failure when custom authorization is handling auth.
  }
  return null;
}

function isForbiddenProjectIdOverride(
  rawInput: unknown,
  defaultProjectId: string | undefined,
  allowProjectIdOverride: boolean | undefined,
): boolean {
  if (
    typeof defaultProjectId !== "string" ||
    defaultProjectId.trim() === "" ||
    allowProjectIdOverride === true
  ) {
    return false;
  }
  if (rawInput === null || typeof rawInput !== "object" || Array.isArray(rawInput)) {
    return false;
  }
  const rawProjectId = (rawInput as Record<string, unknown>).project_id;
  if (typeof rawProjectId !== "string") {
    return false;
  }
  const trimmed = rawProjectId.trim();
  return trimmed !== "" && trimmed !== defaultProjectId.trim();
}

/**
 * Shared fail-closed invoice ownership guard for `GET /paymos/invoices/:id` and
 * `POST /paymos/invoices/:id/cancel`. Rejects missing/empty `order.client_id` and
 * cross-user access unless explicitly permitted by config or `authorize` decision.
 */
function hasInvoiceOwnershipAccess(
  invoice: PaymosInvoice,
  expectedOwnerId: string | undefined,
  allowCrossUser: boolean,
): boolean {
  if (allowCrossUser) {
    return true;
  }
  if (typeof expectedOwnerId !== "string" || expectedOwnerId.trim() === "") {
    return false;
  }
  const ownerClientId = invoice?.order?.client_id;
  return (
    typeof ownerClientId === "string" &&
    ownerClientId !== "" &&
    ownerClientId === expectedOwnerId
  );
}

async function evaluateAuthorization(
  options: PaymosPluginOptions,
  authCtx: PaymosAuthorizeContext,
): Promise<
  | {
      readonly ok: true;
      readonly clientId?: string | undefined;
      readonly allowCrossUser?: boolean | undefined;
    }
  | { readonly ok: false; readonly response: Response }
> {
  const requireSession = options.requireSession !== false;
  if (requireSession && !authCtx.session?.user?.id) {
    return {
      ok: false,
      response: buildStaticProblemResponse(
        401,
        "unauthorized",
        "Unauthorized",
        "Authentication is required for this Paymos endpoint.",
      ),
    };
  }

  if (typeof options.authorize === "function") {
    let decision;
    try {
      decision = await options.authorize(authCtx);
    } catch {
      return {
        ok: false,
        response: buildStaticProblemResponse(
          403,
          "forbidden",
          "Forbidden",
          "Authorization hook denied this Paymos operation.",
        ),
      };
    }

    if (typeof decision === "boolean") {
      if (!decision) {
        const status = authCtx.session ? 403 : 401;
        return {
          ok: false,
          response: buildStaticProblemResponse(
            status,
            status === 401 ? "unauthorized" : "forbidden",
            status === 401 ? "Unauthorized" : "Forbidden",
            status === 401
              ? "Authentication is required for this Paymos endpoint."
              : "You are not authorized to perform this Paymos operation.",
          ),
        };
      }
      return { ok: true };
    }

    if (!decision || typeof decision !== "object" || decision.allowed !== true) {
      const status = authCtx.session ? 403 : 401;
      return {
        ok: false,
        response: buildStaticProblemResponse(
          status,
          status === 401 ? "unauthorized" : "forbidden",
          status === 401 ? "Unauthorized" : "Forbidden",
          status === 401
            ? "Authentication is required for this Paymos endpoint."
            : "You are not authorized to perform this Paymos operation.",
        ),
      };
    }

    return {
      ok: true,
      clientId: decision.clientId,
      allowCrossUser: decision.allowCrossUser === true,
    };
  }

  return { ok: true };
}

/**
 * Paymos Better Auth server plugin (`id: "paymos"`).
 *
 * Registers canonical Better Auth routes under `/paymos/*`:
 * - `POST /paymos/invoices` (authenticated; binds `client_id` to `session.user.id` unless explicitly allowed; validates strict 8-field `CreateInvoiceRequest` allowlist)
 * - `GET /paymos/invoices/:id` (authenticated; fetches invoice via `GET /v1/invoices/{id}` and verifies Hosted Checkout `payment_url`)
 * - `POST /paymos/invoices/:id/cancel` (authenticated; requires `reason` 1..500 chars and sends JSON `{"reason": "..."}`)
 * - `POST /paymos/webhook` (public; bounded `<= 1 MiB` raw body, constant-time `X-Webhook-Signature` with dual-secret rotation, typed event hooks, RFC 9457 `ProblemDetails`)
 */
export function paymos(options: PaymosPluginOptions): BetterAuthPlugin {
  if (!options || typeof options !== "object") {
    throw new PaymosConfigurationError("paymos(options) requires an options object.");
  }

  const requireSession = options.requireSession !== false;
  if (!requireSession && typeof options.authorize !== "function") {
    throw new PaymosConfigurationError(
      "Setting requireSession: false requires an explicit authorize hook (fail-closed).",
    );
  }
  if (options.resolveInvoice !== undefined && typeof options.resolveInvoice !== "function") {
    throw new PaymosConfigurationError("resolveInvoice must be a function when provided.");
  }

  const defaultProjectId =
    options.defaultProjectId !== undefined
      ? validateProjectId(options.defaultProjectId, "defaultProjectId")
      : undefined;

  const webhookToleranceSeconds =
    options.webhookToleranceSeconds ?? DEFAULT_WEBHOOK_TOLERANCE_SECONDS;
  if (
    typeof webhookToleranceSeconds !== "number" ||
    !Number.isSafeInteger(webhookToleranceSeconds) ||
    webhookToleranceSeconds < MIN_WEBHOOK_TOLERANCE_SECONDS ||
    webhookToleranceSeconds > MAX_WEBHOOK_TOLERANCE_SECONDS
  ) {
    throw new PaymosConfigurationError(
      `webhookToleranceSeconds must be an integer between ${MIN_WEBHOOK_TOLERANCE_SECONDS} and ${MAX_WEBHOOK_TOLERANCE_SECONDS}.`,
    );
  }

  const webhookMaxBodyBytes = options.webhookMaxBodyBytes ?? MAX_WEBHOOK_PAYLOAD_BYTES;
  if (
    typeof webhookMaxBodyBytes !== "number" ||
    !Number.isSafeInteger(webhookMaxBodyBytes) ||
    webhookMaxBodyBytes < 1 ||
    webhookMaxBodyBytes > MAX_WEBHOOK_PAYLOAD_BYTES
  ) {
    throw new PaymosConfigurationError(
      `webhookMaxBodyBytes must be an integer between 1 and ${MAX_WEBHOOK_PAYLOAD_BYTES}.`,
    );
  }

  const webhookBodyReadTimeoutMs =
    options.webhookBodyReadTimeoutMs ?? DEFAULT_WEBHOOK_BODY_READ_TIMEOUT_MS;
  if (
    typeof webhookBodyReadTimeoutMs !== "number" ||
    !Number.isSafeInteger(webhookBodyReadTimeoutMs) ||
    webhookBodyReadTimeoutMs < MIN_TIMEOUT_MS ||
    webhookBodyReadTimeoutMs > MAX_TIMEOUT_MS
  ) {
    throw new PaymosConfigurationError(
      `webhookBodyReadTimeoutMs must be an integer between ${MIN_TIMEOUT_MS} and ${MAX_TIMEOUT_MS}.`,
    );
  }

  const maxRequestBodyBytes = options.maxRequestBodyBytes ?? DEFAULT_MAX_REQUEST_BODY_BYTES;
  if (
    typeof maxRequestBodyBytes !== "number" ||
    !Number.isSafeInteger(maxRequestBodyBytes) ||
    maxRequestBodyBytes < 64 ||
    maxRequestBodyBytes > MAX_WEBHOOK_PAYLOAD_BYTES
  ) {
    throw new PaymosConfigurationError(
      `maxRequestBodyBytes must be an integer between 64 and ${MAX_WEBHOOK_PAYLOAD_BYTES}.`,
    );
  }

  let apiClient: PaymosApiClient | null = null;
  if (options.client) {
    apiClient = options.client;
  } else if (options.apiKey !== undefined || options.apiSecret !== undefined) {
    if (typeof options.apiKey !== "string" || typeof options.apiSecret !== "string") {
      throw new PaymosConfigurationError(
        "Both apiKey and apiSecret must be strings when configuring Paymos API credentials.",
      );
    }
    const clientOpts: PaymosApiClientOptions = {
      apiKey: options.apiKey,
      apiSecret: options.apiSecret,
      baseUrl: options.baseUrl,
      allowLoopbackHttp: options.allowLoopbackHttp,
      timeoutMs: options.timeoutMs,
      maxRetries: options.maxRetries,
      maxResponseBytes: options.maxResponseBytes,
      fetch: options.fetch,
      clock: options.clock,
    };
    apiClient = new PaymosApiClient(clientOpts);
  }

  if (apiClient && apiClient.keyScope !== "payment") {
    throw new PaymosConfigurationError(
      'paymos() invoice endpoints require a Payment API key ("pk_live_*" or "pk_test_*"), not a Payout key ("rk_*").',
    );
  }

  const expectedWebhookEnvironment = resolvePluginWebhookEnvironment(options, apiClient);

  const clock = options.clock ?? Date.now;
  const authMiddlewareList = requireSession ? [sessionMiddleware] : [];

  const createPaymosInvoice = createAuthEndpoint(
    "/paymos/invoices",
    {
      method: "POST",
      use: authMiddlewareList,
      disableBody: true,
      metadata: {
        noStore: true,
      },
    },
    async (ctx): Promise<PaymosInvoice | Response> => {
      const session = await resolveSessionSafe(ctx, requireSession);
      if (requireSession && !session?.user?.id) {
        return buildStaticProblemResponse(
          401,
          "unauthorized",
          "Unauthorized",
          "Authentication is required for this Paymos endpoint.",
        );
      }

      const readBody = await readJsonPayloadFromEndpointContext(
        ctx,
        maxRequestBodyBytes,
        webhookBodyReadTimeoutMs,
      );
      if (!readBody.ok) {
        return readBody.response;
      }

      if (readBody.value === null || typeof readBody.value !== "object" || Array.isArray(readBody.value)) {
        return buildStaticProblemResponse(
          400,
          "validation_failed",
          "Bad Request",
          "Request validation failed.",
        );
      }
      if (hasUnsafeOwnKeys(readBody.value)) {
        return buildStaticProblemResponse(
          400,
          "unsafe_json_payload",
          "Bad Request",
          "Request body contains forbidden object keys.",
        );
      }
      const rawInput = readBody.value as Record<string, unknown>;

      let validated: CreateInvoiceRequest;
      let authz:
        | {
            readonly ok: true;
            readonly clientId?: string | undefined;
            readonly allowCrossUser?: boolean | undefined;
          }
        | { readonly ok: false; readonly response: Response };

      if (typeof options.resolveInvoice === "function") {
        authz = await evaluateAuthorization(options, {
          action: "create_invoice",
          session,
          request: ctx.request,
          headers: ctx.headers,
          input: rawInput,
        });
        if (!authz.ok) {
          return authz.response;
        }
        if (!apiClient) {
          return buildStaticProblemResponse(
            500,
            "paymos_not_configured",
            "Internal Server Error",
            "Paymos API credentials are not configured on the server plugin.",
          );
        }
        let resolvedInput: unknown;
        try {
          resolvedInput = await options.resolveInvoice({
            session,
            input: rawInput,
            request: ctx.request,
            headers: ctx.headers,
          });
        } catch (err) {
          if (err instanceof PaymosValidationError) {
            return mapErrorToProblemResponse(err);
          }
          return buildStaticProblemResponse(
            403,
            "forbidden",
            "Forbidden",
            "Unable to resolve invoice for this request.",
          );
        }
        if (
          isForbiddenProjectIdOverride(
            resolvedInput,
            defaultProjectId,
            options.allowProjectIdOverride,
          )
        ) {
          return buildStaticProblemResponse(
            403,
            "forbidden_project_id",
            "Forbidden",
            "Overriding the configured default Paymos project_id is not permitted.",
            { field: "project_id" },
          );
        }
        try {
          validated = validateCreateInvoiceRequest(resolvedInput, {
            defaultProjectId,
            allowProjectIdOverride: options.allowProjectIdOverride,
          });
        } catch (err) {
          return mapErrorToProblemResponse(err);
        }
      } else if (options.allowOpenAmounts === true) {
        if (
          isForbiddenProjectIdOverride(rawInput, defaultProjectId, options.allowProjectIdOverride)
        ) {
          return buildStaticProblemResponse(
            403,
            "forbidden_project_id",
            "Forbidden",
            "Overriding the configured default Paymos project_id is not permitted.",
            { field: "project_id" },
          );
        }
        try {
          validated = validateCreateInvoiceRequest(rawInput, {
            defaultProjectId,
            allowProjectIdOverride: options.allowProjectIdOverride,
          });
        } catch (err) {
          return mapErrorToProblemResponse(err);
        }
        authz = await evaluateAuthorization(options, {
          action: "create_invoice",
          session,
          request: ctx.request,
          headers: ctx.headers,
          input: validated as unknown as Record<string, unknown>,
        });
        if (!authz.ok) {
          return authz.response;
        }
        if (!apiClient) {
          return buildStaticProblemResponse(
            500,
            "paymos_not_configured",
            "Internal Server Error",
            "Paymos API credentials are not configured on the server plugin.",
          );
        }
      } else {
        authz = await evaluateAuthorization(options, {
          action: "create_invoice",
          session,
          request: ctx.request,
          headers: ctx.headers,
          input: rawInput,
        });
        if (!authz.ok) {
          return authz.response;
        }
        return buildStaticProblemResponse(
          403,
          "open_amount_not_allowed",
          "Forbidden",
          "Browser-supplied invoice amounts are disabled. Configure resolveInvoice on the server plugin or set allowOpenAmounts: true for open-amount payments.",
        );
      }

      let boundClientId = validated.client_id;
      if (authz.clientId !== undefined) {
        boundClientId = authz.clientId;
      } else if (session?.user?.id && options.allowClientIdOverride !== true) {
        if (validated.client_id !== undefined && validated.client_id !== session.user.id) {
          return buildStaticProblemResponse(
            403,
            "forbidden_client_id",
            "Forbidden",
            "client_id must match the authenticated user session.",
            { field: "client_id" },
          );
        }
        boundClientId = session.user.id;
      }

      const outboundPayload: CreateInvoiceRequest =
        boundClientId !== undefined
          ? { ...validated, client_id: boundClientId }
          : validated;

      try {
        const invoice = await apiClient.invoices.create(outboundPayload);
        assertUpstreamCheckoutUrl(invoice.payment_url, invoice.invoice_id);
        ctx.setStatus(201);
        ctx.setHeader("X-Content-Type-Options", "nosniff");
        ctx.setHeader("Cache-Control", "no-store");
        return ctx.json(invoice);
      } catch (err) {
        return mapErrorToProblemResponse(err);
      }
    },
  );

  const getPaymosInvoice = createAuthEndpoint(
    "/paymos/invoices/:id",
    {
      method: "GET",
      use: authMiddlewareList,
      metadata: {
        noStore: true,
      },
    },
    async (ctx): Promise<PaymosInvoice | Response> => {
      const session = await resolveSessionSafe(ctx, requireSession);
      if (requireSession && !session?.user?.id) {
        return buildStaticProblemResponse(
          401,
          "unauthorized",
          "Unauthorized",
          "Authentication is required for this Paymos endpoint.",
        );
      }

      let invoiceId: string;
      try {
        invoiceId = validateInvoiceId((ctx.params as Record<string, unknown> | undefined)?.id);
      } catch (err) {
        return mapErrorToProblemResponse(err);
      }

      const authz = await evaluateAuthorization(options, {
        action: "get_invoice",
        session,
        request: ctx.request,
        headers: ctx.headers,
        invoiceId,
      });
      if (!authz.ok) {
        return authz.response;
      }

      if (!apiClient) {
        return buildStaticProblemResponse(
          500,
          "paymos_not_configured",
          "Internal Server Error",
          "Paymos API credentials are not configured on the server plugin.",
        );
      }

      const expectedOwnerId = authz.clientId ?? session?.user?.id;
      const allowCrossUser =
        options.allowCrossUserInvoiceAccess === true || authz.allowCrossUser === true;

      try {
        // Fetch raw invoice so ownership is enforced BEFORE assertCheckoutUrl (no 502 vs 403 oracle).
        const invoice = await apiClient.request<PaymosInvoice>({
          method: "GET",
          path: `/v1/invoices/${encodePathSegment(invoiceId, "invoice_id")}`,
        });

        if (!hasInvoiceOwnershipAccess(invoice, expectedOwnerId, allowCrossUser)) {
          return buildStaticProblemResponse(
            403,
            "forbidden",
            "Forbidden",
            "You are not authorized to access this invoice.",
          );
        }

        assertUpstreamCheckoutUrl(invoice.payment_url, invoiceId);

        ctx.setHeader("X-Content-Type-Options", "nosniff");
        ctx.setHeader("Cache-Control", "no-store");
        return ctx.json(invoice);
      } catch (err) {
        return mapErrorToProblemResponse(err);
      }
    },
  );

  const cancelPaymosInvoice = createAuthEndpoint(
    "/paymos/invoices/:id/cancel",
    {
      method: "POST",
      use: authMiddlewareList,
      disableBody: true,
      metadata: {
        noStore: true,
      },
    },
    async (ctx): Promise<PaymosInvoice | Response> => {
      const session = await resolveSessionSafe(ctx, requireSession);
      if (requireSession && !session?.user?.id) {
        return buildStaticProblemResponse(
          401,
          "unauthorized",
          "Unauthorized",
          "Authentication is required for this Paymos endpoint.",
        );
      }

      let invoiceId: string;
      try {
        invoiceId = validateInvoiceId((ctx.params as Record<string, unknown> | undefined)?.id);
      } catch (err) {
        return mapErrorToProblemResponse(err);
      }

      const readBody = await readJsonPayloadFromEndpointContext(
        ctx,
        maxRequestBodyBytes,
        webhookBodyReadTimeoutMs,
      );
      if (!readBody.ok) {
        return readBody.response;
      }

      let validatedCancel: { readonly reason: string };
      try {
        validatedCancel = validateCancelInvoiceRequest(readBody.value);
      } catch (err) {
        return mapErrorToProblemResponse(err);
      }

      const authz = await evaluateAuthorization(options, {
        action: "cancel_invoice",
        session,
        request: ctx.request,
        headers: ctx.headers,
        invoiceId,
        input: validatedCancel,
      });
      if (!authz.ok) {
        return authz.response;
      }

      if (!apiClient) {
        return buildStaticProblemResponse(
          500,
          "paymos_not_configured",
          "Internal Server Error",
          "Paymos API credentials are not configured on the server plugin.",
        );
      }

      const expectedOwnerId = authz.clientId ?? session?.user?.id;
      const allowCrossUser =
        options.allowCrossUserInvoiceAccess === true || authz.allowCrossUser === true;

      try {
        if (!allowCrossUser) {
          // Pre-fetch and enforce fail-closed ownership BEFORE invoking destructive upstream cancel.
          const existing = await apiClient.request<PaymosInvoice>({
            method: "GET",
            path: `/v1/invoices/${encodePathSegment(invoiceId, "invoice_id")}`,
          });
          if (!hasInvoiceOwnershipAccess(existing, expectedOwnerId, false)) {
            return buildStaticProblemResponse(
              403,
              "forbidden",
              "Forbidden",
              "You are not authorized to cancel this invoice.",
            );
          }
        }

        const invoice = await apiClient.invoices.cancel(invoiceId, validatedCancel.reason);
        if (invoice?.payment_url !== undefined) {
          assertUpstreamCheckoutUrl(invoice.payment_url, invoiceId);
        }
        ctx.setHeader("X-Content-Type-Options", "nosniff");
        ctx.setHeader("Cache-Control", "no-store");
        return ctx.json(invoice);
      } catch (err) {
        return mapErrorToProblemResponse(err);
      }
    },
  );

  const handlePaymosWebhook = createAuthEndpoint(
    "/paymos/webhook",
    {
      method: "POST",
      disableBody: true,
      metadata: {
        scope: "server",
        noStore: true,
      },
    },
    async (ctx): Promise<PaymosWebhookAckResponse | Response> => {
      const request = ctx.request;
      if (!request) {
        options.onWebhookError?.({ code: "invalid_request", status: 400 });
        return buildStaticProblemResponse(
          400,
          "invalid_request",
          "Bad Request",
          "Raw HTTP request is required for webhook signature verification.",
        );
      }

      if (options.webhookRequireJsonContentType !== false) {
        if (!isJsonWebhookContentType(request.headers.get("content-type"))) {
          options.onWebhookError?.({ code: "unsupported_media_type", status: 415 });
          return buildStaticProblemResponse(
            415,
            "unsupported_media_type",
            "Unsupported Media Type",
            "Webhook Content-Type must be application/json.",
          );
        }
      }

      const bodyRead = await readBoundedIncomingRequestBody(
        request,
        webhookMaxBodyBytes,
        webhookBodyReadTimeoutMs,
      );
      if (!bodyRead.ok) {
        const resp = mapBodyReadFailureToResponse(bodyRead.reason);
        options.onWebhookError?.({ code: bodyRead.reason, status: resp.status });
        return resp;
      }

      const nowSeconds = Math.floor(clock() / 1000);
      const outcome = verifyPaymosWebhook({
        secret: options.webhookSecret,
        previousSecret: options.previousWebhookSecret,
        headers: request.headers,
        rawBody: bodyRead.bytes,
        nowSeconds,
        toleranceSeconds: webhookToleranceSeconds,
        maxBodyBytes: webhookMaxBodyBytes,
        strictEventType: options.webhookStrictEventType,
      });

      if (!outcome.ok) {
        const mapped = mapWebhookFailureToProblem(outcome.stage, outcome.reason);
        options.onWebhookError?.({ code: mapped.code, status: mapped.status });
        return buildStaticProblemResponse(
          mapped.status,
          mapped.code,
          mapped.title,
          mapped.detail,
        );
      }

      const event: PaymosWebhookEvent = outcome.event;
      if (expectedWebhookEnvironment !== null) {
        const eventData =
          event.data !== null && typeof event.data === "object" && !Array.isArray(event.data)
            ? (event.data as Record<string, unknown>)
            : null;
        const expectedIsTest = expectedWebhookEnvironment === "test";
        if (
          !eventData ||
          !Object.prototype.hasOwnProperty.call(eventData, "is_test") ||
          typeof eventData.is_test !== "boolean" ||
          eventData.is_test !== expectedIsTest
        ) {
          options.onWebhookError?.({ code: "environment_mismatch", status: 403 });
          return buildStaticProblemResponse(
            403,
            "environment_mismatch",
            "Forbidden",
            "Webhook event environment (data.is_test) does not match the configured Paymos environment.",
          );
        }
      }

      const hookContext: PaymosWebhookHookContext = Object.freeze({
        request,
        headers: request.headers,
        matchedSecretIndex: outcome.verification.matchedSecretIndex,
        timestamp: outcome.verification.timestamp,
        skewSeconds: outcome.verification.skewSeconds,
      });

      try {
        const specificHandler = resolveSpecificWebhookHandler(options, event.event_type);
        if (specificHandler) {
          await specificHandler(event, hookContext);
        }
        if (options.onEvent) {
          await options.onEvent(event, hookContext);
        }
      } catch {
        options.onWebhookError?.({ code: "webhook_handler_error", status: 500 });
        return buildStaticProblemResponse(
          500,
          "webhook_handler_error",
          "Internal Server Error",
          "Webhook event handler failed.",
        );
      }

      ctx.setHeader("X-Content-Type-Options", "nosniff");
      ctx.setHeader("Cache-Control", "no-store");
      return ctx.json({
        received: true,
        event_id: event.event_id,
        event_type: event.event_type,
      });
    },
  );

  return {
    id: "paymos",
    version: PACKAGE_VERSION,
    endpoints: {
      createPaymosInvoice,
      getPaymosInvoice,
      cancelPaymosInvoice,
      handlePaymosWebhook,
    },
    $ERROR_CODES: PAYMOS_ERROR_CODES,
  } satisfies BetterAuthPlugin;
}
