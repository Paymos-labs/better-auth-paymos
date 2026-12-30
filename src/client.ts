import type { BetterAuthClientPlugin } from "better-auth/client";
import { PACKAGE_VERSION, PAYMOS_ERROR_CODES } from "./catalog.js";
import type { paymos } from "./plugin.js";
import type { CreateInvoiceEndpointInput, PaymosInvoice } from "./types.js";

const CLIENT_INVOICE_ID_RE = /^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$/;
const CLIENT_EMBEDDED_SECRET_PREFIX_RE = /(?:^|[-_])(?:(?:pk|rk|sk|rs)_(?:live|test)_|(?:whsec|wgt)_)/i;

function assertSafeClientInvoiceId(invoiceId: string): string {
  if (
    typeof invoiceId !== "string" ||
    !CLIENT_INVOICE_ID_RE.test(invoiceId) ||
    CLIENT_EMBEDDED_SECRET_PREFIX_RE.test(invoiceId)
  ) {
    throw new TypeError("Invalid Paymos invoiceId.");
  }
  return invoiceId;
}

export interface PaymosClientFetchOptions {
  readonly headers?: HeadersInit | undefined;
  readonly signal?: AbortSignal | undefined;
  readonly [key: string]: unknown;
}

export interface PaymosClientActions {
  readonly paymos: {
    readonly createInvoice: (
      input: CreateInvoiceEndpointInput | Record<string, unknown>,
      fetchOptions?: PaymosClientFetchOptions,
    ) => Promise<{ readonly data: PaymosInvoice | null; readonly error: unknown }>;
    readonly getInvoice: (
      invoiceId: string,
      fetchOptions?: PaymosClientFetchOptions,
    ) => Promise<{ readonly data: PaymosInvoice | null; readonly error: unknown }>;
    readonly cancelInvoice: (
      invoiceId: string,
      reason: string,
      fetchOptions?: PaymosClientFetchOptions,
    ) => Promise<{ readonly data: PaymosInvoice | null; readonly error: unknown }>;
  };
}

/**
 * Browser-safe Better Auth client plugin for `@paymos/better-auth`.
 *
 * Imports zero Node built-ins so it can be safely bundled in React, Vue, Svelte,
 * Solid, Next.js, and vanilla browser apps via `@paymos/better-auth/client`.
 */
export function paymosClient(): BetterAuthClientPlugin & {
  readonly id: "paymos-client";
  readonly version: typeof PACKAGE_VERSION;
  readonly $InferServerPlugin: ReturnType<typeof paymos>;
  readonly $ERROR_CODES: typeof PAYMOS_ERROR_CODES;
  readonly getActions: (
    $fetch: (url: string, options?: Record<string, unknown>) => Promise<any>,
  ) => PaymosClientActions;
} {
  return {
    id: "paymos-client",
    version: PACKAGE_VERSION,
    $InferServerPlugin: {} as ReturnType<typeof paymos>,
    pathMethods: {
      "/paymos/invoices": "POST",
    },
    $ERROR_CODES: PAYMOS_ERROR_CODES,
    getActions: ($fetch) => ({
      paymos: {
        createInvoice: (input, fetchOptions) =>
          $fetch("/paymos/invoices", {
            ...fetchOptions,
            method: "POST",
            body: input,
          }),
        getInvoice: (invoiceId, fetchOptions) => {
          const safeId = assertSafeClientInvoiceId(invoiceId);
          return $fetch(`/paymos/invoices/${encodeURIComponent(safeId)}`, {
            ...fetchOptions,
            method: "GET",
          });
        },
        cancelInvoice: (invoiceId, reason, fetchOptions) => {
          const safeId = assertSafeClientInvoiceId(invoiceId);
          return $fetch(`/paymos/invoices/${encodeURIComponent(safeId)}/cancel`, {
            ...fetchOptions,
            method: "POST",
            body: { reason },
          });
        },
      },
    }),
  };
}

export { PAYMOS_CATALOG, PAYMOS_ERROR_CODES } from "./catalog.js";
export { assertCheckoutUrl, isValidCheckoutUrl, validateCheckoutUrl } from "./checkout.js";
