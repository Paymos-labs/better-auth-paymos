import type {
  PaymosDepositNetwork,
  PaymosInvoiceStatus,
  PaymosRefundMode,
  PaymosSimulateDepositStage,
  PaymosSimulateInvoiceStage,
  PaymosSimulateRefundStatus,
  PaymosWebhookEventType,
  PaymosWithdrawalNetwork,
  PaymosWithdrawalStatus,
} from "./catalog.js";

export type QueryScalarValue = string | number;
export type QueryParamValue = QueryScalarValue | readonly QueryScalarValue[] | null | undefined;
export type QueryParamsInput =
  | Record<string, QueryParamValue>
  | URLSearchParams
  | readonly (readonly [string, QueryScalarValue])[];

export interface PaymosInvoiceProduct {
  readonly title: string;
  readonly description?: string | null | undefined;
  readonly quantity: number;
  readonly unit_amount: string;
}

export interface PaymosInvoiceOrder {
  readonly external_id: string;
  readonly client_id?: string | undefined;
  readonly amount: string;
  readonly currency: string;
  readonly network?: PaymosDepositNetwork | (string & {}) | undefined;
  readonly products?: readonly PaymosInvoiceProduct[] | undefined;
  readonly [key: string]: unknown;
}

export interface PaymosInvoiceTransfer {
  readonly tx_hash: string;
  readonly amount: string;
  readonly status: "confirming" | "confirmed" | (string & {});
  readonly created_at: number;
  readonly confirmed_at?: number | undefined;
  readonly required_confirmations?: number | undefined;
  readonly estimated_confirmation_at?: number | undefined;
  readonly explorer_url?: string | undefined;
}

export interface PaymosInvoicePayment {
  readonly currency: string;
  readonly network: PaymosDepositNetwork | (string & {});
  readonly chain_id?: number | undefined;
  readonly contract_address?: string | undefined;
  readonly expected: string;
  readonly address?: string | undefined;
  readonly exchange_rate?: string | undefined;
  readonly paid?: string | undefined;
  readonly remaining?: string | undefined;
  readonly fee?: string | undefined;
  readonly net?: string | undefined;
  readonly transfers?: readonly PaymosInvoiceTransfer[] | undefined;
}

export interface PaymosInvoice {
  readonly invoice_id: string;
  readonly project_id: string;
  readonly status: PaymosInvoiceStatus | (string & {});
  readonly is_final: boolean;
  readonly is_test: boolean;
  readonly payment_url: string;
  readonly order: PaymosInvoiceOrder;
  readonly payment?: PaymosInvoicePayment | undefined;
  readonly created_at: number;
  readonly updated_at: number;
  readonly expires_at?: number | undefined;
  readonly completed_at?: number | undefined;
  readonly paid_late_at?: number | null | undefined;
  readonly [key: string]: unknown;
}

export interface PaymosInvoiceListItem {
  readonly invoice_id: string;
  readonly project_id: string;
  readonly external_order_id: string;
  readonly client_id?: string | undefined;
  readonly status: PaymosInvoiceStatus | (string & {});
  readonly is_final: boolean;
  readonly is_test: boolean;
  readonly amount: string;
  readonly currency: string;
  readonly network?: PaymosDepositNetwork | (string & {}) | undefined;
  readonly created_at: number;
  readonly expires_at?: number | undefined;
  readonly completed_at?: number | undefined;
  readonly paid_late_at?: number | null | undefined;
  readonly [key: string]: unknown;
}

export interface PaymosInvoiceListPage {
  readonly items: readonly PaymosInvoiceListItem[];
  readonly next_cursor: string | null;
  readonly [key: string]: unknown;
}

/**
 * Strict 8-field Paymos `POST /v1/invoices` request body allowlist.
 * Unknown fields (for example `description` or `callback_url`) are rejected fail-closed.
 */
export interface CreateInvoiceRequest {
  readonly project_id: string;
  readonly amount: string;
  readonly currency: string;
  readonly external_order_id: string;
  readonly network?: PaymosDepositNetwork | (string & {}) | null | undefined;
  readonly customer_fee_percent?: number | null | undefined;
  readonly client_id?: string | null | undefined;
  readonly products?: readonly PaymosInvoiceProduct[] | null | undefined;
}

/** Client-facing create invoice payload where `project_id` may be omitted when `defaultProjectId` is configured on the server. */
export interface CreateInvoiceEndpointInput
  extends Omit<CreateInvoiceRequest, "project_id"> {
  readonly project_id?: string | undefined;
}

export interface CancelInvoiceRequest {
  readonly reason: string;
}

export interface ConfirmInvoicePaymentRequest {
  readonly currency: string;
  readonly network: PaymosDepositNetwork | (string & {});
}

export interface ListInvoicesParams {
  readonly project_id?: string | undefined;
  readonly status?:
    | PaymosInvoiceStatus
    | (string & {})
    | readonly (PaymosInvoiceStatus | (string & {}))[]
    | undefined;
  readonly external_order_id?: string | undefined;
  readonly created_from?: number | undefined;
  readonly created_to?: number | undefined;
  readonly limit?: number | undefined;
  readonly cursor?: string | undefined;
}

export interface PaymosPaymentChannel {
  readonly id: string;
  readonly project_id: string;
  readonly external_id: string;
  readonly status: "active" | "blocked" | "provisioning" | (string & {});
  readonly is_accepting_payments: boolean;
  readonly is_fully_provisioned: boolean;
  readonly is_test: boolean;
  readonly applied_fee_percent: number;
  readonly customer_fee_percent: number;
  readonly networks: readonly Record<string, unknown>[];
  readonly created_at: number;
  readonly updated_at: number;
  readonly [key: string]: unknown;
}

export interface PaymosPaymentChannelListPage {
  readonly items: readonly PaymosPaymentChannel[];
  readonly next_cursor: string | null;
  readonly [key: string]: unknown;
}

export interface PaymosPaymentChannelDeposit {
  readonly id: string;
  readonly status: "confirming" | "reorged" | "confirmed" | (string & {});
  readonly is_test: boolean;
  readonly network: PaymosDepositNetwork | (string & {});
  readonly currency: string;
  readonly gross: string;
  readonly [key: string]: unknown;
}

export interface PaymosPaymentChannelDepositListPage {
  readonly items: readonly PaymosPaymentChannelDeposit[];
  readonly next_cursor: string | null;
  readonly [key: string]: unknown;
}

export interface CreatePaymentChannelRequest {
  readonly project_id: string;
  readonly external_id: string;
}

export interface CreateRefundRequest {
  readonly invoice_id: string;
  readonly mode: PaymosRefundMode;
  readonly external_order_id: string;
}

export interface PaymosRefund {
  readonly withdrawal_id: string;
  readonly invoice_id: string;
  readonly mode: PaymosRefundMode | (string & {});
  readonly amount: string;
  readonly currency: string;
  readonly network: PaymosWithdrawalNetwork | (string & {});
  readonly status: PaymosWithdrawalStatus | (string & {});
  readonly first_sender: string;
  readonly created_at: number;
  readonly type: "refund" | (string & {});
  readonly project_id: string;
  readonly [key: string]: unknown;
}

export interface PaymosRefundListPage {
  readonly items: readonly PaymosRefund[];
  readonly next_cursor: string | null;
  readonly [key: string]: unknown;
}

export interface CreateWithdrawalRequest {
  readonly destination_address: string;
  readonly network: PaymosWithdrawalNetwork | (string & {});
  readonly currency: string;
  readonly amount: string;
  readonly external_order_id: string;
}

export interface PaymosWithdrawal {
  readonly withdrawal_id: string;
  readonly status: PaymosWithdrawalStatus | (string & {});
  readonly is_test: boolean;
  readonly network: PaymosWithdrawalNetwork | (string & {});
  readonly currency: string;
  readonly amount: string;
  readonly destination_address: string;
  readonly created_at: number;
  readonly [key: string]: unknown;
}

export interface PaymosWithdrawalListPage {
  readonly items: readonly PaymosWithdrawal[];
  readonly next_cursor: string | null;
  readonly [key: string]: unknown;
}

export interface PaymosBalance {
  readonly currency: string;
  readonly available: string;
  readonly pending?: string | undefined;
  readonly [key: string]: unknown;
}

export interface PaymosServerTimeResponse {
  readonly server_time: number;
}

export interface SimulatePaymentChannelDepositRequest {
  readonly amount: string;
  readonly currency: string;
  readonly network: PaymosDepositNetwork | (string & {});
  readonly stage?: PaymosSimulateDepositStage | undefined;
}

export type SimulateInvoiceStageInput = PaymosSimulateInvoiceStage;
export type SimulateRefundStatusInput = PaymosSimulateRefundStatus;

export interface PaymosWebhookEvent<TData = Record<string, unknown>> {
  readonly event_id: string;
  readonly event_type: PaymosWebhookEventType;
  readonly known_event_type: boolean;
  readonly version: number;
  readonly occurred_at: number;
  readonly data: TData;
}

export interface PaymosWebhookAckResponse {
  readonly received: true;
  readonly event_id: string;
  readonly event_type: string;
}

export interface BetterAuthSessionUser {
  readonly id: string;
  readonly email?: string | undefined;
  readonly name?: string | undefined;
  readonly [key: string]: unknown;
}

export interface BetterAuthSessionRecord {
  readonly id: string;
  readonly userId: string;
  readonly token?: string | undefined;
  readonly expiresAt?: Date | string | undefined;
  readonly [key: string]: unknown;
}

export interface BetterAuthSessionPayload {
  readonly session: BetterAuthSessionRecord;
  readonly user: BetterAuthSessionUser;
}

export type PaymosAuthorizeAction = "create_invoice" | "get_invoice" | "cancel_invoice";

export interface PaymosAuthorizeContext {
  readonly action: PaymosAuthorizeAction;
  readonly session: BetterAuthSessionPayload | null;
  readonly request?: Request | undefined;
  readonly headers?: Headers | undefined;
  readonly invoiceId?: string | undefined;
  readonly input?: Record<string, unknown> | undefined;
}

export type PaymosAuthorizeDecision =
  | boolean
  | {
      readonly allowed: boolean;
      readonly clientId?: string | undefined;
      readonly allowCrossUser?: boolean | undefined;
      readonly reason?: string | undefined;
    };

export type PaymosAuthorizeHook = (
  context: PaymosAuthorizeContext,
) => PaymosAuthorizeDecision | Promise<PaymosAuthorizeDecision>;

export interface PaymosResolveInvoiceContext {
  readonly session: BetterAuthSessionPayload | null;
  readonly input: Record<string, unknown>;
  readonly request?: Request | undefined;
  readonly headers?: Headers | undefined;
}

export type PaymosResolveInvoiceHook = (
  context: PaymosResolveInvoiceContext,
) => CreateInvoiceEndpointInput | Promise<CreateInvoiceEndpointInput>;

export interface PaymosWebhookHookContext {
  readonly request?: Request | undefined;
  readonly headers?: Headers | undefined;
  readonly matchedSecretIndex: number;
  readonly timestamp: number;
  readonly skewSeconds: number;
}

export type PaymosWebhookEventHandler<TData = Record<string, unknown>> = (
  event: PaymosWebhookEvent<TData>,
  context: PaymosWebhookHookContext,
) => void | Promise<void>;
