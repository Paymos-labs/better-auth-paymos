import assert from "node:assert/strict";
import http from "node:http";
import { describe, it } from "node:test";
import { betterAuth } from "better-auth";
import { memoryAdapter } from "better-auth/adapters/memory";
import { createAuthClient } from "better-auth/client";
import { toNodeHandler } from "better-auth/node";
import {
  buildPaymosWebhookSignatureHeader,
  paymos,
  paymosClient,
  PaymosConfigurationError,
  PaymosValidationError,
  PROBLEM_JSON_HEADERS,
  signPaymosRequest,
  validateCreateInvoiceRequest,
} from "../dist/index.js";

function extractCookiePair(response) {
  const setCookies =
    typeof response.headers.getSetCookie === "function"
      ? response.headers.getSetCookie()
      : [response.headers.get("set-cookie")].filter(Boolean);
  return setCookies.map((c) => c.split(";")[0]).join("; ");
}

function createMockPaymosServer({ apiKey, apiSecret }) {
  const invoices = new Map();
  const capturedRequests = [];
  let evilUrlOwnerId = undefined;

  const server = http.createServer((req, res) => {
    const chunks = [];
    req.on("data", (chunk) => chunks.push(chunk));
    req.on("end", () => {
      const rawBody = Buffer.concat(chunks).toString("utf8");
      const urlObj = new URL(req.url, "http://127.0.0.1");
      const timestamp = req.headers["x-request-timestamp"];
      const authHeader = req.headers["authorization"];

      capturedRequests.push({
        method: req.method,
        path: urlObj.pathname,
        query: urlObj.search,
        rawBody,
        headers: req.headers,
      });

      // Verify exact HMAC-SHA256 signature on every signed Paymos API call.
      if (urlObj.pathname !== "/v1/time") {
        const expected = signPaymosRequest({
          apiKey,
          apiSecret,
          timestamp,
          method: req.method,
          path: urlObj.pathname,
          query: urlObj.search,
          body: rawBody,
        });
        if (authHeader !== expected.authorization) {
          res.writeHead(401, PROBLEM_JSON_HEADERS);
          res.end(
            JSON.stringify({
              type: "about:blank",
              title: "Unauthorized",
              status: 401,
              detail: "Invalid HMAC signature.",
              code: "authentication",
            }),
          );
          return;
        }
      }

      if (req.method === "POST" && urlObj.pathname === "/v1/invoices") {
        const body = JSON.parse(rawBody);
        const invoiceId = `inv_${invoices.size + 1}`;
        const invoice = {
          invoice_id: invoiceId,
          project_id: body.project_id,
          status: "awaiting_client",
          is_final: false,
          is_test: true,
          payment_url: `https://checkout.paymos.io/invoice/${invoiceId}`,
          order: {
            external_id: body.external_order_id,
            ...(body.client_id ? { client_id: body.client_id } : {}),
            amount: body.amount,
            currency: body.currency,
            ...(body.network ? { network: body.network } : {}),
            ...(body.products ? { products: body.products } : {}),
          },
          created_at: 1700000000,
          updated_at: 1700000000,
        };
        invoices.set(invoiceId, invoice);
        res.writeHead(201, { "Content-Type": "application/json" });
        res.end(JSON.stringify(invoice));
        return;
      }

      const getMatch = /^\/v1\/invoices\/([^/]+)$/.exec(urlObj.pathname);
      if (req.method === "GET" && getMatch) {
        const id = decodeURIComponent(getMatch[1]);
        if (id === "inv_evil_url") {
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(
            JSON.stringify({
              invoice_id: "inv_evil_url",
              project_id: "prj_1",
              status: "awaiting_client",
              is_final: false,
              is_test: true,
              payment_url: "https://evil.example/invoice/inv_evil_url",
              order: {
                external_id: "ord_evil",
                ...(evilUrlOwnerId ? { client_id: evilUrlOwnerId } : {}),
                amount: "10.00",
                currency: "USD",
              },
              created_at: 1700000000,
              updated_at: 1700000000,
            }),
          );
          return;
        }
        if (id === "inv_empty_url") {
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(
            JSON.stringify({
              invoice_id: "inv_empty_url",
              project_id: "prj_1",
              status: "awaiting_client",
              is_final: false,
              is_test: true,
              payment_url: "",
              order: {
                external_id: "ord_empty_url",
                ...(evilUrlOwnerId ? { client_id: evilUrlOwnerId } : {}),
                amount: "10.00",
                currency: "USD",
              },
              created_at: 1700000000,
              updated_at: 1700000000,
            }),
          );
          return;
        }
        if (id === "inv_unowned") {
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(
            JSON.stringify({
              invoice_id: "inv_unowned",
              project_id: "prj_1",
              status: "awaiting_client",
              is_final: false,
              is_test: true,
              payment_url: "https://checkout.paymos.io/invoice/inv_unowned",
              order: { external_id: "ord_dashboard_no_client", amount: "10.00", currency: "USD" },
              created_at: 1700000000,
              updated_at: 1700000000,
            }),
          );
          return;
        }
        if (id === "inv_upstream_401") {
          res.writeHead(401, PROBLEM_JSON_HEADERS);
          res.end(
            JSON.stringify({
              type: "about:blank",
              title: "Unauthorized",
              status: 401,
              detail: "Merchant HMAC credential rejected.",
              code: "authentication",
            }),
          );
          return;
        }
        const invoice = invoices.get(id);
        if (!invoice) {
          res.writeHead(404, PROBLEM_JSON_HEADERS);
          res.end(
            JSON.stringify({
              type: "about:blank",
              title: "Not Found",
              status: 404,
              detail: "Invoice not found.",
              code: "not_found",
            }),
          );
          return;
        }
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify(invoice));
        return;
      }

      const cancelMatch = /^\/v1\/invoices\/([^/]+)\/cancel$/.exec(urlObj.pathname);
      if (req.method === "POST" && cancelMatch) {
        const id = decodeURIComponent(cancelMatch[1]);
        const existing = invoices.get(id);
        const body = JSON.parse(rawBody);
        if (!existing) {
          res.writeHead(404, PROBLEM_JSON_HEADERS);
          res.end(
            JSON.stringify({
              type: "about:blank",
              title: "Not Found",
              status: 404,
              detail: "Invoice not found.",
              code: "not_found",
            }),
          );
          return;
        }
        const updated = {
          ...existing,
          status: "cancelled",
          is_final: true,
          cancel_reason: body.reason,
        };
        invoices.set(id, updated);
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify(updated));
        return;
      }

      res.writeHead(404, PROBLEM_JSON_HEADERS);
      res.end(
        JSON.stringify({
          type: "about:blank",
          title: "Not Found",
          status: 404,
          detail: "Unknown mock route.",
          code: "not_found",
        }),
      );
    });
  });

  return {
    server,
    capturedRequests,
    invoices,
    setEvilUrlOwnerId: (id) => {
      evilUrlOwnerId = id;
    },
  };
}

describe("Better Auth v1.x Real Runtime Integration (@paymos/better-auth)", () => {
  it("runs full session-authenticated invoice lifecycle, IDOR protection, strict validation, webhook rotation, and paymosClient() against real betterAuth()", async () => {
    const apiKey = "pk_test_ba_key";
    const apiSecret = "sk_test_ba_secret";
    const webhookSecret = ["whsec", "primary", "ba"].join("_");
    const previousWebhookSecret = ["whsec", "previous", "ba"].join("_");

    const mockPaymos = createMockPaymosServer({ apiKey, apiSecret });
    await new Promise((resolve) => mockPaymos.server.listen(0, "127.0.0.1", resolve));
    const paymosAddr = mockPaymos.server.address();
    assert.ok(paymosAddr && typeof paymosAddr === "object");

    const receivedEvents = [];
    const paidEvents = [];
    let failNextWebhookHook = false;

    const db = { user: [], session: [], account: [], verification: [] };
    let authBaseUrl = "http://127.0.0.1:0";
    let auth;

    const authServer = http.createServer((req, res) => {
      return toNodeHandler(auth)(req, res);
    });
    await new Promise((resolve) => authServer.listen(0, "127.0.0.1", resolve));
    const authAddr = authServer.address();
    assert.ok(authAddr && typeof authAddr === "object");
    authBaseUrl = `http://127.0.0.1:${authAddr.port}`;

    auth = betterAuth({
      baseURL: authBaseUrl,
      secret: "test_better_auth_secret_for_paymos_plugin_32chars_minimum",
      database: memoryAdapter(db),
      emailAndPassword: { enabled: true },
      trustedOrigins: [authBaseUrl],
      plugins: [
        paymos({
          apiKey,
          apiSecret,
          defaultProjectId: "prj_store",
          allowOpenAmounts: true,
          webhookSecret,
          previousWebhookSecret,
          baseUrl: `http://127.0.0.1:${paymosAddr.port}`,
          allowLoopbackHttp: true,
          webhookBodyReadTimeoutMs: 150,
          clock: () => 1700000000_000,
          onInvoicePaid: async (event, hookCtx) => {
            if (failNextWebhookHook) {
              throw new Error(`secret_leak_${webhookSecret}`);
            }
            paidEvents.push({ event, matchedSecretIndex: hookCtx.matchedSecretIndex });
          },
          onEvent: async (event) => {
            receivedEvents.push(event);
          },
        }),
      ],
    });

    try {
      // 1. Unauthenticated requests to invoice endpoints MUST be rejected by real sessionMiddleware (401).
      const unauthCreate = await fetch(`${authBaseUrl}/api/auth/paymos/invoices`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          project_id: "prj_store",
          amount: "25.00",
          currency: "USD",
          external_order_id: "ord_unauth",
        }),
      });
      assert.equal(unauthCreate.status, 401);

      const unauthGet = await fetch(`${authBaseUrl}/api/auth/paymos/invoices/inv_1`);
      assert.equal(unauthGet.status, 401);

      const unauthCancel = await fetch(`${authBaseUrl}/api/auth/paymos/invoices/inv_1/cancel`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ reason: "Unauthorized attempt" }),
      });
      assert.equal(unauthCancel.status, 401);

      // 2. Sign up two real Better Auth users (Alice & Bob) via real /sign-up/email endpoint.
      const aliceSignUp = await fetch(`${authBaseUrl}/api/auth/sign-up/email`, {
        method: "POST",
        headers: { "Content-Type": "application/json", Origin: authBaseUrl },
        body: JSON.stringify({
          email: "alice@example.com",
          password: "Password123!Strong",
          name: "Alice",
        }),
      });
      assert.equal(aliceSignUp.status, 200);
      const aliceCookie = extractCookiePair(aliceSignUp);
      const aliceBody = await aliceSignUp.json();
      const aliceUserId = aliceBody.user.id;
      assert.ok(aliceCookie.includes("better-auth.session_token"));

      const bobSignUp = await fetch(`${authBaseUrl}/api/auth/sign-up/email`, {
        method: "POST",
        headers: { "Content-Type": "application/json", Origin: authBaseUrl },
        body: JSON.stringify({
          email: "bob@example.com",
          password: "Password123!Strong",
          name: "Bob",
        }),
      });
      assert.equal(bobSignUp.status, 200);
      const bobCookie = extractCookiePair(bobSignUp);
      const bobBody = await bobSignUp.json();
      const bobUserId = bobBody.user.id;
      assert.notEqual(aliceUserId, bobUserId);

      // 3. Authenticated POST /paymos/invoices via REAL createAuthClient({ plugins: [paymosClient()] })!
      const aliceClient = createAuthClient({
        baseURL: authBaseUrl,
        plugins: [paymosClient()],
        fetchOptions: {
          headers: {
            Cookie: aliceCookie,
            Origin: authBaseUrl,
          },
        },
      });

      const createdRes = await aliceClient.paymos.createInvoice({
        amount: "49.99",
        currency: "USD",
        external_order_id: "ord_alice_1",
        products: [{ title: "Pro Plan", quantity: 1, unit_amount: "49.99" }],
      });
      assert.equal(createdRes.error, null);
      assert.ok(createdRes.data);
      assert.equal(createdRes.data.invoice_id, "inv_1");
      assert.equal(createdRes.data.project_id, "prj_store");
      assert.equal(createdRes.data.order.client_id, aliceUserId);
      assert.equal(createdRes.data.payment_url, "https://checkout.paymos.io/invoice/inv_1");

      // 4. Rejects caller-supplied foreign client_id with HTTP 403 RFC 9457 ProblemDetails.
      const foreignClientRes = await fetch(`${authBaseUrl}/api/auth/paymos/invoices`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Cookie: aliceCookie,
          Origin: authBaseUrl,
        },
        body: JSON.stringify({
          project_id: "prj_store",
          amount: "10.00",
          currency: "USD",
          external_order_id: "ord_spoof",
          client_id: bobUserId,
        }),
      });
      assert.equal(foreignClientRes.status, 403);
      assert.equal(
        foreignClientRes.headers.get("content-type"),
        "application/problem+json; charset=utf-8",
      );
      assert.equal(foreignClientRes.headers.get("x-content-type-options"), "nosniff");
      assert.equal(foreignClientRes.headers.get("cache-control"), "no-store");
      const foreignProblem = await foreignClientRes.json();
      assert.equal(foreignProblem.code, "forbidden_client_id");
      assert.equal(foreignProblem.type, "https://paymos.io/docs/errors/codes#forbidden_client_id");

      // 5. Rejects unknown fields (description, callback_url) & wgt_* external_order_id with 400 ProblemDetails.
      for (const badBody of [
        {
          project_id: "prj_store",
          amount: "10.00",
          currency: "USD",
          external_order_id: "ord_bad_1",
          description: "Forbidden field",
        },
        {
          project_id: "prj_store",
          amount: "10.00",
          currency: "USD",
          external_order_id: "ord_bad_2",
          callback_url: "https://attacker.example/hook",
        },
        {
          project_id: "prj_store",
          amount: "10.00",
          currency: "USD",
          external_order_id: "wgt_reserved_order",
        },
      ]) {
        const res = await fetch(`${authBaseUrl}/api/auth/paymos/invoices`, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            Cookie: aliceCookie,
            Origin: authBaseUrl,
          },
          body: JSON.stringify(badBody),
        });
        assert.equal(res.status, 400);
        assert.equal(res.headers.get("content-type"), "application/problem+json; charset=utf-8");
        assert.equal(res.headers.get("x-content-type-options"), "nosniff");
        assert.equal(res.headers.get("cache-control"), "no-store");
      }

      // 6. Authenticated GET /paymos/invoices/:id via paymosClient() succeeds for Alice, blocks Bob (IDOR 403),
      // blocks unowned dashboard invoices (H-1 403), runs ownership BEFORE payment_url validation (no 502 vs 403 oracle),
      // and maps upstream merchant 401 to 502 Bad Gateway (M-1).
      mockPaymos.setEvilUrlOwnerId(aliceUserId);

      const fetchedRes = await aliceClient.paymos.getInvoice("inv_1");
      assert.equal(fetchedRes.error, null);
      assert.equal(fetchedRes.data?.invoice_id, "inv_1");
      assert.equal(fetchedRes.data?.payment_url, "https://checkout.paymos.io/invoice/inv_1");

      const bobIdorRes = await fetch(`${authBaseUrl}/api/auth/paymos/invoices/inv_1`, {
        headers: { Cookie: bobCookie },
      });
      assert.equal(bobIdorRes.status, 403);
      assert.equal(bobIdorRes.headers.get("content-type"), "application/problem+json; charset=utf-8");

      // H-1: Unowned/dashboard invoice without order.client_id fails closed with 403.
      const unownedGetRes = await fetch(`${authBaseUrl}/api/auth/paymos/invoices/inv_unowned`, {
        headers: { Cookie: aliceCookie },
      });
      assert.equal(unownedGetRes.status, 403);
      assert.equal(unownedGetRes.headers.get("content-type"), "application/problem+json; charset=utf-8");

      // H-1: Ownership runs BEFORE assertCheckoutUrl — Bob gets 403 (not 502), while Alice gets 502!
      const bobEvilUrlRes = await fetch(`${authBaseUrl}/api/auth/paymos/invoices/inv_evil_url`, {
        headers: { Cookie: bobCookie },
      });
      assert.equal(bobEvilUrlRes.status, 403);
      assert.equal(bobEvilUrlRes.headers.get("content-type"), "application/problem+json; charset=utf-8");

      const aliceEvilUrlRes = await fetch(`${authBaseUrl}/api/auth/paymos/invoices/inv_evil_url`, {
        headers: { Cookie: aliceCookie },
      });
      assert.equal(aliceEvilUrlRes.status, 502);
      assert.equal(aliceEvilUrlRes.headers.get("content-type"), "application/problem+json; charset=utf-8");
      const evilProblem = await aliceEvilUrlRes.json();
      assert.equal(evilProblem.code, "untrusted_checkout_url");

      // R2-L1: Even empty/malformed upstream payment_url maps cleanly to 502 untrusted_checkout_url (never 400).
      const aliceEmptyUrlRes = await fetch(`${authBaseUrl}/api/auth/paymos/invoices/inv_empty_url`, {
        headers: { Cookie: aliceCookie },
      });
      assert.equal(aliceEmptyUrlRes.status, 502);
      const emptyUrlProblem = await aliceEmptyUrlRes.json();
      assert.equal(emptyUrlProblem.code, "untrusted_checkout_url");

      // M-1: Upstream Paymos 401 maps to 502 upstream_error (never leaks merchant auth failure as client 401).
      const upstream401Res = await fetch(`${authBaseUrl}/api/auth/paymos/invoices/inv_upstream_401`, {
        headers: { Cookie: aliceCookie },
      });
      assert.equal(upstream401Res.status, 502);
      const upstream401Problem = await upstream401Res.json();
      assert.equal(upstream401Problem.code, "upstream_error");

      // C-1: Bob MUST NOT be able to cancel Alice's invoice (403, and Alice's invoice remains awaiting_client on Paymos!).
      const bobCancelIdorRes = await fetch(`${authBaseUrl}/api/auth/paymos/invoices/inv_1/cancel`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Cookie: bobCookie,
          Origin: authBaseUrl,
        },
        body: JSON.stringify({ reason: "Cross-user cancel attempt" }),
      });
      assert.equal(bobCancelIdorRes.status, 403);
      assert.equal(
        bobCancelIdorRes.headers.get("content-type"),
        "application/problem+json; charset=utf-8",
      );
      assert.equal(mockPaymos.invoices.get("inv_1")?.status, "awaiting_client");

      // C-1: Cancelling an unowned invoice (missing client_id) also fails closed with 403.
      const unownedCancelRes = await fetch(
        `${authBaseUrl}/api/auth/paymos/invoices/inv_unowned/cancel`,
        {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            Cookie: aliceCookie,
            Origin: authBaseUrl,
          },
          body: JSON.stringify({ reason: "Cancel unowned attempt" }),
        },
      );
      assert.equal(unownedCancelRes.status, 403);

      // 7. Authenticated POST /paymos/invoices/:id/cancel via paymosClient() sends {"reason": "..."} for owner Alice and rejects invalid reasons.
      const badCancelRes = await fetch(`${authBaseUrl}/api/auth/paymos/invoices/inv_1/cancel`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Cookie: aliceCookie,
          Origin: authBaseUrl,
        },
        body: JSON.stringify({ reason: "" }),
      });
      assert.equal(badCancelRes.status, 400);
      assert.equal(badCancelRes.headers.get("content-type"), "application/problem+json; charset=utf-8");

      const cancelledRes = await aliceClient.paymos.cancelInvoice(
        "inv_1",
        "Customer changed payment method",
      );
      assert.equal(cancelledRes.error, null);
      assert.equal(cancelledRes.data?.status, "cancelled");
      const lastApiReq = mockPaymos.capturedRequests[mockPaymos.capturedRequests.length - 1];
      assert.equal(lastApiReq.path, "/v1/invoices/inv_1/cancel");
      assert.deepEqual(JSON.parse(lastApiReq.rawBody), {
        reason: "Customer changed payment method",
      });

      // 8. Public POST /paymos/webhook (NO session cookie!) verifies primary + rotated secrets and dispatches hooks.
      const webhookBody1 = JSON.stringify({
        event_id: "evt_ba_1",
        event_type: "invoice.paid",
        version: 1,
        occurred_at: 1700000000,
        data: { invoice_id: "inv_1", status: "paid", is_test: true },
      });
      const sigPrimary = buildPaymosWebhookSignatureHeader({
        secret: webhookSecret,
        timestamp: 1700000000,
        rawBody: webhookBody1,
      });
      const whRes1 = await fetch(`${authBaseUrl}/api/auth/paymos/webhook`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json; charset=utf-8",
          "X-Webhook-Signature": sigPrimary,
        },
        body: webhookBody1,
      });
      assert.equal(whRes1.status, 200);
      assert.equal(whRes1.headers.get("x-content-type-options"), "nosniff");
      assert.equal(whRes1.headers.get("cache-control"), "no-store");
      assert.deepEqual(await whRes1.json(), {
        received: true,
        event_id: "evt_ba_1",
        event_type: "invoice.paid",
      });
      assert.equal(paidEvents.length, 1);
      assert.equal(paidEvents[0].matchedSecretIndex, 0);
      assert.equal(receivedEvents.length, 1);

      // Rotated previousWebhookSecret also verifies cleanly with matchedSecretIndex === 1.
      const webhookBody2 = JSON.stringify({
        event_id: "evt_ba_2",
        event_type: "invoice.paid",
        version: 1,
        occurred_at: 1700000000,
        data: { invoice_id: "inv_1", status: "paid", is_test: true },
      });
      const sigPrev = buildPaymosWebhookSignatureHeader({
        secret: previousWebhookSecret,
        timestamp: 1700000000,
        rawBody: webhookBody2,
      });
      const whRes2 = await fetch(`${authBaseUrl}/api/auth/paymos/webhook`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-Webhook-Signature": sigPrev,
        },
        body: webhookBody2,
      });
      assert.equal(whRes2.status, 200);
      assert.equal(paidEvents.length, 2);
      assert.equal(paidEvents[1].matchedSecretIndex, 1);

      // 9. Webhook failures emit strict RFC 9457 ProblemDetails and NEVER leak thrown error messages or secrets.
      const legacyHeaderName = ["X", "Paymos", "Signature"].join("-");
      const whLegacy = await fetch(`${authBaseUrl}/api/auth/paymos/webhook`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          [legacyHeaderName]: sigPrimary,
        },
        body: webhookBody1,
      });
      assert.equal(whLegacy.status, 400);
      assert.equal(whLegacy.headers.get("content-type"), "application/problem+json; charset=utf-8");

      const whBadSig = await fetch(`${authBaseUrl}/api/auth/paymos/webhook`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-Webhook-Signature": `t=1700000000,v1=${"0".repeat(64)}`,
        },
        body: webhookBody1,
      });
      assert.equal(whBadSig.status, 401);
      assert.equal(whBadSig.headers.get("content-type"), "application/problem+json; charset=utf-8");

      const whBadMedia = await fetch(`${authBaseUrl}/api/auth/paymos/webhook`, {
        method: "POST",
        headers: {
          "Content-Type": "text/plain",
          "X-Webhook-Signature": sigPrimary,
        },
        body: webhookBody1,
      });
      assert.equal(whBadMedia.status, 415);
      assert.equal(whBadMedia.headers.get("content-type"), "application/problem+json; charset=utf-8");

      // Oversized payload rejected with 413 via both Content-Length fast-reject and streaming byte cap.
      const whOversizedDeclared = await auth.handler(
        new Request(`${authBaseUrl}/api/auth/paymos/webhook`, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "Content-Length": String(1_048_577),
            "X-Webhook-Signature": sigPrimary,
          },
          body: "a".repeat(1_048_577),
        }),
      );
      assert.equal(whOversizedDeclared.status, 413);
      assert.equal(
        whOversizedDeclared.headers.get("content-type"),
        "application/problem+json; charset=utf-8",
      );

      let oversizedStreamCancelled = false;
      let pulledChunks = 0;
      const whOversizedStream = await auth.handler(
        new Request(`${authBaseUrl}/api/auth/paymos/webhook`, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "X-Webhook-Signature": sigPrimary,
          },
          body: new ReadableStream({
            pull(controller) {
              pulledChunks += 1;
              controller.enqueue(new Uint8Array(600_000));
            },
            cancel() {
              oversizedStreamCancelled = true;
            },
          }),
          duplex: "half",
        }),
      );
      assert.equal(whOversizedStream.status, 413);
      assert.equal(oversizedStreamCancelled, true);
      assert.ok(pulledChunks <= 3);
      assert.equal(
        whOversizedStream.headers.get("content-type"),
        "application/problem+json; charset=utf-8",
      );

      // Hook throwing an error containing a secret MUST return 500 RFC 9457 ProblemDetails with ZERO secret leak.
      failNextWebhookHook = true;
      const whHookErr = await fetch(`${authBaseUrl}/api/auth/paymos/webhook`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-Webhook-Signature": sigPrimary,
        },
        body: webhookBody1,
      });
      failNextWebhookHook = false;
      assert.equal(whHookErr.status, 500);
      assert.equal(whHookErr.headers.get("content-type"), "application/problem+json; charset=utf-8");
      const hookErrText = await whHookErr.text();
      assert.ok(!hookErrText.includes(webhookSecret));
      assert.ok(!hookErrText.includes("secret_leak"));

      // 10. Stalled webhook body stream times out with 408 RFC 9457 ProblemDetails (Node 22 ref'd keepAlive).
      const keepAlive = setTimeout(() => {}, 5_000);
      try {
        const stalledReq = new Request(`${authBaseUrl}/api/auth/paymos/webhook`, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "X-Webhook-Signature": sigPrimary,
          },
          body: new ReadableStream({
            start(controller) {
              controller.enqueue(new TextEncoder().encode('{"event_id":'));
            },
          }),
          duplex: "half",
        });
        const stalledRes = await auth.handler(stalledReq);
        assert.equal(stalledRes.status, 408);
        assert.equal(
          stalledRes.headers.get("content-type"),
          "application/problem+json; charset=utf-8",
        );
      } finally {
        clearTimeout(keepAlive);
      }
    } finally {
      await new Promise((resolve) => authServer.close(resolve));
      await new Promise((resolve) => mockPaymos.server.close(resolve));
    }
  });

  it("enforces M-1 payout-key rejection, M-2 post-auth config check, H-1 custom authorize ownership, and authz.clientId scoping", async () => {
    assert.throws(
      () =>
        paymos({
          apiKey: "pk_test_key",
          apiSecret: "sk_test_secret",
          requireSession: false,
        }),
      PaymosConfigurationError,
    );

    // M-1: Reject payout rk_* key in paymos() constructor immediately.
    assert.throws(
      () =>
        paymos({
          apiKey: "rk_test_payout_key",
          apiSecret: "sk_test_secret",
        }),
      PaymosConfigurationError,
    );

    // M-2: When apiClient is unconfigured, unauthorized calls MUST get 401/403 (never 500 config oracle).
    const webhookOnlyAuth = betterAuth({
      baseURL: "http://127.0.0.1:49998",
      secret: "test_better_auth_secret_for_paymos_webhook_only_32chars_min",
      database: memoryAdapter({ user: [], session: [], account: [], verification: [] }),
      plugins: [
        paymos({
          webhookSecret: ["whsec", "only", "1"].join("_"),
          requireSession: false,
          authorize: ({ headers }) => headers?.get("x-allow") === "yes",
        }),
      ],
    });
    const preAuthNoConfig = await webhookOnlyAuth.handler(
      new Request("http://127.0.0.1:49998/api/auth/paymos/invoices/inv_1", { method: "GET" }),
    );
    assert.equal(preAuthNoConfig.status, 401);
    const postAuthNoConfig = await webhookOnlyAuth.handler(
      new Request("http://127.0.0.1:49998/api/auth/paymos/invoices/inv_1", {
        method: "GET",
        headers: { "X-Allow": "yes" },
      }),
    );
    assert.equal(postAuthNoConfig.status, 500);

    const apiKey = "pk_test_authz";
    const apiSecret = "sk_test_authz";
    const mockPaymos = createMockPaymosServer({ apiKey, apiSecret });
    await new Promise((resolve) => mockPaymos.server.listen(0, "127.0.0.1", resolve));
    const paymosAddr = mockPaymos.server.address();
    assert.ok(paymosAddr && typeof paymosAddr === "object");

    const auth = betterAuth({
      baseURL: "http://127.0.0.1:49999",
      secret: "test_better_auth_secret_for_paymos_custom_authorize_32chars",
      database: memoryAdapter({ user: [], session: [], account: [], verification: [] }),
      plugins: [
        paymos({
          apiKey,
          apiSecret,
          baseUrl: `http://127.0.0.1:${paymosAddr.port}`,
          allowLoopbackHttp: true,
          allowOpenAmounts: true,
          requireSession: false,
          authorize: ({ headers }) => {
            const tenant = headers?.get("x-internal-tenant");
            const adminCross = headers?.get("x-admin-cross") === "true";
            if (tenant === "tenant_ok" || tenant === "tenant_other") {
              return { allowed: true, clientId: tenant, allowCrossUser: adminCross };
            }
            if (tenant === "boolean_only") {
              return true;
            }
            return { allowed: false };
          },
        }),
      ],
    });

    try {
      const denied = await auth.handler(
        new Request("http://127.0.0.1:49999/api/auth/paymos/invoices", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            project_id: "prj_1",
            amount: "15.00",
            currency: "USD",
            external_order_id: "ord_authz_denied",
          }),
        }),
      );
      assert.equal(denied.status, 401);
      assert.equal(denied.headers.get("content-type"), "application/problem+json; charset=utf-8");

      const allowed = await auth.handler(
        new Request("http://127.0.0.1:49999/api/auth/paymos/invoices", {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "X-Internal-Tenant": "tenant_ok",
          },
          body: JSON.stringify({
            project_id: "prj_1",
            amount: "15.00",
            currency: "USD",
            external_order_id: "ord_authz_ok",
          }),
        }),
      );
      assert.equal(allowed.status, 201);
      const data = await allowed.json();
      assert.equal(data.order.client_id, "tenant_ok");

      // H-1: Custom authorize returning { allowed: true, clientId } STILL enforces ownership on GET and cancel!
      const ownerGet = await auth.handler(
        new Request(`http://127.0.0.1:49999/api/auth/paymos/invoices/${data.invoice_id}`, {
          method: "GET",
          headers: { "X-Internal-Tenant": "tenant_ok" },
        }),
      );
      assert.equal(ownerGet.status, 200);

      const foreignTenantGet = await auth.handler(
        new Request(`http://127.0.0.1:49999/api/auth/paymos/invoices/${data.invoice_id}`, {
          method: "GET",
          headers: { "X-Internal-Tenant": "tenant_other" },
        }),
      );
      assert.equal(foreignTenantGet.status, 403);

      // H-1: Custom authorize returning plain `true` (no session, no clientId, no allowCrossUser) fails closed with 403!
      const boolOnlyGet = await auth.handler(
        new Request(`http://127.0.0.1:49999/api/auth/paymos/invoices/${data.invoice_id}`, {
          method: "GET",
          headers: { "X-Internal-Tenant": "boolean_only" },
        }),
      );
      assert.equal(boolOnlyGet.status, 403);

      // Explicit allowCrossUser: true permits admin cross-tenant read.
      const adminCrossGet = await auth.handler(
        new Request(`http://127.0.0.1:49999/api/auth/paymos/invoices/${data.invoice_id}`, {
          method: "GET",
          headers: { "X-Internal-Tenant": "tenant_other", "X-Admin-Cross": "true" },
        }),
      );
      assert.equal(adminCrossGet.status, 200);
    } finally {
      await new Promise((resolve) => mockPaymos.server.close(resolve));
    }
  });

  it("keeps @paymos/better-auth/client and /catalog browser-safe, prevents fetchOptions method/body override (L-2), and aligns invoiceId validation", async () => {
    const { readFileSync } = await import("node:fs");
    const { fileURLToPath } = await import("node:url");
    const clientDist = readFileSync(fileURLToPath(new URL("../dist/client.js", import.meta.url)), "utf8");
    const catalogDist = readFileSync(fileURLToPath(new URL("../dist/catalog.js", import.meta.url)), "utf8");

    assert.equal(clientDist.includes("node:"), false);
    assert.equal(clientDist.includes("better-auth/api"), false);
    assert.equal(catalogDist.includes("node:"), false);

    const clientMod = await import("../dist/client.js");
    const plugin = clientMod.paymosClient();
    assert.equal(plugin.id, "paymos-client");
    assert.equal(plugin.pathMethods["/paymos/invoices"], "POST");

    let capturedOpts = null;
    const actions = plugin.getActions(async (_url, opts) => {
      capturedOpts = opts;
      return { data: null, error: null };
    });

    // L-2: Caller fetchOptions cannot overwrite method or body.
    await actions.paymos.createInvoice(
      { amount: "10.00", currency: "USD", external_order_id: "ord_l2" },
      { method: "DELETE", body: { hijacked: true }, headers: { "X-Trace": "1" } },
    );
    assert.equal(capturedOpts?.method, "POST");
    assert.equal(capturedOpts?.body?.external_order_id, "ord_l2");
    assert.equal(capturedOpts?.headers?.["X-Trace"], "1");

    await actions.paymos.cancelInvoice("inv_1", "User cancelled", {
      method: "GET",
      body: { reason: "hijacked" },
    });
    assert.equal(capturedOpts?.method, "POST");
    assert.deepEqual(capturedOpts?.body, { reason: "User cancelled" });

    assert.throws(() => actions.paymos.getInvoice("../evil"), TypeError);
    assert.throws(() => actions.paymos.getInvoice(["inv", "pk", "live", "secret1"].join("_")), TypeError);
  });

  it("fails closed on POST /paymos/invoices by default and enforces server-side pricing via resolveInvoice", async () => {
    assert.throws(
      () =>
        paymos({
          apiKey: "pk_test_key",
          apiSecret: "sk_test_secret",
          resolveInvoice: /** @type {any} */ ("not-a-function"),
        }),
      PaymosConfigurationError,
    );

    const apiKey = "pk_test_price_lock";
    const apiSecret = "sk_test_price_lock";
    const mockPaymos = createMockPaymosServer({ apiKey, apiSecret });
    await new Promise((resolve) => mockPaymos.server.listen(0, "127.0.0.1", resolve));
    const paymosAddr = mockPaymos.server.address();
    assert.ok(paymosAddr && typeof paymosAddr === "object");

    const defaultDb = { user: [], session: [], account: [], verification: [] };
    let defaultAuth;
    const defaultServer = http.createServer((req, res) => toNodeHandler(defaultAuth)(req, res));
    await new Promise((resolve) => defaultServer.listen(0, "127.0.0.1", resolve));
    const defaultAddr = defaultServer.address();
    assert.ok(defaultAddr && typeof defaultAddr === "object");
    const defaultBaseUrl = `http://127.0.0.1:${defaultAddr.port}`;

    defaultAuth = betterAuth({
      baseURL: defaultBaseUrl,
      secret: "test_better_auth_secret_for_default_closed_pricing_32chars",
      database: memoryAdapter(defaultDb),
      emailAndPassword: { enabled: true },
      trustedOrigins: [defaultBaseUrl],
      plugins: [
        paymos({
          apiKey,
          apiSecret,
          defaultProjectId: "prj_store",
          baseUrl: `http://127.0.0.1:${paymosAddr.port}`,
          allowLoopbackHttp: true,
        }),
      ],
    });

    const resolvedDb = { user: [], session: [], account: [], verification: [] };
    let resolvedAuth;
    const resolvedServer = http.createServer((req, res) => toNodeHandler(resolvedAuth)(req, res));
    await new Promise((resolve) => resolvedServer.listen(0, "127.0.0.1", resolve));
    const resolvedAddr = resolvedServer.address();
    assert.ok(resolvedAddr && typeof resolvedAddr === "object");
    const resolvedBaseUrl = `http://127.0.0.1:${resolvedAddr.port}`;

    const PLANS = {
      pro_monthly: { title: "Pro Monthly", amount: "49.99", currency: "USD" },
    };

    resolvedAuth = betterAuth({
      baseURL: resolvedBaseUrl,
      secret: "test_better_auth_secret_for_resolved_server_pricing_32ch",
      database: memoryAdapter(resolvedDb),
      emailAndPassword: { enabled: true },
      trustedOrigins: [resolvedBaseUrl],
      plugins: [
        paymos({
          apiKey,
          apiSecret,
          defaultProjectId: "prj_store",
          baseUrl: `http://127.0.0.1:${paymosAddr.port}`,
          allowLoopbackHttp: true,
          resolveInvoice: ({ session, input }) => {
            if (input.planId === "boom") {
              throw new Error("internal_db_password_leak");
            }
            const plan = PLANS[String(input.planId)];
            if (!plan) {
              throw new PaymosValidationError("Unknown plan.", { code: "validation_failed", field: "planId" });
            }
            return {
              amount: plan.amount,
              currency: plan.currency,
              external_order_id: `order_${session?.user.id}_1`,
              products: [{ title: plan.title, quantity: 1, unit_amount: plan.amount }],
            };
          },
        }),
      ],
    });

    try {
      const signUpDefault = await fetch(`${defaultBaseUrl}/api/auth/sign-up/email`, {
        method: "POST",
        headers: { "Content-Type": "application/json", Origin: defaultBaseUrl },
        body: JSON.stringify({
          email: "closed@example.com",
          password: "Password123!Strong",
          name: "Closed User",
        }),
      });
      assert.equal(signUpDefault.status, 200);
      const closedCookie = extractCookiePair(signUpDefault);

      const blockedRes = await fetch(`${defaultBaseUrl}/api/auth/paymos/invoices`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Cookie: closedCookie,
          Origin: defaultBaseUrl,
        },
        body: JSON.stringify({
          amount: "1.00",
          currency: "USD",
          external_order_id: "ord_tampered",
        }),
      });
      assert.equal(blockedRes.status, 403);
      assert.equal(blockedRes.headers.get("content-type"), "application/problem+json; charset=utf-8");
      const blockedProblem = await blockedRes.json();
      assert.equal(blockedProblem.code, "open_amount_not_allowed");
      assert.equal(mockPaymos.capturedRequests.length, 0);

      const signUpResolved = await fetch(`${resolvedBaseUrl}/api/auth/sign-up/email`, {
        method: "POST",
        headers: { "Content-Type": "application/json", Origin: resolvedBaseUrl },
        body: JSON.stringify({
          email: "buyer@example.com",
          password: "Password123!Strong",
          name: "Buyer",
        }),
      });
      assert.equal(signUpResolved.status, 200);
      const buyerCookie = extractCookiePair(signUpResolved);
      const buyerUserId = (await signUpResolved.json()).user.id;

      const tamperedRes = await fetch(`${resolvedBaseUrl}/api/auth/paymos/invoices`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Cookie: buyerCookie,
          Origin: resolvedBaseUrl,
        },
        body: JSON.stringify({
          planId: "pro_monthly",
          amount: "1.00",
          currency: "USD",
          external_order_id: "attacker_order_override",
        }),
      });
      assert.equal(tamperedRes.status, 201);
      const createdInvoice = await tamperedRes.json();
      assert.equal(createdInvoice.order.amount, "49.99");
      assert.equal(createdInvoice.order.currency, "USD");
      assert.equal(createdInvoice.order.external_id, `order_${buyerUserId}_1`);
      assert.equal(createdInvoice.order.client_id, buyerUserId);

      const unknownPlanRes = await fetch(`${resolvedBaseUrl}/api/auth/paymos/invoices`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Cookie: buyerCookie,
          Origin: resolvedBaseUrl,
        },
        body: JSON.stringify({ planId: "missing" }),
      });
      assert.equal(unknownPlanRes.status, 400);
      assert.equal(unknownPlanRes.headers.get("content-type"), "application/problem+json; charset=utf-8");

      const resolverErrRes = await fetch(`${resolvedBaseUrl}/api/auth/paymos/invoices`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Cookie: buyerCookie,
          Origin: resolvedBaseUrl,
        },
        body: JSON.stringify({ planId: "boom" }),
      });
      assert.equal(resolverErrRes.status, 403);
      const errText = await resolverErrRes.text();
      assert.ok(!errText.includes("internal_db_password_leak"));
    } finally {
      await new Promise((resolve) => defaultServer.close(resolve));
      await new Promise((resolve) => resolvedServer.close(resolve));
      await new Promise((resolve) => mockPaymos.server.close(resolve));
    }
  });

  it("enforces whsec_live_/whsec_test_ parity and strict boolean data.is_test before dispatching hooks (R10-A5-02)", async () => {
    const liveKey = "pk_live_ba_env_1";
    const liveApiSecret = ["sk", "live", "ba", "env", "1"].join("_");
    const testKey = "pk_test_ba_env_1";
    const testApiSecret = "sk_test_ba_env_1";
    const liveWhsec = ["whsec", "live", "ba", "env", "1"].join("_");
    const testWhsec = ["whsec", "test", "ba", "env", "1"].join("_");
    const genericWhsec = ["whsec", "generic", "ba", "env", "1"].join("_");

    // Static configuration parity failures throw PaymosConfigurationError immediately
    assert.throws(
      () => paymos({ apiKey: liveKey, apiSecret: liveApiSecret, webhookSecret: testWhsec }),
      PaymosConfigurationError,
    );
    assert.throws(
      () => paymos({ apiKey: testKey, apiSecret: testApiSecret, webhookSecret: liveWhsec }),
      PaymosConfigurationError,
    );
    assert.throws(
      () =>
        paymos({
          apiKey: liveKey,
          apiSecret: liveApiSecret,
          webhookSecret: [liveWhsec, testWhsec],
        }),
      PaymosConfigurationError,
    );
    assert.throws(
      () =>
        paymos({
          apiKey: liveKey,
          apiSecret: liveApiSecret,
          webhookSecret: liveWhsec,
          previousWebhookSecret: testWhsec,
        }),
      PaymosConfigurationError,
    );
    assert.throws(
      () => paymos({ environment: "sandbox", webhookSecret: liveWhsec }),
      PaymosConfigurationError,
    );
    assert.throws(
      () => paymos({ environment: "staging", webhookSecret: genericWhsec }),
      PaymosConfigurationError,
    );

    // Runtime strict boolean data.is_test parity on a live Better Auth instance
    const hookCalls = [];
    const webhookErrors = [];
    const liveAuth = betterAuth({
      baseURL: "http://127.0.0.1:49997",
      secret: "test_better_auth_secret_for_env_parity_check_32chars_min",
      database: memoryAdapter({ user: [], session: [], account: [], verification: [] }),
      plugins: [
        paymos({
          apiKey: liveKey,
          apiSecret: liveApiSecret,
          webhookSecret: liveWhsec,
          previousWebhookSecret: genericWhsec,
          clock: () => 1700000000_000,
          onInvoicePaid: () => {
            hookCalls.push("onInvoicePaid");
          },
          onEvent: () => {
            hookCalls.push("onEvent");
          },
          onWebhookError: (info) => {
            webhookErrors.push(info);
          },
        }),
      ],
    });

    const postWebhook = async (data, secret = liveWhsec) => {
      const body = JSON.stringify({
        event_id: "evt_ba_env_check",
        event_type: "invoice.paid",
        version: 1,
        occurred_at: 1700000000,
        data,
      });
      const sig = buildPaymosWebhookSignatureHeader({
        secret,
        timestamp: 1700000000,
        rawBody: body,
      });
      return liveAuth.handler(
        new Request("http://127.0.0.1:49997/api/auth/paymos/webhook", {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "X-Webhook-Signature": sig,
          },
          body,
        }),
      );
    };

    // Cross-env is_test: true, missing is_test, and non-boolean is_test -> HTTP 403 environment_mismatch before hooks
    for (const badData of [
      { invoice_id: "inv_1", is_test: true },
      { invoice_id: "inv_1" },
      { invoice_id: "inv_1", is_test: "false" },
      { invoice_id: "inv_1", is_test: 0 },
      { invoice_id: "inv_1", is_test: null },
    ]) {
      const res = await postWebhook(badData);
      assert.equal(res.status, 403);
      assert.equal(res.headers.get("content-type"), "application/problem+json; charset=utf-8");
      const problem = await res.json();
      assert.equal(problem.code, "environment_mismatch");
      assert.equal(problem.title, "Forbidden");
    }
    assert.equal(hookCalls.length, 0);
    assert.equal(webhookErrors.length, 5);
    assert.ok(webhookErrors.every((e) => e.code === "environment_mismatch" && e.status === 403));

    // Valid live event (is_test: false) passes with both whsec_live_* and generic unprefixed previousWebhookSecret
    const okLive = await postWebhook({ invoice_id: "inv_ok_1", is_test: false }, liveWhsec);
    assert.equal(okLive.status, 200);
    const okGeneric = await postWebhook({ invoice_id: "inv_ok_2", is_test: false }, genericWhsec);
    assert.equal(okGeneric.status, 200);
    assert.deepEqual(hookCalls, ["onInvoicePaid", "onEvent", "onInvoicePaid", "onEvent"]);
  });

  it("locks defaultProjectId with HTTP 403 forbidden_project_id under allowOpenAmounts unless allowProjectIdOverride is true", async () => {
    // Direct validator lock check
    assert.throws(
      () =>
        validateCreateInvoiceRequest(
          {
            project_id: "prj_attacker",
            amount: "10.00",
            currency: "USD",
            external_order_id: "ord_val_lock",
          },
          { defaultProjectId: "prj_store" },
        ),
      (err) => err instanceof PaymosValidationError && err.code === "forbidden_project_id",
    );
    const allowedDirect = validateCreateInvoiceRequest(
      {
        project_id: "prj_other",
        amount: "10.00",
        currency: "USD",
        external_order_id: "ord_val_override",
      },
      { defaultProjectId: "prj_store", allowProjectIdOverride: true },
    );
    assert.equal(allowedDirect.project_id, "prj_other");

    const apiKey = "pk_test_proj_lock";
    const apiSecret = "sk_test_proj_lock";
    const mockPaymos = createMockPaymosServer({ apiKey, apiSecret });
    await new Promise((resolve) => mockPaymos.server.listen(0, "127.0.0.1", resolve));
    const paymosAddr = mockPaymos.server.address();
    assert.ok(paymosAddr && typeof paymosAddr === "object");

    const lockedDb = { user: [], session: [], account: [], verification: [] };
    let lockedAuth;
    const lockedServer = http.createServer((req, res) => toNodeHandler(lockedAuth)(req, res));
    await new Promise((resolve) => lockedServer.listen(0, "127.0.0.1", resolve));
    const lockedAddr = lockedServer.address();
    assert.ok(lockedAddr && typeof lockedAddr === "object");
    const lockedBaseUrl = `http://127.0.0.1:${lockedAddr.port}`;

    lockedAuth = betterAuth({
      baseURL: lockedBaseUrl,
      secret: "test_better_auth_secret_for_project_id_lock_32chars_min",
      database: memoryAdapter(lockedDb),
      emailAndPassword: { enabled: true },
      trustedOrigins: [lockedBaseUrl],
      plugins: [
        paymos({
          apiKey,
          apiSecret,
          defaultProjectId: "prj_store",
          allowOpenAmounts: true,
          baseUrl: `http://127.0.0.1:${paymosAddr.port}`,
          allowLoopbackHttp: true,
        }),
      ],
    });

    const overrideDb = { user: [], session: [], account: [], verification: [] };
    let overrideAuth;
    const overrideServer = http.createServer((req, res) => toNodeHandler(overrideAuth)(req, res));
    await new Promise((resolve) => overrideServer.listen(0, "127.0.0.1", resolve));
    const overrideAddr = overrideServer.address();
    assert.ok(overrideAddr && typeof overrideAddr === "object");
    const overrideBaseUrl = `http://127.0.0.1:${overrideAddr.port}`;

    overrideAuth = betterAuth({
      baseURL: overrideBaseUrl,
      secret: "test_better_auth_secret_for_project_id_override_32chars",
      database: memoryAdapter(overrideDb),
      emailAndPassword: { enabled: true },
      trustedOrigins: [overrideBaseUrl],
      plugins: [
        paymos({
          apiKey,
          apiSecret,
          defaultProjectId: "prj_store",
          allowProjectIdOverride: true,
          allowOpenAmounts: true,
          baseUrl: `http://127.0.0.1:${paymosAddr.port}`,
          allowLoopbackHttp: true,
        }),
      ],
    });

    try {
      const signUpLocked = await fetch(`${lockedBaseUrl}/api/auth/sign-up/email`, {
        method: "POST",
        headers: { "Content-Type": "application/json", Origin: lockedBaseUrl },
        body: JSON.stringify({
          email: "locked@example.com",
          password: "Password123!Strong",
          name: "Locked User",
        }),
      });
      assert.equal(signUpLocked.status, 200);
      const lockedCookie = extractCookiePair(signUpLocked);

      // 1. Mismatched project_id (including trimmed & malformed non-matching values) MUST return HTTP 403 (never 400)
      for (const badProjectId of ["prj_attacker", "  prj_attacker  ", "not_a_prj_id"]) {
        const res = await fetch(`${lockedBaseUrl}/api/auth/paymos/invoices`, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            Cookie: lockedCookie,
            Origin: lockedBaseUrl,
          },
          body: JSON.stringify({
            project_id: badProjectId,
            amount: "15.00",
            currency: "USD",
            external_order_id: "ord_proj_tamper",
          }),
        });
        assert.equal(res.status, 403);
        assert.equal(res.headers.get("content-type"), "application/problem+json; charset=utf-8");
        assert.equal(res.headers.get("x-content-type-options"), "nosniff");
        assert.equal(res.headers.get("cache-control"), "no-store");
        const problem = await res.json();
        assert.equal(problem.code, "forbidden_project_id");
        assert.equal(problem.title, "Forbidden");
        assert.equal(problem.type, "https://paymos.io/docs/errors/codes#forbidden_project_id");
        assert.equal(problem.field, "project_id");
      }
      assert.equal(mockPaymos.capturedRequests.length, 0);

      // 2. Exact match with defaultProjectId is allowed (201)
      const matchingRes = await fetch(`${lockedBaseUrl}/api/auth/paymos/invoices`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Cookie: lockedCookie,
          Origin: lockedBaseUrl,
        },
        body: JSON.stringify({
          project_id: "prj_store",
          amount: "15.00",
          currency: "USD",
          external_order_id: "ord_proj_match",
        }),
      });
      assert.equal(matchingRes.status, 201);
      const matchingInvoice = await matchingRes.json();
      assert.equal(matchingInvoice.project_id, "prj_store");

      // 3. Omitting project_id uses defaultProjectId (201)
      const omittedRes = await fetch(`${lockedBaseUrl}/api/auth/paymos/invoices`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Cookie: lockedCookie,
          Origin: lockedBaseUrl,
        },
        body: JSON.stringify({
          amount: "20.00",
          currency: "USD",
          external_order_id: "ord_proj_omitted",
        }),
      });
      assert.equal(omittedRes.status, 201);
      const omittedInvoice = await omittedRes.json();
      assert.equal(omittedInvoice.project_id, "prj_store");

      // 4. Explicit allowProjectIdOverride: true permits overriding defaultProjectId (201)
      const signUpOverride = await fetch(`${overrideBaseUrl}/api/auth/sign-up/email`, {
        method: "POST",
        headers: { "Content-Type": "application/json", Origin: overrideBaseUrl },
        body: JSON.stringify({
          email: "override@example.com",
          password: "Password123!Strong",
          name: "Override User",
        }),
      });
      assert.equal(signUpOverride.status, 200);
      const overrideCookie = extractCookiePair(signUpOverride);

      const overrideRes = await fetch(`${overrideBaseUrl}/api/auth/paymos/invoices`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Cookie: overrideCookie,
          Origin: overrideBaseUrl,
        },
        body: JSON.stringify({
          project_id: "prj_other_tenant",
          amount: "25.00",
          currency: "USD",
          external_order_id: "ord_proj_override",
        }),
      });
      assert.equal(overrideRes.status, 201);
      const overrideInvoice = await overrideRes.json();
      assert.equal(overrideInvoice.project_id, "prj_other_tenant");
    } finally {
      await new Promise((resolve) => lockedServer.close(resolve));
      await new Promise((resolve) => overrideServer.close(resolve));
      await new Promise((resolve) => mockPaymos.server.close(resolve));
    }
  });
});
