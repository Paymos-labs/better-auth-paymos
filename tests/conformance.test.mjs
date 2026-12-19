import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import {
  buildCanonicalQuery,
  computeBodyHash,
  getPaymosCurrencyDecimals,
  parseProblemDetails,
  PAYMOS_API_BASE_URL,
  PAYMOS_AUTH_SCHEME,
  PAYMOS_CATALOG,
  PAYMOS_REQUEST_TIMESTAMP_HEADER,
  PAYMOS_USER_AGENT,
  PaymosProblemDetails,
  signPaymosRequest,
  validateCheckoutUrl,
  validateCreateInvoiceRequest,
  verifyPaymosWebhook,
  verifyPaymosWebhookSignature,
} from "../dist/index.js";

const contractPath = fileURLToPath(new URL("./fixtures/contract.json", import.meta.url));
const contract = JSON.parse(readFileSync(contractPath, "utf8"));

function readNested(obj, pathSegments) {
  let current = obj;
  for (const segment of pathSegments) {
    assert.ok(current !== null && typeof current === "object", `Missing object before ${segment}`);
    current = current[segment];
  }
  return current;
}

describe("Paymos SDK Conformance Contract (20/20 cryptographic vectors + wire fixtures)", () => {
  it("matches canonical base URL, auth scheme, header names, and user-agent prefix", () => {
    assert.equal(PAYMOS_API_BASE_URL, contract.base_url);
    assert.equal(PAYMOS_AUTH_SCHEME, contract.request_signing.algorithm);
    assert.equal(PAYMOS_REQUEST_TIMESTAMP_HEADER, contract.request_signing.timestamp_header);
    assert.ok(PAYMOS_USER_AGENT.startsWith(contract.user_agent_prefix));
  });

  it("exposes exact canonical PAYMOS_CATALOG assets, networks, fiats, statuses, and webhook events", () => {
    assert.equal(PAYMOS_CATALOG.model, "custodial");
    assert.deepEqual(PAYMOS_CATALOG.stablecoins, ["USDT", "USDC", "USD1", "DAI"]);
    assert.deepEqual(PAYMOS_CATALOG.goldBackedAssets, ["XAUT"]);
    assert.equal(PAYMOS_CATALOG.cryptoAssets.length, 5);
    for (const coin of PAYMOS_CATALOG.stablecoins) {
      assert.equal(getPaymosCurrencyDecimals(coin), 2);
    }
    assert.equal(getPaymosCurrencyDecimals("XAUT"), 6);

    assert.equal(PAYMOS_CATALOG.depositNetworks.length, 13);
    assert.equal(PAYMOS_CATALOG.withdrawalNetworks.length, 11);
    assert.deepEqual(PAYMOS_CATALOG.depositOnlyNetworks, ["NEAR", "SUI"]);
    assert.equal(PAYMOS_CATALOG.withdrawalNetworks.includes("NEAR"), false);
    assert.equal(PAYMOS_CATALOG.withdrawalNetworks.includes("SUI"), false);

    assert.equal(PAYMOS_CATALOG.fiatCurrencies.length, 45);
    for (const z of ["JPY", "KRW", "VND", "CLP"]) {
      assert.equal(getPaymosCurrencyDecimals(z), 0);
    }
    for (const t of ["BHD", "KWD"]) {
      assert.equal(getPaymosCurrencyDecimals(t), 3);
    }
    assert.equal(getPaymosCurrencyDecimals("USD"), 2);
    assert.equal(getPaymosCurrencyDecimals("EUR"), 2);

    assert.equal(PAYMOS_CATALOG.invoiceStatuses.length, 9);
    assert.equal(PAYMOS_CATALOG.webhookEvents.length, 18);
  });

  it("Vector 1/20: post_signing matches exact body SHA-256, signature, and Authorization header", () => {
    const vec = contract.vectors.post_signing;
    assert.equal(vec.signature, "AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=");
    assert.equal(computeBodyHash(vec.body), vec.body_sha256);

    const signed = signPaymosRequest({
      apiKey: vec.api_key,
      apiSecret: vec.api_secret,
      timestamp: vec.timestamp,
      method: vec.method,
      path: vec.path,
      query: vec.query,
      body: vec.body,
    });

    assert.equal(signed.bodyHash, vec.body_sha256);
    assert.equal(signed.signature, vec.signature);
    assert.equal(signed.authorization, vec.authorization);
    assert.equal(signed.headers.Authorization, vec.authorization);
    assert.equal(signed.headers["X-Request-Timestamp"], vec.timestamp);
  });

  it("Vector 2/20: post_empty_body_signing uses empty string bodyHash (never sha256(''))", () => {
    const vec = contract.vectors.post_empty_body_signing;
    assert.equal(vec.signature, "3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8=");
    assert.equal(computeBodyHash(vec.body), "");
    assert.equal(computeBodyHash(undefined), "");

    const signed = signPaymosRequest({
      apiKey: vec.api_key,
      apiSecret: vec.api_secret,
      timestamp: vec.timestamp,
      method: vec.method,
      path: vec.path,
      query: vec.query,
      body: vec.body,
    });

    assert.equal(signed.bodyHash, "");
    assert.equal(signed.signature, vec.signature);
    assert.equal(signed.authorization, vec.authorization);
    assert.ok(signed.canonicalString.endsWith("\n"));
  });

  it("Vector 3/20: get_query_signing matches exact RFC 3986 sorted query and HMAC signature", () => {
    const vec = contract.vectors.get_query_signing;
    assert.equal(vec.signature, "O8M5GGSzzJAgj5w1jDViIWS4njJvohvnZi7+twuG+e0=");

    const builtQuery = buildCanonicalQuery({
      status: ["paid_over", "paid"],
      project_id: "prj/a",
      limit: 50,
    });
    assert.equal(builtQuery, vec.query);

    const signed = signPaymosRequest({
      apiKey: vec.api_key,
      apiSecret: vec.api_secret,
      timestamp: vec.timestamp,
      method: vec.method,
      path: vec.path,
      query: {
        status: ["paid_over", "paid"],
        project_id: "prj/a",
        limit: 50,
      },
      body: vec.body,
    });

    assert.equal(signed.query, vec.query);
    assert.equal(signed.signature, vec.signature);
  });

  it("Vector 4/20: standard multi-v1 webhook vector verifies constant-time against second v1", () => {
    const vec = contract.vectors.webhook;
    assert.equal(
      vec.signature,
      "8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b",
    );

    const verified = verifyPaymosWebhookSignature({
      secret: vec.secret,
      signatureHeader: vec.header,
      rawBody: vec.raw_body,
      nowSeconds: vec.now,
      toleranceSeconds: vec.tolerance_seconds,
    });

    assert.equal(verified.valid, true);
    if (verified.valid) {
      assert.equal(verified.timestamp, vec.timestamp);
      assert.equal(verified.matchedIndex, 1);
      assert.equal(verified.matchedSecretIndex, 0);
      assert.equal(verified.signatureCount, 2);
      assert.equal(verified.skewSeconds, 0);
    }

    const parsed = verifyPaymosWebhook({
      secret: vec.secret,
      signatureHeader: vec.header,
      rawBody: vec.raw_body,
      nowSeconds: vec.now,
      toleranceSeconds: vec.tolerance_seconds,
    });
    assert.equal(parsed.ok, true);
    if (parsed.ok) {
      assert.equal(parsed.event.event_id, "evt_123");
      assert.equal(parsed.event.event_type, "invoice.paid");
      assert.equal(parsed.event.version, 1);
      assert.equal(parsed.event.data.invoice_id, "inv_123");
    }
  });

  it("Vectors 5-20/20: all 16 TON webhook vectors verify and preserve every expected field", () => {
    const tonGroup = contract.vectors.ton_webhooks;
    assert.equal(tonGroup.vectors.length, 16);

    for (const vec of tonGroup.vectors) {
      const result = verifyPaymosWebhook({
        secret: tonGroup.secret,
        signatureHeader: vec.header,
        rawBody: vec.raw_body,
        nowSeconds: tonGroup.now,
        toleranceSeconds: 300,
      });

      assert.equal(result.ok, true, `TON vector ${vec.name} failed verification`);
      if (result.ok) {
        assert.equal(result.event.event_id, vec.event_id, `${vec.name} event_id`);
        assert.equal(result.event.event_type, vec.event_type, `${vec.name} event_type`);
        assert.equal(result.event.version, vec.version, `${vec.name} version`);
        assert.equal(result.event.known_event_type, true, `${vec.name} known_event_type`);

        for (const expectation of vec.expect) {
          const actual = readNested(result.event.data, expectation.path);
          assert.deepEqual(
            actual,
            expectation.value,
            `${vec.name} mismatch at ${expectation.path.join(".")}`,
          );
        }
      }
    }
  });

  it("parses both flat and multi-error RFC 9457 ProblemDetails fixtures from contract.json", () => {
    const flat = parseProblemDetails(JSON.stringify(contract.vectors.problem_details.flat));
    assert.ok(flat instanceof PaymosProblemDetails);
    assert.equal(flat.status, 409);
    assert.equal(flat.code, "conflict");
    assert.equal(flat.field, "client_request_id");
    assert.equal(flat.category, "conflict");

    const multi = PaymosProblemDetails.parse(JSON.stringify(contract.vectors.problem_details.multi));
    assert.ok(multi instanceof PaymosProblemDetails);
    assert.equal(multi.status, 400);
    assert.equal(multi.code, "validation_failed");
    assert.equal(multi.category, "validation");
    assert.ok(Array.isArray(multi.errors));
    assert.equal(multi.errors.length, 1);
    const [firstItem] = multi.errors;
    assert.equal(firstItem?.code, "field_required");
    assert.equal(firstItem?.field, "address");
    assert.equal(firstItem?.message, "Required.");
  });

  it("validates invoice request and payment_url fixtures from contract.json", () => {
    const invoiceFixtures = [
      contract.vectors.invoices.create_single_product,
      contract.vectors.invoices.create_multi_product,
      contract.vectors.invoices.legacy_without_products,
      contract.vectors.invoices.null_products,
    ];
    for (const fixture of invoiceFixtures) {
      const normalized = validateCreateInvoiceRequest(fixture.body);
      assert.equal(normalized.project_id, fixture.body.project_id);
      assert.equal(normalized.amount, fixture.body.amount);

      const checked = validateCheckoutUrl(fixture.response.payment_url);
      assert.equal(checked.valid, true, `Expected valid payment_url ${fixture.response.payment_url}`);
      if (checked.valid) {
        assert.equal(checked.invoiceId, fixture.response.invoice_id);
        assert.equal(checked.kind, "short");
      }
    }
  });

  it("enforces Payment key scope on contract.json refund routes", () => {
    const createRefund = contract.vectors.refunds.create;
    const signed = signPaymosRequest({
      apiKey: "pk_test_key",
      apiSecret: "sk_test_secret",
      timestamp: 1700000000,
      method: createRefund.method,
      path: createRefund.path,
      body: JSON.stringify(createRefund.body),
    });
    assert.equal(signed.scope, "payment");
    assert.equal(signed.environment, "test");
    assert.ok(signed.authorization.startsWith("HMAC-SHA256 pk_test_key:"));
  });
});
