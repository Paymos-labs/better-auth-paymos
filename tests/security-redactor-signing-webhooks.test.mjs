import assert from "node:assert/strict";
import http from "node:http";
import { describe, it } from "node:test";
import {
  buildCanonicalQuery,
  buildPaymosWebhookSignatureHeader,
  createProblemDetails,
  extractWebhookSignatureHeader,
  formatProblemSummary,
  isValidHttpHeaderName,
  MAX_WEBHOOK_PAYLOAD_BYTES,
  normalizeApiBaseUrl,
  parsePaymosWebhookSignatureHeader,
  parseProblemDetails,
  paymos,
  PaymosApiClient,
  PaymosApiError,
  PaymosConfigurationError,
  PaymosProblemDetails,
  PaymosTransportError,
  PaymosValidationError,
  PROBLEM_JSON_HEADERS,
  REDACTED,
  redactAndTruncate,
  redactPaymosSecrets,
  signPaymosRequest,
  signPaymosWebhookPayload,
  validateApiKeyPair,
  validateCancelInvoiceRequest,
  validateCheckoutUrl,
  validateCreateInvoiceRequest,
  verifyPaymosWebhook,
  verifyPaymosWebhookSignature,
} from "../dist/index.js";

describe("Signing Security: Origin Lock, Key Pairing, Scope & Multi-Pass Percent-Decoded Routes", () => {
  it("locks API baseUrl strictly to https://api.paymos.io unless allowLoopbackHttp opt-in is enabled", () => {
    assert.equal(normalizeApiBaseUrl(), "https://api.paymos.io");
    assert.equal(normalizeApiBaseUrl("https://api.paymos.io/"), "https://api.paymos.io");

    for (const blocked of [
      "http://127.0.0.1:8080",
      "http://[::1]:8080",
      "http://localhost:8080",
      "https://api.paymos.io:443",
      "https://api.paymos.io/v1",
      "https://evil.example",
      "https://user:pass@api.paymos.io",
    ]) {
      assert.throws(() => normalizeApiBaseUrl(blocked), PaymosConfigurationError);
    }

    assert.equal(
      normalizeApiBaseUrl("http://127.0.0.1:8080/", { allowLoopbackHttp: true }),
      "http://127.0.0.1:8080",
    );
    assert.equal(
      normalizeApiBaseUrl("http://[::1]:8080", { allowLoopbackHttp: true }),
      "http://[::1]:8080",
    );
    // Even with allowLoopbackHttp, non-loopback hosts and ambiguous hostnames remain blocked.
    assert.throws(
      () => normalizeApiBaseUrl("https://evil.example", { allowLoopbackHttp: true }),
      PaymosConfigurationError,
    );
    assert.throws(
      () => normalizeApiBaseUrl("http://localhost:8080", { allowLoopbackHttp: true }),
      PaymosConfigurationError,
    );
  });

  it("enforces exact lowercase key-secret pairing and rejects wgt_* and mismatched environments", () => {
    assert.deepEqual(validateApiKeyPair("pk_live_abc", ["sk", "live", "xyz"].join("_")), {
      scope: "payment",
      environment: "live",
    });
    assert.deepEqual(validateApiKeyPair("rk_live_abc", ["sk", "live", "xyz"].join("_")), {
      scope: "payout",
      environment: "live",
    });
    assert.deepEqual(validateApiKeyPair("pk_test_abc", "sk_test_xyz"), {
      scope: "payment",
      environment: "test",
    });
    assert.deepEqual(validateApiKeyPair("rk_test_abc", "sk_test_xyz"), {
      scope: "payout",
      environment: "test",
    });

    const invalidPairs = [
      ["pk_live_abc", "sk_test_xyz"],
      ["rk_test_abc", ["sk", "live", "xyz"].join("_")],
      ["wgt_token_123", "sk_test_xyz"],
      ["WGT_TOKEN_123", "sk_test_xyz"],
      ["PK_LIVE_abc", ["sk", "live", "xyz"].join("_")],
      ["pk_live_abc", "SK_LIVE_xyz"],
      ["pk_live_", ["sk", "live", "xyz"].join("_")],
      ["pk_live_abc:injected", ["sk", "live", "xyz"].join("_")],
    ];
    for (const [k, s] of invalidPairs) {
      assert.throws(() => validateApiKeyPair(k, s), PaymosValidationError);
    }
  });

  it("enforces route-vs-role and env rules on raw and multi-pass percent-decoded lowercase paths", () => {
    const liveSecret = ["sk", "live", "sec"].join("_");
    const signedBalances = signPaymosRequest({
      apiKey: "rk_live_pay",
      apiSecret: liveSecret,
      timestamp: 1700000000,
      method: "GET",
      path: "/v1/balances",
    });
    assert.equal(signedBalances.scope, "payout");

    const pkBlockedPaths = [
      "/v1/balances",
      "/v1/Balances",
      "/V1/balances",
      "/v1/balances/",
      "/v1/%62alances",
      "/v1/withdrawals",
      "/v1/%77ithdrawals",
      "/v1/sandbox/withdrawals/wdr_1/simulate-completion",
      "/v1/time",
      "/v1/TIME",
      "/v1/%74ime",
      "/v1/time/",
    ];
    for (const path of pkBlockedPaths) {
      assert.throws(
        () =>
          signPaymosRequest({
            apiKey: "pk_test_key",
            apiSecret: "sk_test_sec",
            timestamp: 1700000000,
            method: "GET",
            path,
          }),
        PaymosValidationError,
        `Expected pk_* rejection for path ${path}`,
      );
    }

    const rkBlockedPaths = [
      "/v1/invoices",
      "/v1/%69nvoices",
      "/V1/Invoices",
      "/v1/payment-channels",
      "/v1/refunds",
      "/v1/%72efunds",
      "/v1/sandbox/invoices/inv_1/simulate-payment",
    ];
    for (const path of rkBlockedPaths) {
      assert.throws(
        () =>
          signPaymosRequest({
            apiKey: "rk_test_key",
            apiSecret: "sk_test_sec",
            timestamp: 1700000000,
            method: "GET",
            path,
          }),
        PaymosValidationError,
        `Expected rk_* rejection for path ${path}`,
      );
    }

    const liveBlockedSandboxPaths = [
      "/v1/sandbox/invoices/inv_1/simulate-payment",
      "/v1/SANDBOX/invoices/inv_1/simulate-payment",
      "/v1/%73andbox/invoices/inv_1/simulate-payment",
    ];
    for (const path of liveBlockedSandboxPaths) {
      assert.throws(
        () =>
          signPaymosRequest({
            apiKey: "pk_live_key",
            apiSecret: liveSecret,
            timestamp: 1700000000,
            method: "POST",
            path,
            body: "{}",
          }),
        PaymosValidationError,
        `Expected live key rejection for sandbox path ${path}`,
      );
    }

    // Traversal and nested percent-encoding attacks must fail closed.
    for (const traversal of [
      "/v1/invoices/../balances",
      "/v1/invoices/%2e%2e/balances",
      "/v1/invoices/%252e%252e/balances",
      "/v1//invoices",
      "/v1/invoices\\balances",
    ]) {
      assert.throws(
        () =>
          signPaymosRequest({
            apiKey: "pk_test_key",
            apiSecret: "sk_test_sec",
            timestamp: 1700000000,
            method: "GET",
            path: traversal,
          }),
        PaymosValidationError,
      );
    }

    // RFC 3986 encode-before-sort ordering.
    assert.equal(buildCanonicalQuery({ v: ["-", "/", "!*'()"] }), "?v=%21%2A%27%28%29&v=%2F&v=-");
  });
});

describe("Unified Multi-Pass O(N) Secret Redactor & RFC 9457 ProblemDetails", () => {
  it("defeats Pass-0 prefix blinding, \\u{...}, JSON escapes including \\\", printable-ASCII symbols, auth headers, and unbounded v1=", () => {
    const sigHex = "8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b";
    const longHex200 = "ab".repeat(100);
    const symSecret = ["sk", "live", "a#!@$~9"].join("_");
    const symKey = ["pk", "live", "k#!@1"].join("_");
    const blindingRaw = ["pk", "live", "abc\\u0073ecretTail"].join("_");
    const blindingPct = ["sk", "live", "abc%73%65%63%72%65%74Tail"].join("_");

    const cases = [
      // Pass-0 prefix blinding attacks: tail MUST NOT survive after Pass-0 prefix match!
      [`blinding u4 ${blindingRaw}`, "ecretTail"],
      [`blinding pct ${blindingPct}`, "Tail"],
      // Standard raw, single & double percent encodings
      ["raw " + ["sk", "live", "abc123"].join("_"), "abc123"],
      ["single pct %70%6b%5f%6c%69%76%65%5f%73%65%63%72%65%74%31", "%70%6b"],
      ["double pct %2570%256b%255f%256c%2569%2576%2565%255f%2573%2565%2563", "%2570"],
      // \uXXXX and \u{...} including 16-hex-digit padded code points
      ["json u4 \\u0073\\u006b_live_u4sec", "u4sec"],
      ["json ubrace \\u{77}\\u{68}sec_rot9", "rot9"],
      ["padded ubrace \\u{00000000000073}k_live_pad9", "pad9"],
      // JSON single-letter escapes \n, \r, \t, \b, \f, and \"
      ["json lf foo\\n" + ["pk", "live", "lf1"].join("_"), "lf1"],
      ["json cr foo\\r" + ["pk", "live", "cr1"].join("_"), "cr1"],
      ["json tab HMAC-SHA256\\t" + symKey + ":sig!@#1", "sig!@#1"],
      ["json bs foo\\b" + ["rk", "live", "bs1"].join("_"), "bs1"],
      ["json ff foo\\f" + ["pk", "live", "ff1"].join("_"), "ff1"],
      ['json quote {\\"secret\\":\\"' + ["pk", "live", "q123"].join("_") + '\\"}', "q123"],
      // Printable-ASCII symbols (#, !, @, $)
      [`sym token ${symSecret}.`, "#!@$~9"],
      // HMAC-SHA256 / Bearer / Basic with space, +, \t, %09, mixed-case Base64
      ["auth tab HMAC-SHA256%09" + symKey + ":AS+pbf8!@#=", "AS+pbf8"],
      ["auth plus HMAC-SHA256+" + symKey + ":AS+pbf8!@#=", "AS+pbf8"],
      ["hdr Bearer eyJhbGciOiJIUzI1NiJ9.secretPayload.sig", "secretPayload"],
      ["hdr Bearer+tok_plus_999", "tok_plus_999"],
      ["hdr Bearer%09tok_tab_999", "tok_tab_999"],
      ["hdr Basic dXNlcjpwYXNzMTIz", "dXNlcjpwYXNzMTIz"],
      ["hdr bAsIc+dXNlcjpwYXNzNDU2", "dXNlcjpwYXNzNDU2"],
      ["hdr Basic%09dXNlcjpwYXNzNzg5", "dXNlcjpwYXNzNzg5"],
      // Unbounded v1= hex and repeated ,v1=
      [`webhook hdr t=1700000000,v1=${sigHex}`, sigHex],
      [`webhook encoded t%3D1700000000%2Cv1%3D${sigHex}`, sigHex],
      [`long v1 T=1700000000,V1=${longHex200.toUpperCase()}`, longHex200.toUpperCase()],
      ["multi v1 T=1700000000,V1=alphaSig111,V1=betaSig222", "betaSig222"],
    ];

    for (const [sample, forbiddenFragment] of cases) {
      const redacted = redactPaymosSecrets(sample);
      assert.ok(
        !redacted.includes(forbiddenFragment),
        `Failed to redact "${forbiddenFragment}" in: ${redacted}`,
      );
      assert.ok(redacted.includes(REDACTED), `Expected [REDACTED] in: ${redacted}`);
    }

    // Preserves harmless prose, Basic realm="...", and explicit all-* masks.
    assert.equal(redactPaymosSecrets("Uses HMAC-SHA256 signing."), "Uses HMAC-SHA256 signing.");
    assert.equal(
      redactPaymosSecrets('WWW-Authenticate: Basic realm="Paymos"'),
      'WWW-Authenticate: Basic realm="Paymos"',
    );
    assert.equal(
      redactPaymosSecrets("Mask pk_test_**** stays intact."),
      "Mask pk_test_**** stays intact.",
    );
    assert.equal(redactPaymosSecrets(`Key ${symSecret}.`), `Key ${REDACTED}.`);
  });

  it("H-2, H-3 & H-4: eliminates O(N^2) ReDoS, redacts underscore-preceded secrets/headers, handles >16-zero \\u{...}, and fails closed on >6-pass deep encoding", () => {
    // H-2 & R2-M1: Linear O(N) timing regression tests (<100ms) on pathological repeated prefixes,
    // including repeated adjacent scheme keywords followed by real credentials.
    for (const adversarial of [
      "HMAC-SHA256+".repeat(5_000),
      "Bearer+".repeat(5_000),
      "Bearer ".repeat(5_000),
      "pk_test_".repeat(5_000),
    ]) {
      const t0 = performance.now();
      redactPaymosSecrets(adversarial);
      const elapsed = performance.now() - t0;
      assert.ok(elapsed < 100, `Expected <100ms linear redaction, took ${elapsed.toFixed(1)}ms`);
    }

    const r2TimingInput = `${"HMAC-SHA256+".repeat(5_000)}HMAC-SHA256 pk_test_key:sig123`;
    const r2Start = performance.now();
    const r2Out = redactPaymosSecrets(r2TimingInput);
    const r2Elapsed = performance.now() - r2Start;
    assert.ok(r2Elapsed < 100, `Expected <100ms for repeated HMAC-SHA256+ + cred, took ${r2Elapsed.toFixed(1)}ms`);
    assert.ok(!r2Out.includes("sig123"));
    assert.ok(r2Out.includes(REDACTED));

    const r2Cases = [
      ["HMAC-SHA256 HMAC-SHA256 pk_test_key:sig123", "sig123"],
      ["Bearer Bearer jwt.payload.sig", "jwt.payload.sig"],
      ["Basic Basic dXNlcjpwYXNz", "dXNlcjpwYXNz"],
      ["Bearer+Bearer jwt_plus_tail", "jwt_plus_tail"],
      ["Basic+Basic dXNlcjpwYXNzOTk5", "dXNlcjpwYXNzOTk5"],
      [`${"Bearer ".repeat(5_000)}jwt_tail_secret`, "jwt_tail_secret"],
    ];
    for (const [sample, forbidden] of r2Cases) {
      const redacted = redactPaymosSecrets(sample);
      assert.ok(!redacted.includes(forbidden), `Failed R2-M1 redaction for ${sample.slice(0, 60)} -> ${redacted.slice(-80)}`);
      assert.ok(redacted.includes(REDACTED));
    }
    assert.equal(
      redactPaymosSecrets('Basic Basic realm="Paymos"'),
      'Basic Basic realm="Paymos"',
    );

    // H-3: Underscore-preceded secrets, auth headers, and webhook signatures MUST be redacted,
    // while normal identifiers like `task_test_123` remain untouched.
    const sigHex = "8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b";
    const underscoreCases = [
      ["inv_" + ["sk", "test", "secret9"].join("_"), "secret9"],
      ["prefix_" + ["pk", "live", "abc999"].join("_"), "abc999"],
      ["secret_leak_" + ["whsec", "tok999"].join("_"), "tok999"],
      ["ord_" + ["wgt", "token999"].join("_"), "token999"],
      [`sig_v1=${sigHex}`, sigHex],
      ["hdr_HMAC-SHA256 " + ["pk", "live", "k1"].join("_") + ":sigABC123", "sigABC123"],
      ["auth_Bearer tok_under_999", "tok_under_999"],
      ["auth_Basic dXNlcjpwYXNzOTk5", "dXNlcjpwYXNzOTk5"],
      ["hdr_t=1700000000,v1=underSig111", "underSig111"],
    ];
    for (const [sample, forbidden] of underscoreCases) {
      const redacted = redactPaymosSecrets(sample);
      assert.ok(!redacted.includes(forbidden), `Failed H-3 redaction for ${sample} -> ${redacted}`);
      assert.ok(redacted.includes(REDACTED), `Expected [REDACTED] for ${sample}`);
    }
    assert.equal(redactPaymosSecrets("task_test_123"), "task_test_123");

    // H-4: Arbitrary leading-zero \u{000...HEX} (>16 hex digits) and >6-pass deep percent encoding.
    const pad17 = "\\u{00000000000000073}k_live_pad17sec";
    const redactedPad17 = redactPaymosSecrets(pad17);
    assert.ok(!redactedPad17.includes("pad17sec"), `Failed H-4 >16-zero \\u{...}: ${redactedPad17}`);
    assert.ok(redactedPad17.includes(REDACTED));

    const sevenPass = "%25252525252573k_live_sevenpass";
    const redactedSeven = redactPaymosSecrets(sevenPass);
    assert.equal(redactedSeven, REDACTED);
    assert.ok(!redactedSeven.includes("sevenpass"));
  });

  it("performs surrogate-safe truncation, preserves [REDACTED], runs in O(N), and builds RFC 9457 ProblemDetails", () => {
    const dynSecret = ["sk", "live", "topsecret999"].join("_");
    const truncated = redactAndTruncate(`abcde ${dynSecret} tail`, 14);
    assert.ok(truncated.length <= 14);
    assert.ok(!truncated.includes("[REDAC"));

    assert.equal(redactAndTruncate("hello world", 0), "");
    assert.equal(redactAndTruncate("hello world", 1), ".");
    assert.equal(redactAndTruncate("hello world", 2), "..");
    assert.equal(redactAndTruncate("hello world", 3), "...");

    const emojiStr = "hello 😀😀😀😀 world";
    for (let len = 1; len <= emojiStr.length; len += 1) {
      const out = redactAndTruncate(emojiStr, len);
      assert.equal(out.isWellFormed(), true, `Split surrogate pair at maxLength=${len}`);
      assert.ok(out.length <= len);
    }

    const bigInput = `${"HMAC-SHA256 ".repeat(4_000)}${["pk", "live", "a".repeat(20_000)].join("_")}`;
    const start = performance.now();
    const out = redactPaymosSecrets(bigInput);
    const elapsedMs = performance.now() - start;
    assert.ok(out.includes(REDACTED));
    assert.ok(elapsedMs < 500, `Expected linear O(N) redaction (<500ms), took ${elapsedMs}ms`);

    const problem = createProblemDetails({
      status: 400,
      code: "validation_failed",
      title: "Bad Request",
      detail: `Failed for ${dynSecret}`,
      errors: [{ code: "field_required", field: "currency", message: "Required." }],
    });
    assert.ok(problem instanceof PaymosProblemDetails);
    assert.equal(problem.type, "https://paymos.io/docs/errors/codes#validation_failed");
    assert.ok(!problem.detail.includes(dynSecret));
    assert.ok(formatProblemSummary(problem).includes("currency: field_required"));

    const resp = problem.toResponse();
    assert.equal(resp.status, 400);
    assert.equal(resp.headers.get("content-type"), PROBLEM_JSON_HEADERS["Content-Type"]);
    assert.equal(resp.headers.get("x-content-type-options"), "nosniff");
    assert.equal(resp.headers.get("cache-control"), "no-store");

    const untrusted = parseProblemDetails(
      JSON.stringify({
        type: "https://evil.example/docs#x",
        title: "Forbidden",
        status: 403,
        detail: "Denied.",
        code: "forbidden",
      }),
    );
    assert.equal(untrusted?.type, "about:blank");
  });
});

describe("Webhook Security: RFC 9110 Header Names, Dual-Secret Rotation, Replay, and 1 MiB Cap", () => {
  it("validates RFC 9110 header names, rejects legacy aliases & duplicates, and supports secret rotation", () => {
    assert.equal(isValidHttpHeaderName("X-Webhook-Signature"), true);
    assert.equal(isValidHttpHeaderName("bad header"), false);
    assert.equal(isValidHttpHeaderName("X-Test:Injected"), false);
    assert.equal(isValidHttpHeaderName("X-Test\r\nEvil"), false);
    assert.equal(isValidHttpHeaderName(""), false);

    const oldSec = ["whsec", "old", "123"].join("_");
    const newSec = ["whsec", "new!@#~$%"].join("_");
    const rawBody = JSON.stringify({
      event_id: "evt_rot_1",
      event_type: "invoice.paid",
      version: 1,
      occurred_at: 1700000000,
      data: { invoice_id: "inv_rot_1" },
    });
    const header = buildPaymosWebhookSignatureHeader({
      secret: oldSec,
      timestamp: 1700000000,
      rawBody,
    });

    // Rotated secret verifies cleanly.
    const verified = verifyPaymosWebhookSignature({
      secret: newSec,
      previousSecret: oldSec,
      signatureHeader: header,
      rawBody,
      nowSeconds: 1700000050,
      toleranceSeconds: 300,
    });
    assert.equal(verified.valid, true);
    if (verified.valid) {
      assert.equal(verified.matchedSecretIndex, 1);
      assert.equal(verified.skewSeconds, 50);
    }

    // Invalid RFC 9110 header name in headers object fails closed.
    const invalidNameRes = extractWebhookSignatureHeader({
      "X-Webhook-Signature": header,
      "Bad Header Name": "1",
    });
    assert.equal(invalidNameRes.ok, false);
    if (!invalidNameRes.ok) assert.equal(invalidNameRes.reason, "invalid_header_name");

    // Legacy non-canonical header rejected even alongside X-Webhook-Signature.
    const legacyHeaderName = ["X", "Paymos", "Signature"].join("-");
    const legacyRes = verifyPaymosWebhookSignature({
      secret: oldSec,
      headers: {
        "X-Webhook-Signature": header,
        [legacyHeaderName]: header,
      },
      rawBody,
      nowSeconds: 1700000000,
    });
    assert.equal(legacyRes.valid, false);
    if (!legacyRes.valid) assert.equal(legacyRes.reason, "forbidden_legacy_header");

    // Duplicate Fetch Headers join rejected.
    const dupHeaders = new Headers();
    dupHeaders.append("X-Webhook-Signature", header);
    dupHeaders.append("X-Webhook-Signature", header);
    const dupRes = extractWebhookSignatureHeader(dupHeaders);
    assert.equal(dupRes.ok, false);
    if (!dupRes.ok) assert.equal(dupRes.reason, "duplicate_header");

    // Replay window boundaries 0..86400s.
    assert.equal(
      verifyPaymosWebhookSignature({
        secret: oldSec,
        signatureHeader: header,
        rawBody,
        nowSeconds: 1700000000,
        toleranceSeconds: 0,
      }).valid,
      true,
    );
    assert.equal(
      verifyPaymosWebhookSignature({
        secret: oldSec,
        signatureHeader: header,
        rawBody,
        nowSeconds: 1700086400,
        toleranceSeconds: 86_400,
      }).valid,
      true,
    );
    const badTol = verifyPaymosWebhookSignature({
      secret: oldSec,
      signatureHeader: header,
      rawBody,
      nowSeconds: 1700000000,
      toleranceSeconds: 86_401,
    });
    assert.equal(badTol.valid, false);
    if (!badTol.valid) assert.equal(badTol.reason, "invalid_tolerance");

    // Strict header grammar & 1 MiB cap.
    const sig = signPaymosWebhookPayload(oldSec, 1700000000, rawBody);
    assert.equal(parsePaymosWebhookSignatureHeader(`t=0,v1=${sig}`), null);
    assert.equal(parsePaymosWebhookSignatureHeader(`t=01700000000,v1=${sig}`), null);
    assert.equal(parsePaymosWebhookSignatureHeader(`t=1700000000,v1=${sig.toUpperCase()}`), null);

    const tooLarge = verifyPaymosWebhook({
      secret: oldSec,
      signatureHeader: header,
      rawBody: Buffer.alloc(MAX_WEBHOOK_PAYLOAD_BYTES + 1, 0x61),
      nowSeconds: 1700000000,
    });
    assert.equal(tooLarge.ok, false);
    if (!tooLarge.ok) assert.equal(tooLarge.reason, "payload_too_large");
  });
});

describe("Checkout URL Allowlist & Strict 8-Field CreateInvoiceRequest Validation", () => {
  it("enforces Hosted Checkout allowlist and strict invoice validation", () => {
    assert.equal(validateCheckoutUrl("https://checkout.paymos.io/invoice/inv_123").valid, true);
    assert.equal(validateCheckoutUrl("https://pay.paymos.io/i/inv_123").valid, true);

    for (const badUrl of [
      "http://checkout.paymos.io/invoice/inv_123",
      "https://checkout.paymos.io:443/invoice/inv_123",
      "https://checkout.paymos.io./invoice/inv_123",
      "https://checkout.paymos.io/i/inv_123",
      "https://pay.paymos.io/invoice/inv_123",
      ["https://paymos", "io/i/inv_123"].join("."),
      "https://checkout.paymos.io/invoice/inv_123?foo=bar",
      "https://checkout.paymos.io/invoice/inv_123#frag",
      "https://checkout.paymos.io/invoice/inv%2F123",
      "https://evil.example/invoice/inv_123",
    ]) {
      assert.equal(validateCheckoutUrl(badUrl).valid, false, `Expected rejection for ${badUrl}`);
    }

    // Valid XAUT 6dp crypto invoice with pinned network.
    const xautReq = validateCreateInvoiceRequest({
      project_id: "prj_alpha",
      amount: "0.012345",
      currency: "XAUT",
      external_order_id: "ord_xaut_1",
      network: "ERC20",
      customer_fee_percent: 50,
      client_id: "usr_1",
      products: [{ title: "Gold bar", description: null, quantity: 1, unit_amount: "0.012345" }],
    });
    assert.equal(xautReq.currency, "XAUT");
    assert.equal(xautReq.network, "ERC20");
    assert.equal(Object.prototype.hasOwnProperty.call(xautReq.products?.[0], "description"), false);

    // Rejects unknown fields (description, callback_url), wgt_*, non-prj_*, fiat+network, excess decimals.
    for (const badReq of [
      { project_id: "prj_1", amount: "10.00", currency: "USD", external_order_id: "o1", description: "nope" },
      { project_id: "prj_1", amount: "10.00", currency: "USD", external_order_id: "o1", callback_url: "https://a.test" },
      { project_id: "bad_1", amount: "10.00", currency: "USD", external_order_id: "o1" },
      { project_id: "prj_1", amount: "10.00", currency: "USD", external_order_id: "wgt_123" },
      { project_id: "prj_1", amount: "10.00", currency: "USD", external_order_id: "o1", network: "TRC20" },
      { project_id: "prj_1", amount: "10.50", currency: "JPY", external_order_id: "o1" },
      { project_id: "prj_1", amount: "10.123", currency: "USDT", external_order_id: "o1" },
      { project_id: "prj_1", amount: "10.00", currency: "USD", external_order_id: "o1", customer_fee_percent: 101 },
    ]) {
      assert.throws(() => validateCreateInvoiceRequest(badReq), PaymosValidationError);
    }

    assert.equal(validateCancelInvoiceRequest({ reason: "Customer cancelled" }).reason, "Customer cancelled");
    assert.throws(() => validateCancelInvoiceRequest({ reason: "" }), PaymosValidationError);
    assert.throws(() => validateCancelInvoiceRequest({ reason: "x".repeat(501) }), PaymosValidationError);
    assert.throws(
      () => validateCancelInvoiceRequest({ reason: "ok", extra: true }),
      PaymosValidationError,
    );
  });
});

describe("PaymosApiClient Loopback Transport: Unsigned /v1/time, Redirect Refusal, Slowloris Stall & Retries", () => {
  it("handles unsigned /v1/time, redirect refusal, Slowloris stream timeout (Node 22 ref'd keepAlive), and retries over real loopback HTTP", async () => {
    let timeHeaders = {};
    let retryAttempts = 0;
    const sockets = new Set();

    const server = http.createServer((req, res) => {
      if (req.url === "/v1/time") {
        timeHeaders = req.headers;
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ server_time: 1700000000 }));
        return;
      }
      if (req.url === "/v1/invoices/inv_redirect") {
        res.writeHead(302, { Location: "https://evil.example/steal" });
        res.end();
        return;
      }
      if (req.url === "/v1/invoices/inv_stall") {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.write('{"invoice_id":"inv_stall"');
        // Intentionally stall without ending to exercise monotonic deadline + reader.cancel().
        return;
      }
      if (req.url === "/v1/invoices/inv_retry") {
        retryAttempts += 1;
        if (retryAttempts === 1) {
          res.writeHead(503, PROBLEM_JSON_HEADERS);
          res.end(
            JSON.stringify({
              type: "about:blank",
              title: "Service Unavailable",
              status: 503,
              detail: "Retry soon.",
              code: "unavailable",
            }),
          );
          return;
        }
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(
          JSON.stringify({
            invoice_id: "inv_retry",
            project_id: "prj_1",
            status: "awaiting_client",
            is_final: false,
            is_test: true,
            payment_url: "https://checkout.paymos.io/invoice/inv_retry",
            order: { external_id: "ord_1", amount: "10.00", currency: "USD" },
            created_at: 1700000000,
            updated_at: 1700000000,
          }),
        );
        return;
      }
      res.writeHead(404, PROBLEM_JSON_HEADERS);
      res.end(JSON.stringify({ type: "about:blank", title: "Not Found", status: 404, detail: "Missing.", code: "not_found" }));
    });
    server.on("connection", (sock) => {
      sockets.add(sock);
      sock.on("close", () => sockets.delete(sock));
    });

    await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
    const addr = server.address();
    assert.ok(addr && typeof addr === "object");

    const client = new PaymosApiClient({
      apiKey: "pk_test_key",
      apiSecret: "sk_test_secret",
      baseUrl: `http://127.0.0.1:${addr.port}`,
      allowLoopbackHttp: true,
      timeoutMs: 250,
      baseDelayMs: 10,
      maxRetries: 2,
      clock: () => 1700000000_000,
    });

    try {
      // 1. Unsigned GET /v1/time
      const time = await client.getTime();
      assert.equal(time.server_time, 1700000000);
      assert.equal(timeHeaders["authorization"], undefined);
      assert.equal(timeHeaders["x-request-timestamp"], undefined);
      assert.match(timeHeaders["user-agent"], /^paymos-better-auth\/\d+\.\d+\.\d+$/);

      // 2. Redirect refusal (302)
      await assert.rejects(
        () => client.invoices.get("inv_redirect"),
        (err) => err instanceof PaymosTransportError && err.code === "redirect_refused",
      );

      // 3. Real loopback Slowloris stalled-body timeout (keepAlive ref'd for Node 22)
      const keepAlive = setTimeout(() => {}, 5_000);
      try {
        await assert.rejects(
          () => client.request({ method: "GET", path: "/v1/invoices/inv_stall", maxRetries: 0, timeoutMs: 150 }),
          (err) => err instanceof PaymosTransportError && err.code === "timeout",
        );
      } finally {
        clearTimeout(keepAlive);
      }

      // 4. Deterministic ReadableStream stall verifying reader.cancel() is invoked
      let streamCancelled = false;
      const keepAlive2 = setTimeout(() => {}, 5_000);
      const mockStreamClient = new PaymosApiClient({
        apiKey: "pk_test_key",
        apiSecret: "sk_test_secret",
        timeoutMs: 120,
        maxRetries: 0,
        fetch: async () =>
          new Response(
            new ReadableStream({
              start(controller) {
                controller.enqueue(new TextEncoder().encode('{"invoice_id":'));
              },
              cancel() {
                streamCancelled = true;
              },
            }),
            { status: 200, headers: { "Content-Type": "application/json" } },
          ),
      });
      try {
        await assert.rejects(
          () => mockStreamClient.invoices.get("inv_1"),
          (err) => err instanceof PaymosTransportError && err.code === "timeout",
        );
      } finally {
        clearTimeout(keepAlive2);
      }
      assert.equal(streamCancelled, true);

      // 5. GET retries 503 and succeeds on attempt 2
      const invoice = await client.invoices.get("inv_retry");
      assert.equal(invoice.invoice_id, "inv_retry");
      assert.equal(retryAttempts, 2);

      // 6. 404 maps to PaymosApiError with RFC 9457 ProblemDetails
      await assert.rejects(
        () => client.invoices.get("inv_missing"),
        (err) => err instanceof PaymosApiError && err.status === 404 && err.problem?.code === "not_found",
      );

      // 7. POST retries 429 honoring Retry-After, but NEVER retries POST on 503; refund & withdrawal guards enforce contract rules
      let post429Calls = 0;
      let post503Calls = 0;
      const retryPolicyClient = new PaymosApiClient({
        apiKey: "pk_test_key",
        apiSecret: "sk_test_secret",
        baseDelayMs: 5,
        maxRetries: 2,
        fetch: async (url) => {
          if (String(url).endsWith("/v1/invoices")) {
            post429Calls += 1;
            if (post429Calls === 1) {
              return new Response(
                JSON.stringify({ type: "about:blank", title: "Too Many Requests", status: 429, detail: "Slow down.", code: "rate_limit" }),
                { status: 429, headers: { ...PROBLEM_JSON_HEADERS, "Retry-After": "0" } },
              );
            }
            return new Response(
              JSON.stringify({
                invoice_id: "inv_429_ok",
                project_id: "prj_1",
                status: "awaiting_client",
                is_final: false,
                is_test: true,
                payment_url: "https://pay.paymos.io/i/inv_429_ok",
                order: { external_id: "ord_429", amount: "10.00", currency: "USD" },
                created_at: 1700000000,
                updated_at: 1700000000,
              }),
              { status: 201, headers: { "Content-Type": "application/json" } },
            );
          }
          post503Calls += 1;
          return new Response(
            JSON.stringify({ type: "about:blank", title: "Service Unavailable", status: 503, detail: "Down.", code: "unavailable" }),
            { status: 503, headers: PROBLEM_JSON_HEADERS },
          );
        },
      });

      const createdAfter429 = await retryPolicyClient.invoices.create({
        project_id: "prj_1",
        amount: "10.00",
        currency: "USD",
        external_order_id: "ord_429",
      });
      assert.equal(createdAfter429.invoice_id, "inv_429_ok");
      assert.equal(post429Calls, 2);

      await assert.rejects(
        () => retryPolicyClient.invoices.cancel("inv_1", "Do not retry POST 503"),
        (err) => err instanceof PaymosApiError && err.status === 503,
      );
      assert.equal(post503Calls, 1);

      // Refund forbids client-supplied financial overrides.
      await assert.rejects(
        () =>
          retryPolicyClient.refunds.create({
            invoice_id: "inv_1",
            mode: "full",
            external_order_id: "ref_1",
            amount: "5.00",
          }),
        PaymosValidationError,
      );

      // M-3: paymentChannels.create enforces plain non-array object, safe keys, and strict 2-field allowlist.
      await assert.rejects(
        () =>
          retryPolicyClient.paymentChannels.create({
            project_id: "prj_1",
            external_id: "ch_1",
            network: "TRC20",
          }),
        (err) => err instanceof PaymosValidationError && err.code === "unknown_field",
      );
      await assert.rejects(
        () => retryPolicyClient.paymentChannels.create(["prj_1", "ch_1"]),
        PaymosValidationError,
      );

      // M-4: withdrawals.create enforces 5-field allowlist, withdrawal network allowlist, and crypto asset allowlist.
      let capturedWithdrawalBody = null;
      const payoutClient = new PaymosApiClient({
        apiKey: "rk_test_key",
        apiSecret: "sk_test_secret",
        fetch: async (_url, init) => {
          capturedWithdrawalBody = JSON.parse(String(init?.body ?? "{}"));
          return new Response(
            JSON.stringify({
              withdrawal_id: "wdr_ok_1",
              status: "created",
              is_test: true,
              network: "TRC20",
              currency: "USDT",
              amount: "10.123456",
              destination_address: "T9yD14Nj9j7xAB4dbGeiX9h8unkKHxuWwb",
              created_at: 1700000000,
            }),
            { status: 201, headers: { "Content-Type": "application/json" } },
          );
        },
      });
      const okWithdrawal = await payoutClient.withdrawals.create({
        destination_address: "T9yD14Nj9j7xAB4dbGeiX9h8unkKHxuWwb",
        network: "TRC20",
        currency: "USDT",
        amount: "10.123456",
        external_order_id: "wdr_ord_1",
      });
      assert.equal(okWithdrawal.withdrawal_id, "wdr_ok_1");
      assert.equal(capturedWithdrawalBody?.amount, "10.123456");

      for (const badWithdrawal of [
        {
          destination_address: "dest_123",
          network: "NEAR",
          currency: "USDT",
          amount: "10.00",
          external_order_id: "wdr_near",
        },
        {
          destination_address: "dest_123",
          network: "SUI",
          currency: "USDT",
          amount: "10.00",
          external_order_id: "wdr_sui",
        },
        {
          destination_address: "dest_123",
          network: "TRON",
          currency: "USDT",
          amount: "10.00",
          external_order_id: "wdr_tron",
        },
        {
          destination_address: "dest_123",
          network: "TRC20",
          currency: "USD",
          amount: "10.00",
          external_order_id: "wdr_usd",
        },
        {
          destination_address: "dest_123",
          network: "TRC20",
          currency: "BTC",
          amount: "10.00",
          external_order_id: "wdr_btc",
        },
        {
          destination_address: "dest_123",
          network: "TRC20",
          currency: "USDT",
          amount: "10.00",
          external_order_id: "wdr_extra",
          memo: "unexpected",
        },
      ]) {
        await assert.rejects(
          () => payoutClient.withdrawals.create(badWithdrawal),
          PaymosValidationError,
        );
      }

      // L-3: Unconditional HTTP method validation & unsigned calls restricted strictly to GET /v1/time.
      await assert.rejects(
        () => payoutClient.request({ method: "GET\r\nEvil", path: "/v1/time", authenticated: false }),
        PaymosValidationError,
      );
      await assert.rejects(
        () => payoutClient.request({ method: "POST", path: "/v1/time", authenticated: false }),
        PaymosValidationError,
      );

      // R10-A5-02: paymos() rejects mixed whsec_live_/whsec_test_ secrets even without apiClient
      assert.throws(
        () =>
          paymos({
            webhookSecret: [["whsec", "live", "a"].join("_"), ["whsec", "test", "b"].join("_")],
          }),
        PaymosConfigurationError,
      );
      assert.throws(
        () =>
          paymos({
            webhookSecret: ["whsec", "live", "a"].join("_"),
            previousWebhookSecret: ["whsec", "test", "b"].join("_"),
          }),
        PaymosConfigurationError,
      );
    } finally {
      for (const sock of sockets) sock.destroy();
      await new Promise((resolve) => server.close(resolve));
    }
  });
});
