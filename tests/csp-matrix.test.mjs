import test from "node:test";
import assert from "node:assert/strict";
import {
  PRESETS,
  SANDBOX_FLAGS,
  TOPOLOGIES,
  VECTORS,
  clonePresetConfig,
  compileCspHeader,
  compileIframeAttributes,
  compileResponseHeaders,
  createDefaultConfig,
  evaluateConfigWarnings,
  getPresetById,
  sanitizeHeaderValue,
} from "../public/lib/csp-matrix.js";

test("all 9 HTML sandbox flags, 4 topologies, 6 presets, and 14 vectors are defined", () => {
  assert.equal(SANDBOX_FLAGS.length, 9);
  assert.equal(TOPOLOGIES.length, 4);
  assert.equal(PRESETS.length, 6);
  assert.equal(VECTORS.length, 14);
});

test("sanitizeHeaderValue strips CR/LF and control bytes", () => {
  const dirty = "default-src 'none'\r\nX-Injected: evil\x00";
  const clean = sanitizeHeaderValue(dirty);
  assert.ok(!clean.includes("\r"));
  assert.ok(!clean.includes("\n"));
  assert.ok(!clean.includes("\x00"));
});

test("compileCspHeader emits all configured directives, HTTP sandbox, trusted types, and reporting", () => {
  const cfg = createDefaultConfig();
  cfg.directives.httpSandbox = true;
  cfg.directives.trustedTypes = true;
  const csp = compileCspHeader(cfg, {
    runId: "run_123",
    hostOrigin: "https://csp-iframe-sandbox-studio.kinlan-test.workers.dev",
    frameAncestors: "'self' https://aifoc.us",
  });

  assert.match(csp, /default-src 'none'/);
  assert.match(csp, /frame-src 'none'/);
  assert.match(csp, /connect-src 'none'/);
  assert.match(csp, /sandbox allow-scripts/);
  assert.match(csp, /require-trusted-types-for 'script'/);
  assert.match(csp, /frame-ancestors 'self' https:\/\/aifoc\.us/);
  assert.match(csp, /report-to default/);
  assert.match(csp, /report-uri https:\/\/csp-iframe-sandbox-studio\.kinlan-test\.workers\.dev\/reports\/run_123/);
});

test("compileResponseHeaders emits Connection-Allowlist: () and Reporting-Endpoints", () => {
  const cfg = clonePresetConfig("single-cross-origin-conn-allowlist");
  const headers = compileResponseHeaders(cfg, {
    runId: "abc",
    hostOrigin: "https://csp-iframe-sandbox-studio.kinlan-test.workers.dev",
  });
  assert.equal(headers["Connection-Allowlist"], "()");
  assert.equal(
    headers["Reporting-Endpoints"],
    'default="https://csp-iframe-sandbox-studio.kinlan-test.workers.dev/reports/abc"'
  );
  assert.equal(headers["Cache-Control"], "no-cache");
  assert.equal(headers["X-Content-Type-Options"], "nosniff");
  assert.equal(headers["X-Frame-Options"], undefined);
});

test("Connection-Allowlist supports (response-origin) and off", () => {
  const cfg = createDefaultConfig();
  cfg.connectionAllowlist = "response-origin";
  const h1 = compileResponseHeaders(cfg);
  assert.equal(h1["Connection-Allowlist"], "(response-origin)");

  cfg.connectionAllowlist = "off";
  const h2 = compileResponseHeaders(cfg);
  assert.equal(h2["Connection-Allowlist"], undefined);
});

test("evaluateConfigWarnings flags allow-scripts + allow-same-origin on same-origin topology", () => {
  const cfg = clonePresetConfig("untrusted-srcdoc-meta-injection");
  const warnings = evaluateConfigWarnings(cfg, { cspeeSupported: true });
  const codes = warnings.map((w) => w.code);
  assert.ok(codes.includes("SANDBOX_SAME_ORIGIN_ESCAPE"));
  assert.ok(codes.includes("META_CSP_DELIVERY"));
});

test("evaluateConfigWarnings flags CSPEE unsupported browser on non-Blink engines", () => {
  const cfg = clonePresetConfig("uncontrolled-3p-cspee");
  const warnings = evaluateConfigWarnings(cfg, { cspeeSupported: false });
  assert.ok(warnings.some((w) => w.code === "CSPEE_UNSUPPORTED_BROWSER" && w.severity === "danger"));
});

test("preset invariants match the 6 double-iframe pushback scenarios", () => {
  const p1 = getPresetById("single-srcdoc-no-frame-src");
  const p2 = getPresetById("single-srcdoc-frame-src-none");
  const p3 = getPresetById("untrusted-srcdoc-meta-injection");
  const p4 = getPresetById("single-cross-origin-conn-allowlist");
  const p5 = getPresetById("double-iframe-buffer");
  const p6 = getPresetById("uncontrolled-3p-cspee");

  assert.ok(p1 && p1.config.directives.frameSrc === "*");
  assert.ok(p2 && p2.config.directives.frameSrc === "'none'" && p2.config.cspDelivery === "http");
  assert.ok(p3 && p3.config.cspDelivery === "meta" && p3.config.injectMetaTamper === true);
  assert.ok(p4 && p4.config.topology === "single-cross-origin" && p4.config.connectionAllowlist === "none");
  assert.ok(p5 && p5.config.topology === "double-iframe-cross-origin-buffer");
  assert.ok(p6 && p6.config.cspeeEnabled === true && p6.config.uncontrolled3p === true);

  const attrs = compileIframeAttributes(p6.config);
  assert.ok(attrs.csp.includes("default-src 'none'"));
  assert.ok(attrs.htmlSnippet.includes('csp="'));
});
