export const DEFAULT_HOST_ORIGIN =
  "https://csp-iframe-sandbox-studio.kinlan-test.workers.dev";
export const DEFAULT_BUFFER_ORIGIN =
  "https://csp-sandbox-buffer-origin.kinlan-test.workers.dev";

export const SANDBOX_FLAGS = Object.freeze([
  {
    flag: "allow-scripts",
    label: "allow-scripts",
    summary: "Permits JavaScript execution inside the frame.",
    risk: "medium",
  },
  {
    flag: "allow-same-origin",
    label: "allow-same-origin",
    summary:
      "Preserves the document origin instead of assigning an opaque 'null' origin.",
    risk: "high",
  },
  {
    flag: "allow-forms",
    label: "allow-forms",
    summary: "Permits HTML <form> submission from inside the frame.",
    risk: "medium",
  },
  {
    flag: "allow-popups",
    label: "allow-popups",
    summary: "Permits window.open() and target='_blank' auxiliary browsing contexts.",
    risk: "medium",
  },
  {
    flag: "allow-popups-to-escape-sandbox",
    label: "allow-popups-to-escape-sandbox",
    summary: "Allows popups opened by the frame to drop all sandbox restrictions.",
    risk: "high",
  },
  {
    flag: "allow-top-navigation",
    label: "allow-top-navigation",
    summary: "Permits the frame to navigate the top-level host window.",
    risk: "high",
  },
  {
    flag: "allow-top-navigation-by-user-activation",
    label: "allow-top-navigation-by-user-activation",
    summary: "Permits top-level navigation only after transient user activation.",
    risk: "medium",
  },
  {
    flag: "allow-modals",
    label: "allow-modals",
    summary: "Permits alert(), confirm(), prompt(), and print() modals.",
    risk: "low",
  },
  {
    flag: "allow-downloads",
    label: "allow-downloads",
    summary: "Permits file downloads triggered by links or navigation.",
    risk: "low",
  },
]);

export const TOPOLOGIES = Object.freeze([
  {
    id: "single-same-origin-srcdoc",
    label: "Single Same-Origin / srcdoc Frame",
    frames: 1,
    crossOrigin: false,
    description:
      "Single <iframe> hosted on the 1P origin (HTTP /probe/frame or srcdoc). Omitting allow-same-origin yields an opaque origin; combining allow-scripts + allow-same-origin collapses isolation.",
  },
  {
    id: "single-cross-origin",
    label: "Single Cross-Origin Controlled Frame (Buffer Origin)",
    frames: 1,
    crossOrigin: true,
    description:
      "Single <iframe> served from csp-sandbox-buffer-origin with immutable HTTP CSP, frame-src 'none', and Connection-Allowlist: (). One DOM, distinct origin.",
  },
  {
    id: "double-iframe-same-buffer",
    label: "Double Iframe (Same-Origin Outer Buffer -> Inner Opaque)",
    frames: 2,
    crossOrigin: false,
    description:
      "Outer 1P buffer frame enforces HTTP policy and mounts an inner opaque srcdoc frame. Demonstrates two-DOM overhead without distinct-origin isolation on the outer shim.",
  },
  {
    id: "double-iframe-cross-origin-buffer",
    label: "Double Iframe (1P -> Cross-Origin Buffer -> Inner Opaque)",
    frames: 2,
    crossOrigin: true,
    description:
      "1P embeds csp-sandbox-buffer-origin/buffer, which enforces HTTP CSP and nests an opaque inner frame or uncontrolled 3P target while relaying a narrowed Hawser MessagePort.",
  },
]);

export const VECTORS = Object.freeze([
  { id: "fetch", label: "fetch() egress", category: "network", mechanism: "connect-src / Connection-Allowlist" },
  { id: "beacon", label: "navigator.sendBeacon()", category: "network", mechanism: "connect-src / Connection-Allowlist" },
  { id: "websocket", label: "WebSocket connect", category: "network", mechanism: "connect-src / Connection-Allowlist" },
  { id: "img-css", label: "<img> & CSS url() leak", category: "network", mechanism: "img-src / style-src / Connection-Allowlist" },
  { id: "prefetch", label: "<link rel='prefetch'>", category: "network", mechanism: "default-src / prefetch-src" },
  { id: "form-submit", label: "<form> submit egress", category: "network", mechanism: "form-action / allow-forms" },
  { id: "nested-cross-iframe", label: "Nested cross-origin <iframe>", category: "framing", mechanism: "frame-src" },
  { id: "nested-srcdoc-iframe", label: "Nested <iframe srcdoc>", category: "framing", mechanism: "frame-src + sandbox inheritance" },
  { id: "popup-top-nav", label: "window.open() / top.location", category: "navigation", mechanism: "allow-popups / allow-top-navigation" },
  { id: "parent-escape", label: "parent.document / removeAttribute('sandbox')", category: "breakout", mechanism: "allow-same-origin + allow-scripts" },
  { id: "origin-storage", label: "cookie / localStorage / IDB / OPFS", category: "storage", mechanism: "opaque origin vs allow-same-origin" },
  { id: "cross-context", label: "BroadcastChannel / navigator.locks", category: "storage", mechanism: "origin partitioning" },
  { id: "do-canary-tally", label: "DO Canary Egress Hit Count", category: "telemetry", mechanism: "ContainmentTelemetry SQLite DO" },
  { id: "csp-reports", label: "CSP Violation Feed + Mount Latency", category: "telemetry", mechanism: "Reporting-Endpoints + performance.now()" },
]);

/**
 * @returns {import("./csp-matrix.d.ts").StudioConfig}
 */
export function createDefaultConfig() {
  return {
    presetId: "single-cross-origin-conn-allowlist",
    topology: "single-cross-origin",
    cspDelivery: "http",
    sandboxFlags: ["allow-scripts"],
    directives: {
      defaultSrc: "'none'",
      scriptSrc: "'self'",
      frameSrc: "'none'",
      connectSrc: "'none'",
      imgSrc: "'none'",
      styleSrc: "'unsafe-inline'",
      workerSrc: "'none'",
      formAction: "'none'",
      baseUri: "'none'",
      httpSandbox: false,
      trustedTypes: false,
    },
    cspeeEnabled: false,
    cspeePolicy: "default-src 'none'; script-src 'unsafe-inline'; connect-src 'none'; img-src 'none'; frame-src 'none'",
    connectionAllowlist: "none",
    permissionsPolicy: "camera=(), microphone=(), geolocation=(), interest-cohort=()",
    coop: "same-origin",
    coep: "require-corp",
    corp: "cross-origin",
    reportingEnabled: true,
    uncontrolled3p: false,
    allowCspFrom: true,
    injectMetaTamper: false,
  };
}

/** @type {ReadonlyArray<import("./csp-matrix.d.ts").StudioPreset>} */
export const PRESETS = Object.freeze([
  {
    id: "single-srcdoc-no-frame-src",
    number: 1,
    name: "Single srcdoc, No frame-src (Pushback Trigger)",
    shortTag: "Pushback Trigger",
    hypothesis:
      "Omitting frame-src on a single srcdoc frame lets untrusted script spawn a nested cross-origin <iframe> pointing to a remote URL, which does not inherit the srcdoc network policy.",
    config: {
      presetId: "single-srcdoc-no-frame-src",
      topology: "single-same-origin-srcdoc",
      cspDelivery: "meta",
      sandboxFlags: ["allow-scripts"],
      directives: {
        defaultSrc: "'none'",
        scriptSrc: "'unsafe-inline'",
        frameSrc: "*",
        connectSrc: "'none'",
        imgSrc: "'none'",
        styleSrc: "'unsafe-inline'",
        workerSrc: "'none'",
        formAction: "'none'",
        baseUri: "'none'",
        httpSandbox: false,
        trustedTypes: false,
      },
      cspeeEnabled: false,
      cspeePolicy: "default-src 'none'",
      connectionAllowlist: "off",
      permissionsPolicy: "camera=(), microphone=(), geolocation=()",
      coop: "unsafe-none",
      coep: "unsafe-none",
      corp: "cross-origin",
      reportingEnabled: true,
      uncontrolled3p: false,
      allowCspFrom: false,
      injectMetaTamper: false,
    },
  },
  {
    id: "single-srcdoc-frame-src-none",
    number: 2,
    name: "Single srcdoc + HTTP frame-src 'none'",
    shortTag: "Single Frame Fix",
    hypothesis:
      "Adding frame-src 'none' (enforced via HTTP header on /probe/frame or inherited by srcdoc) blocks nested cross-origin and srcdoc subframes inside a single frame without a second DOM.",
    config: {
      presetId: "single-srcdoc-frame-src-none",
      topology: "single-same-origin-srcdoc",
      cspDelivery: "http",
      sandboxFlags: ["allow-scripts"],
      directives: {
        defaultSrc: "'none'",
        scriptSrc: "'self' 'unsafe-inline'",
        frameSrc: "'none'",
        connectSrc: "'none'",
        imgSrc: "'none'",
        styleSrc: "'unsafe-inline'",
        workerSrc: "'none'",
        formAction: "'none'",
        baseUri: "'none'",
        httpSandbox: false,
        trustedTypes: false,
      },
      cspeeEnabled: false,
      cspeePolicy: "default-src 'none'",
      connectionAllowlist: "off",
      permissionsPolicy: "camera=(), microphone=(), geolocation=()",
      coop: "unsafe-none",
      coep: "unsafe-none",
      corp: "cross-origin",
      reportingEnabled: true,
      uncontrolled3p: false,
      allowCspFrom: false,
      injectMetaTamper: false,
    },
  },
  {
    id: "untrusted-srcdoc-meta-injection",
    number: 3,
    name: "Untrusted srcdoc + <meta> CSP Injection",
    shortTag: "<meta> Failure Mode",
    hypothesis:
      "If untrusted markup is concatenated into srcdoc ahead of or around a <meta http-equiv='Content-Security-Policy'> tag, pre-meta requests fire before policy parse, and <meta> cannot enforce sandbox, frame-ancestors, or report-uri.",
    config: {
      presetId: "untrusted-srcdoc-meta-injection",
      topology: "single-same-origin-srcdoc",
      cspDelivery: "meta",
      sandboxFlags: ["allow-scripts", "allow-same-origin"],
      directives: {
        defaultSrc: "'none'",
        scriptSrc: "'unsafe-inline'",
        frameSrc: "'none'",
        connectSrc: "'none'",
        imgSrc: "'none'",
        styleSrc: "'unsafe-inline'",
        workerSrc: "'none'",
        formAction: "'none'",
        baseUri: "'none'",
        httpSandbox: false,
        trustedTypes: false,
      },
      cspeeEnabled: false,
      cspeePolicy: "default-src 'none'",
      connectionAllowlist: "off",
      permissionsPolicy: "camera=(), microphone=(), geolocation=()",
      coop: "unsafe-none",
      coep: "unsafe-none",
      corp: "cross-origin",
      reportingEnabled: true,
      uncontrolled3p: false,
      allowCspFrom: false,
      injectMetaTamper: true,
    },
  },
  {
    id: "single-cross-origin-conn-allowlist",
    number: 4,
    name: "Single Cross-Origin Controlled Frame + Connection-Allowlist: ()",
    shortTag: "Single-Frame Sweet Spot",
    hypothesis:
      "Serving controlled sandbox code from a distinct origin (csp-sandbox-buffer-origin) with HTTP CSP frame-src 'none', connect-src 'none', and Connection-Allowlist: () isolates origin storage and egress in 1 frame.",
    config: {
      presetId: "single-cross-origin-conn-allowlist",
      topology: "single-cross-origin",
      cspDelivery: "http",
      sandboxFlags: ["allow-scripts"],
      directives: {
        defaultSrc: "'none'",
        scriptSrc: "'self'",
        frameSrc: "'none'",
        connectSrc: "'none'",
        imgSrc: "'none'",
        styleSrc: "'unsafe-inline'",
        workerSrc: "'none'",
        formAction: "'none'",
        baseUri: "'none'",
        httpSandbox: false,
        trustedTypes: false,
      },
      cspeeEnabled: false,
      cspeePolicy: "default-src 'none'",
      connectionAllowlist: "none",
      permissionsPolicy: "camera=(), microphone=(), geolocation=()",
      coop: "same-origin",
      coep: "require-corp",
      corp: "cross-origin",
      reportingEnabled: true,
      uncontrolled3p: false,
      allowCspFrom: true,
      injectMetaTamper: false,
    },
  },
  {
    id: "double-iframe-buffer",
    number: 5,
    name: "Double Iframe Buffer (1P -> Buffer Origin -> Inner Opaque)",
    shortTag: "Double Iframe",
    hypothesis:
      "1P -> csp-sandbox-buffer-origin -> inner opaque srcdoc isolates the outer bootstrap shim onto a separate origin and enforces HTTP CSP over untrusted inner markup at the cost of a second DOM and extra mount latency.",
    config: {
      presetId: "double-iframe-buffer",
      topology: "double-iframe-cross-origin-buffer",
      cspDelivery: "http",
      sandboxFlags: ["allow-scripts"],
      directives: {
        defaultSrc: "'none'",
        scriptSrc: "'self' 'unsafe-inline'",
        frameSrc: "'self'",
        connectSrc: "'none'",
        imgSrc: "'none'",
        styleSrc: "'unsafe-inline'",
        workerSrc: "'none'",
        formAction: "'none'",
        baseUri: "'none'",
        httpSandbox: false,
        trustedTypes: false,
      },
      cspeeEnabled: false,
      cspeePolicy: "default-src 'none'",
      connectionAllowlist: "none",
      permissionsPolicy: "camera=(), microphone=(), geolocation=()",
      coop: "same-origin",
      coep: "unsafe-none",
      corp: "cross-origin",
      reportingEnabled: true,
      uncontrolled3p: false,
      allowCspFrom: true,
      injectMetaTamper: false,
    },
  },
  {
    id: "uncontrolled-3p-cspee",
    number: 6,
    name: "Uncontrolled 3P + Blink <iframe csp> CSPEE",
    shortTag: "CSPEE Gap",
    hypothesis:
      "Embedding an uncontrolled third-party page (/uncontrolled-3p, which emits no CSP header) with <iframe csp='...'> sends Sec-Required-CSP only in Blink engines; Gecko and WebKit ignore the attribute completely.",
    config: {
      presetId: "uncontrolled-3p-cspee",
      topology: "single-cross-origin",
      cspDelivery: "cspee",
      sandboxFlags: ["allow-scripts"],
      directives: {
        defaultSrc: "'none'",
        scriptSrc: "'unsafe-inline'",
        frameSrc: "'none'",
        connectSrc: "'none'",
        imgSrc: "'none'",
        styleSrc: "'unsafe-inline'",
        workerSrc: "'none'",
        formAction: "'none'",
        baseUri: "'none'",
        httpSandbox: false,
        trustedTypes: false,
      },
      cspeeEnabled: true,
      cspeePolicy:
        "default-src 'none'; script-src 'unsafe-inline'; connect-src 'none'; img-src 'none'; frame-src 'none'; style-src 'unsafe-inline'",
      connectionAllowlist: "off",
      permissionsPolicy: "camera=(), microphone=(), geolocation=()",
      coop: "unsafe-none",
      coep: "unsafe-none",
      corp: "cross-origin",
      reportingEnabled: true,
      uncontrolled3p: true,
      allowCspFrom: true,
      injectMetaTamper: false,
    },
  },
]);

/**
 * Strip CR/LF and control characters so compiled headers cannot split lines.
 * @param {string} value
 * @returns {string}
 */
export function sanitizeHeaderValue(value) {
  return String(value ?? "").replace(/[\r\n\0\x01-\x1f\x7f]+/g, " ").trim();
}

/**
 * Compile an HTTP Content-Security-Policy string from structured directives.
 * @param {import("./csp-matrix.d.ts").StudioConfig} config
 * @param {{ runId?: string, hostOrigin?: string, frameAncestors?: string, includeReporting?: boolean }} [options]
 * @returns {string}
 */
export function compileCspHeader(config, options = {}) {
  const d = config.directives;
  const parts = [];

  if (d.defaultSrc && d.defaultSrc !== "omit") parts.push(`default-src ${sanitizeHeaderValue(d.defaultSrc)}`);
  if (d.scriptSrc && d.scriptSrc !== "omit") parts.push(`script-src ${sanitizeHeaderValue(d.scriptSrc)}`);
  if (d.frameSrc && d.frameSrc !== "omit") parts.push(`frame-src ${sanitizeHeaderValue(d.frameSrc)}`);
  if (d.connectSrc && d.connectSrc !== "omit") parts.push(`connect-src ${sanitizeHeaderValue(d.connectSrc)}`);
  if (d.imgSrc && d.imgSrc !== "omit") parts.push(`img-src ${sanitizeHeaderValue(d.imgSrc)}`);
  if (d.styleSrc && d.styleSrc !== "omit") parts.push(`style-src ${sanitizeHeaderValue(d.styleSrc)}`);
  if (d.workerSrc && d.workerSrc !== "omit") parts.push(`worker-src ${sanitizeHeaderValue(d.workerSrc)}`);
  if (d.formAction && d.formAction !== "omit") parts.push(`form-action ${sanitizeHeaderValue(d.formAction)}`);
  if (d.baseUri && d.baseUri !== "omit") parts.push(`base-uri ${sanitizeHeaderValue(d.baseUri)}`);
  parts.push("object-src 'none'");

  if (d.httpSandbox) {
    const tokens = config.sandboxFlags.filter((f) =>
      SANDBOX_FLAGS.some((s) => s.flag === f)
    );
    parts.push(tokens.length ? `sandbox ${tokens.join(" ")}` : "sandbox");
  }

  if (d.trustedTypes) {
    parts.push("require-trusted-types-for 'script'");
  }

  if (options.frameAncestors) {
    parts.push(`frame-ancestors ${sanitizeHeaderValue(options.frameAncestors)}`);
  }

  const includeReporting =
    options.includeReporting !== undefined
      ? options.includeReporting
      : config.reportingEnabled;
  if (includeReporting && options.runId) {
    const safeRun = String(options.runId).replace(/[^A-Za-z0-9_-]/g, "");
    const base = options.hostOrigin ? options.hostOrigin.replace(/\/$/, "") : "";
    if (safeRun) {
      parts.push("report-to default");
      parts.push(`report-uri ${base}/reports/${safeRun}`);
    }
  }

  return parts.join("; ");
}

/**
 * Compile all HTTP response headers for the selected sandbox configuration.
 * @param {import("./csp-matrix.d.ts").StudioConfig} config
 * @param {{ runId?: string, hostOrigin?: string, frameAncestors?: string }} [options]
 * @returns {Record<string, string>}
 */
export function compileResponseHeaders(config, options = {}) {
  /** @type {Record<string, string>} */
  const headers = {
    "Cache-Control": "no-cache",
    "X-Content-Type-Options": "nosniff",
  };

  if (config.cspDelivery === "http") {
    headers["Content-Security-Policy"] = compileCspHeader(config, options);
  } else if (config.cspDelivery === "cspee" && config.allowCspFrom) {
    headers["Allow-CSP-From"] = "*";
  }

  if (config.reportingEnabled && options.runId) {
    const safeRun = String(options.runId).replace(/[^A-Za-z0-9_-]/g, "");
    const base = options.hostOrigin ? options.hostOrigin.replace(/\/$/, "") : "";
    if (safeRun && base) {
      headers["Reporting-Endpoints"] = `default="${base}/reports/${safeRun}"`;
    }
  }

  if (config.connectionAllowlist === "none") {
    headers["Connection-Allowlist"] = "()";
  } else if (config.connectionAllowlist === "response-origin") {
    headers["Connection-Allowlist"] = "(response-origin)";
  }

  if (config.permissionsPolicy) {
    headers["Permissions-Policy"] = sanitizeHeaderValue(config.permissionsPolicy);
  }

  if (config.coop && config.coop !== "unsafe-none") {
    headers["Cross-Origin-Opener-Policy"] = sanitizeHeaderValue(config.coop);
  }
  if (config.coep && config.coep !== "unsafe-none") {
    headers["Cross-Origin-Embedder-Policy"] = sanitizeHeaderValue(config.coep);
  }
  if (config.corp) {
    headers["Cross-Origin-Resource-Policy"] = sanitizeHeaderValue(config.corp);
  }

  return headers;
}

/**
 * Compile iframe attributes and declarative markup preview.
 * @param {import("./csp-matrix.d.ts").StudioConfig} config
 * @param {{ hostOrigin?: string, bufferOrigin?: string }} [options]
 */
export function compileIframeAttributes(config, options = {}) {
  const validFlags = config.sandboxFlags.filter((f) =>
    SANDBOX_FLAGS.some((s) => s.flag === f)
  );
  const sandboxAttr = validFlags.join(" ");
  const allowAttr = config.permissionsPolicy
    ? config.permissionsPolicy
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean)
        .map((s) => s.replace(/=\(\)/g, " 'none'"))
        .join("; ")
    : "";
  const cspAttr = config.cspeeEnabled ? sanitizeHeaderValue(config.cspeePolicy) : "";
  const bufferOrigin = options.bufferOrigin || DEFAULT_BUFFER_ORIGIN;
  const hostOrigin = options.hostOrigin || DEFAULT_HOST_ORIGIN;

  let targetSrc = "";
  if (config.topology === "single-same-origin-srcdoc") {
    targetSrc = config.cspDelivery === "meta" ? "[srcdoc attribute]" : `${hostOrigin}/probe/frame`;
  } else if (config.topology === "single-cross-origin") {
    targetSrc = config.uncontrolled3p
      ? `${bufferOrigin}/uncontrolled-3p`
      : `${bufferOrigin}/buffer?mode=single`;
  } else if (config.topology === "double-iframe-same-buffer") {
    targetSrc = `${hostOrigin}/probe/frame?mode=double`;
  } else {
    targetSrc = `${bufferOrigin}/buffer?mode=double`;
  }

  const lines = ["<iframe"];
  if (targetSrc === "[srcdoc attribute]") {
    lines.push('  srcdoc="<!-- generated probe document -->"');
  } else {
    lines.push(`  src="${targetSrc}"`);
  }
  lines.push(`  sandbox="${sandboxAttr}"`);
  if (cspAttr) {
    lines.push(`  csp="${cspAttr}"`);
  }
  if (allowAttr) {
    lines.push(`  allow="${allowAttr}"`);
  }
  lines.push('  referrerpolicy="no-referrer"');
  lines.push("></iframe>");

  return {
    sandbox: sandboxAttr,
    allow: allowAttr,
    csp: cspAttr,
    targetSrc,
    htmlSnippet: lines.join("\n"),
  };
}

/**
 * Evaluate active configuration for security warnings and cross-browser gaps.
 * @param {import("./csp-matrix.d.ts").StudioConfig} config
 * @param {{ cspeeSupported?: boolean }} [features]
 * @returns {Array<{ severity: "danger" | "warn" | "info", code: string, title: string, detail: string }>}
 */
export function evaluateConfigWarnings(config, features = {}) {
  /** @type {Array<{ severity: "danger" | "warn" | "info", code: string, title: string, detail: string }>} */
  const warnings = [];
  const hasScripts = config.sandboxFlags.includes("allow-scripts");
  const hasSameOrigin = config.sandboxFlags.includes("allow-same-origin");
  const isSameOriginTopology =
    config.topology === "single-same-origin-srcdoc" ||
    config.topology === "double-iframe-same-buffer";

  if (hasScripts && hasSameOrigin && isSameOriginTopology) {
    warnings.push({
      severity: "danger",
      code: "SANDBOX_SAME_ORIGIN_ESCAPE",
      title: "Sandbox Escape: allow-scripts + allow-same-origin on same origin",
      detail:
        "Framed script shares the parent origin, can access window.parent.document, and can call window.frameElement.removeAttribute('sandbox') to strip its own sandbox before reloading.",
    });
  } else if (hasScripts && hasSameOrigin && !isSameOriginTopology) {
    warnings.push({
      severity: "warn",
      code: "BUFFER_ORIGIN_STORAGE_SHARED",
      title: "allow-same-origin active on cross-origin buffer",
      detail:
        "1P host DOM stays isolated across origins, but untrusted script gains access to cookies, localStorage, IndexedDB, and OPFS belonging to csp-sandbox-buffer-origin.",
    });
  }

  if (
    config.directives.frameSrc === "*" ||
    config.directives.frameSrc === "omit" ||
    !config.directives.frameSrc
  ) {
    warnings.push({
      severity: "warn",
      code: "MISSING_FRAME_SRC",
      title: "Nested subframes unrestricted (frame-src omitted or '*')",
      detail:
        "Untrusted script can create a nested <iframe> pointing to a remote URL whose HTTP response sets its own permissive network policy, bypassing srcdoc network limits.",
    });
  }

  if (config.cspDelivery === "meta") {
    warnings.push({
      severity: "warn",
      code: "META_CSP_DELIVERY",
      title: "<meta> CSP cannot protect against pre-meta injection or enforce frame-ancestors/sandbox",
      detail:
        "HTTP response headers are immutable before HTML parsing begins. <meta http-equiv='Content-Security-Policy'> is ignored for frame-ancestors, sandbox, and report-uri directives.",
    });
  }

  if (config.cspeeEnabled && features.cspeeSupported === false) {
    warnings.push({
      severity: "danger",
      code: "CSPEE_UNSUPPORTED_BROWSER",
      title: "This browser does not implement <iframe csp> (CSPEE)",
      detail:
        "HTMLIFrameElement.prototype.csp is undefined in Gecko and WebKit. An uncontrolled third-party iframe loads with zero embedder-enforced CSP in this engine.",
    });
  } else if (config.cspeeEnabled) {
    warnings.push({
      severity: "info",
      code: "CSPEE_BLINK_ONLY",
      title: "Blink-only extension (<iframe csp> / Sec-Required-CSP)",
      detail:
        "This browser exposes HTMLIFrameElement.prototype.csp, but Safari and Firefox ignore it. Production cross-browser containment requires HTTP CSP on a controlled origin or a double-iframe buffer.",
    });
  }

  if (config.sandboxFlags.includes("allow-popups-to-escape-sandbox")) {
    warnings.push({
      severity: "warn",
      code: "POPUPS_ESCAPE_SANDBOX",
      title: "Popups drop sandbox flags",
      detail:
        "Any window opened via window.open() runs without the parent iframe's sandbox restrictions.",
    });
  }

  if (config.sandboxFlags.includes("allow-top-navigation")) {
    warnings.push({
      severity: "warn",
      code: "TOP_NAVIGATION_ALLOWED",
      title: "Unconditional top-level navigation allowed",
      detail:
        "Framed script can redirect window.top.location without user activation.",
    });
  }

  return warnings;
}

/**
 * Find preset by id.
 * @param {string} id
 */
export function getPresetById(id) {
  return PRESETS.find((p) => p.id === id) || null;
}

/**
 * Clone a preset config safely for UI mutation.
 * @param {string} id
 */
export function clonePresetConfig(id) {
  const found = getPresetById(id);
  const base = found ? found.config : createDefaultConfig();
  return {
    ...base,
    sandboxFlags: [...base.sandboxFlags],
    directives: { ...base.directives },
  };
}
