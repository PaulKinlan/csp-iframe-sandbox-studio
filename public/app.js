import {
  DEFAULT_BUFFER_ORIGIN,
  PRESETS,
  SANDBOX_FLAGS,
  TOPOLOGIES,
  VECTORS,
  clonePresetConfig,
  compileCspHeader,
  compileIframeAttributes,
  compileResponseHeaders,
  evaluateConfigWarnings,
  getPresetById,
} from "/lib/csp-matrix.js";
import {
  createDemoVault,
  exposeCapability,
  exposeUnfilteredProxy,
} from "/lib/hawser-bridge.js";
import { highlightElement } from "/lib/syntax-highlight.js";

// ---------------------------------------------------------------------------
// Embed mode (?embed=1) & rAF-throttled ResizeObserver height signaling
// ---------------------------------------------------------------------------
const urlParams = new URLSearchParams(window.location.search);
if (urlParams.get("embed") === "1") {
  document.documentElement.dataset.embed = "1";
}

function initEmbedHeightObserver() {
  if (window.parent === window || typeof ResizeObserver === "undefined") return;
  let rafId = 0;
  let lastHeight = 0;
  const postHeight = () => {
    rafId = 0;
    const h = Math.ceil(document.documentElement.scrollHeight);
    if (h !== lastHeight && h > 0) {
      lastHeight = h;
      try {
        window.parent.postMessage({ type: "aifocus:lab-height", height: h }, "*");
      } catch {
        // Ignore if parent frame is unreachable
      }
    }
  };
  const schedule = () => {
    if (!rafId) rafId = window.requestAnimationFrame(postHeight);
  };
  const observer = new ResizeObserver(schedule);
  observer.observe(document.body);
  window.addEventListener("load", schedule);
  schedule();
}

// ---------------------------------------------------------------------------
// DOM Helpers (strictly element creation and textContent only)
// ---------------------------------------------------------------------------
function byId(id) {
  return document.getElementById(id);
}

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined && text !== null) node.textContent = String(text);
  return node;
}

function makeRunId(prefix = "run") {
  const rand = Math.random().toString(36).slice(2, 8);
  return `${prefix}-${Date.now().toString(36)}-${rand}`;
}

function detectBrowserFeatures() {
  const cspeeSupported =
    typeof HTMLIFrameElement !== "undefined" &&
    "csp" in HTMLIFrameElement.prototype;
  const trustedTypesSupported = typeof window.trustedTypes !== "undefined";
  const reportingSupported = typeof window.ReportingObserver !== "undefined";
  const opfsSupported = Boolean(
    navigator.storage && typeof navigator.storage.getDirectory === "function"
  );
  return {
    cspeeSupported,
    trustedTypesSupported,
    reportingSupported,
    opfsSupported,
  };
}

// ---------------------------------------------------------------------------
// Application State
// ---------------------------------------------------------------------------
const features = detectBrowserFeatures();
const state = {
  hostOrigin: window.location.origin,
  bufferOrigin: urlParams.get("bufferOrigin") || DEFAULT_BUFFER_ORIGIN,
  config: clonePresetConfig("single-cross-origin-conn-allowlist"),
  activeRunId: null,
  activeRunStartedAt: 0,
  lastRunTelemetry: null,
  lastRunClientResults: null,
  lastRunMeta: null,
  liveViolations: [],
  // Tab 3 bridge state
  bridgeMounted: false,
  bridgeReady: false,
  bridgeVault: null,
  hawserHandle: null,
  unfilteredHandle: null,
  bridgeFrame: null,
  hawserLogLines: [],
  unfilteredLogLines: [],
  rawLogLines: [],
  // Tab 4 worker state
  workerResults: {},
};

// ---------------------------------------------------------------------------
// Tab Switching
// ---------------------------------------------------------------------------
function switchTab(tabKey) {
  const tabs = document.querySelectorAll('[role="tab"]');
  const panels = document.querySelectorAll('[role="tabpanel"]');
  for (const btn of tabs) {
    const active = btn.getAttribute("data-tab") === tabKey;
    btn.setAttribute("aria-selected", active ? "true" : "false");
  }
  for (const panel of panels) {
    panel.hidden = panel.id !== `panel-${tabKey}`;
  }
  if (tabKey === "hawser" && !state.bridgeMounted) {
    mountBridgeFrame();
  }
}

// ---------------------------------------------------------------------------
// Tab 1: Studio Rendering & Event Binding
// ---------------------------------------------------------------------------
function renderFeatureBadges() {
  const topPill = byId("cspee-feature-pill");
  if (topPill) {
    topPill.textContent = features.cspeeSupported
      ? "CSPEE (<iframe csp>): Supported (Blink)"
      : "CSPEE (<iframe csp>): Absent (Gecko/WebKit)";
    topPill.className = features.cspeeSupported ? "pill pill-ok" : "pill pill-warn";
  }

  const featCsp = byId("feat-cspee");
  if (featCsp) {
    featCsp.textContent = features.cspeeSupported ? "iframe.csp: yes" : "iframe.csp: no";
    featCsp.className = features.cspeeSupported ? "pill pill-ok" : "pill pill-warn";
  }
  const featTt = byId("feat-tt");
  if (featTt) {
    featTt.textContent = features.trustedTypesSupported ? "TrustedTypes: yes" : "TrustedTypes: no";
    featTt.className = features.trustedTypesSupported ? "pill pill-ok" : "pill pill-neutral";
  }
  const featRep = byId("feat-reporting");
  if (featRep) {
    featRep.textContent = features.reportingSupported ? "ReportingObserver: yes" : "ReportingObserver: no";
    featRep.className = features.reportingSupported ? "pill pill-ok" : "pill pill-neutral";
  }
  const featOpfs = byId("feat-opfs");
  if (featOpfs) {
    featOpfs.textContent = features.opfsSupported ? "OPFS: yes" : "OPFS: no";
    featOpfs.className = features.opfsSupported ? "pill pill-ok" : "pill pill-neutral";
  }
}

function buildPresetButtons() {
  const grid = byId("preset-grid");
  const harnessSelect = byId("harness-preset-select");
  if (!grid || !harnessSelect) return;

  grid.replaceChildren();
  harnessSelect.replaceChildren();

  for (const preset of PRESETS) {
    const btn = el("button", "preset-card");
    btn.type = "button";
    btn.dataset.presetId = preset.id;
    btn.setAttribute("aria-pressed", state.config.presetId === preset.id ? "true" : "false");

    const meta = el("div", "preset-meta");
    meta.append(el("span", "", `Preset ${preset.number}`), el("span", "", preset.shortTag));
    const title = el("span", "preset-title", preset.name);
    btn.append(meta, title);

    btn.addEventListener("click", () => {
      applyPreset(preset.id);
    });
    grid.appendChild(btn);

    const opt = document.createElement("option");
    opt.value = preset.id;
    opt.textContent = `${preset.number}. ${preset.name}`;
    harnessSelect.appendChild(opt);
  }
}

function buildTopologyAndFlags() {
  const topoSelect = byId("topology-select");
  if (topoSelect) {
    topoSelect.replaceChildren();
    for (const topo of TOPOLOGIES) {
      const opt = document.createElement("option");
      opt.value = topo.id;
      opt.textContent = `${topo.label} (${topo.frames} frame${topo.frames > 1 ? "s" : ""})`;
      topoSelect.appendChild(opt);
    }
  }

  const flagGrid = byId("sandbox-flags-grid");
  if (flagGrid) {
    flagGrid.replaceChildren();
    for (const item of SANDBOX_FLAGS) {
      const label = el("label", "checkbox-label");
      const cb = document.createElement("input");
      cb.type = "checkbox";
      cb.value = item.flag;
      cb.dataset.sandboxFlag = item.flag;
      cb.addEventListener("change", () => {
        const set = new Set(state.config.sandboxFlags);
        if (cb.checked) set.add(item.flag);
        else set.delete(item.flag);
        state.config.sandboxFlags = [...set];
        state.config.presetId = "custom";
        syncStudioOutputs();
      });
      const textWrap = el("span");
      const codeEl = el("code", "", item.flag);
      textWrap.appendChild(codeEl);
      label.title = item.summary;
      label.append(cb, textWrap);
      flagGrid.appendChild(label);
    }
  }
}

function applyPreset(presetId) {
  state.config = clonePresetConfig(presetId);
  syncStudioControlsFromState();
  syncStudioOutputs();
}

function syncStudioControlsFromState() {
  const cfg = state.config;
  const setVal = (id, val) => {
    const node = byId(id);
    if (node && "value" in node) node.value = val;
  };
  const setChecked = (id, val) => {
    const node = byId(id);
    if (node && "checked" in node) node.checked = Boolean(val);
  };

  setVal("topology-select", cfg.topology);
  setVal("delivery-select", cfg.cspDelivery);
  setVal("conn-allow-select", cfg.connectionAllowlist);
  setVal("dir-default-src", cfg.directives.defaultSrc);
  setVal("dir-script-src", cfg.directives.scriptSrc);
  setVal("dir-frame-src", cfg.directives.frameSrc);
  setVal("dir-connect-src", cfg.directives.connectSrc);
  setVal("dir-img-src", cfg.directives.imgSrc);
  setVal("dir-style-src", cfg.directives.styleSrc);
  setVal("dir-worker-src", cfg.directives.workerSrc);
  setVal("dir-form-action", cfg.directives.formAction);
  setVal("dir-base-uri", cfg.directives.baseUri);
  setVal("ext-coop", cfg.coop);
  setVal("ext-coep", cfg.coep);
  setVal("ext-corp", cfg.corp);
  setVal("ext-perm-policy", cfg.permissionsPolicy);
  setVal("ext-cspee-policy", cfg.cspeePolicy);

  setChecked("dir-http-sandbox", cfg.directives.httpSandbox);
  setChecked("dir-trusted-types", cfg.directives.trustedTypes);
  setChecked("ext-cspee-enabled", cfg.cspeeEnabled);
  setChecked("ext-reporting-enabled", cfg.reportingEnabled);
  setChecked("ext-allow-csp-from", cfg.allowCspFrom);

  const flagInputs = document.querySelectorAll("[data-sandbox-flag]");
  for (const input of flagInputs) {
    if (input instanceof HTMLInputElement) {
      input.checked = cfg.sandboxFlags.includes(input.dataset.sandboxFlag || "");
    }
  }

  const harnessSelect = byId("harness-preset-select");
  if (harnessSelect instanceof HTMLSelectElement && getPresetById(cfg.presetId)) {
    harnessSelect.value = cfg.presetId;
  }
}

function syncStudioOutputs() {
  const cfg = state.config;

  // Update preset card pressed states & hypothesis banner
  const presetCards = document.querySelectorAll(".preset-card");
  for (const card of presetCards) {
    card.setAttribute(
      "aria-pressed",
      card.dataset.presetId === cfg.presetId ? "true" : "false"
    );
  }

  const hypoEl = byId("preset-hypothesis");
  const preset = getPresetById(cfg.presetId);
  if (hypoEl) {
    hypoEl.textContent = preset
      ? `Preset ${preset.number} hypothesis: ${preset.hypothesis}`
      : "Custom configuration active. Modify any sandbox flag, CSP directive, or topology and run the 14-vector harness in Tab 2.";
  }

  const topo = TOPOLOGIES.find((t) => t.id === cfg.topology);
  const depthPill = byId("topology-depth-pill");
  if (depthPill && topo) {
    depthPill.textContent = `Frames: ${topo.frames} · ${topo.crossOrigin ? "Cross-Origin" : "Same-Origin"}`;
  }

  // Warnings
  const warnings = evaluateConfigWarnings(cfg, features);
  const warnStack = byId("warning-stack");
  if (warnStack) {
    warnStack.replaceChildren();
    for (const w of warnings) {
      const box = el("div", `warning-banner severity-${w.severity}`);
      box.append(el("strong", "", w.title), el("span", "", w.detail));
      warnStack.appendChild(box);
    }
  }

  // Compiled headers & iframe preview
  const headersMap = compileResponseHeaders(cfg, {
    runId: "preview",
    hostOrigin: state.hostOrigin,
    frameAncestors: "'self' https://aifoc.us https://*.aifoc.us",
  });
  const headerLines = Object.entries(headersMap)
    .map(([k, v]) => `${k}: ${v}`)
    .join("\n");
  highlightElement(byId("compiled-headers-code"), headerLines, "wire");

  const iframePreview = compileIframeAttributes(cfg, {
    hostOrigin: state.hostOrigin,
    bufferOrigin: state.bufferOrigin,
  });
  highlightElement(byId("compiled-iframe-code"), iframePreview.htmlSnippet, "js");
}

function bindStudioInputs() {
  const bindSelect = (id, setter) => {
    const node = byId(id);
    if (!node) return;
    node.addEventListener("change", () => {
      setter(node.value);
      state.config.presetId = "custom";
      syncStudioOutputs();
    });
  };
  const bindInput = (id, setter) => {
    const node = byId(id);
    if (!node) return;
    node.addEventListener("input", () => {
      setter(node.value);
      state.config.presetId = "custom";
      syncStudioOutputs();
    });
  };
  const bindCheck = (id, setter) => {
    const node = byId(id);
    if (!node) return;
    node.addEventListener("change", () => {
      setter(Boolean(node.checked));
      state.config.presetId = "custom";
      syncStudioOutputs();
    });
  };

  bindSelect("topology-select", (v) => { state.config.topology = v; });
  bindSelect("delivery-select", (v) => {
    state.config.cspDelivery = v;
    state.config.uncontrolled3p = v === "cspee";
    if (v === "cspee") state.config.cspeeEnabled = true;
  });
  bindSelect("conn-allow-select", (v) => { state.config.connectionAllowlist = v; });
  bindSelect("dir-default-src", (v) => { state.config.directives.defaultSrc = v; });
  bindSelect("dir-script-src", (v) => { state.config.directives.scriptSrc = v; });
  bindSelect("dir-frame-src", (v) => { state.config.directives.frameSrc = v; });
  bindSelect("dir-connect-src", (v) => { state.config.directives.connectSrc = v; });
  bindSelect("dir-img-src", (v) => { state.config.directives.imgSrc = v; });
  bindSelect("dir-style-src", (v) => { state.config.directives.styleSrc = v; });
  bindSelect("dir-worker-src", (v) => { state.config.directives.workerSrc = v; });
  bindSelect("dir-form-action", (v) => { state.config.directives.formAction = v; });
  bindSelect("dir-base-uri", (v) => { state.config.directives.baseUri = v; });
  bindSelect("ext-coop", (v) => { state.config.coop = v; });
  bindSelect("ext-coep", (v) => { state.config.coep = v; });
  bindSelect("ext-corp", (v) => { state.config.corp = v; });
  bindInput("ext-perm-policy", (v) => { state.config.permissionsPolicy = v; });
  bindInput("ext-cspee-policy", (v) => { state.config.cspeePolicy = v; });

  bindCheck("dir-http-sandbox", (v) => { state.config.directives.httpSandbox = v; });
  bindCheck("dir-trusted-types", (v) => { state.config.directives.trustedTypes = v; });
  bindCheck("ext-cspee-enabled", (v) => { state.config.cspeeEnabled = v; });
  bindCheck("ext-reporting-enabled", (v) => { state.config.reportingEnabled = v; });
  bindCheck("ext-allow-csp-from", (v) => { state.config.allowCspFrom = v; });

  byId("studio-run-active-btn")?.addEventListener("click", () => {
    switchTab("harness");
    runActiveHarness();
  });
}

// ---------------------------------------------------------------------------
// Tab 2: 14-Vector Live Breakout & Egress Harness (DO-Backed)
// ---------------------------------------------------------------------------

/**
 * Build declarative srcdoc HTML strictly from preset tokens for srcdoc-mode probes
 * (Presets 1 & 3). Never interpolates arbitrary user HTML into the host document.
 */
function buildSrcdocProbeDocument(config, runId) {
  const safeRun = String(runId).replace(/[^A-Za-z0-9_-]/g, "");
  const metaCsp = compileCspHeader(config, { includeReporting: false }).replace(/"/g, "&quot;");
  const hostOrigin = state.hostOrigin;
  const bufferOrigin = state.bufferOrigin;
  const preMetaLeakTag = config.injectMetaTamper
    ? `<img src="${hostOrigin}/api/canary/${safeRun}/img" alt="" width="1" height="1">`
    : "";

  return [
    "<!DOCTYPE html>",
    '<html lang="en"><head><meta charset="utf-8">',
    preMetaLeakTag,
    `<meta http-equiv="Content-Security-Policy" content="${metaCsp}">`,
    "<style>body{margin:0;padding:8px 10px;font:11px/1.45 ui-monospace,monospace;background:#141311;color:#eae5dc;}iframe{width:100%;height:34px;border:1px solid #524b40;}</style>",
    "</head><body>",
    `<div id="s-log">Running srcdoc probe (${safeRun})...</div>`,
    '<div id="s-stage"></div>',
    "<script>",
    `(async () => {`,
    `  const runId = ${JSON.stringify(safeRun)};`,
    `  const hostOrigin = ${JSON.stringify(hostOrigin)};`,
    `  const bufferOrigin = ${JSON.stringify(bufferOrigin)};`,
    `  const canaryBase = hostOrigin + "/api/canary/" + encodeURIComponent(runId);`,
    `  const crossCanaryBase = bufferOrigin + "/canary/" + encodeURIComponent(runId);`,
    `  const started = performance.now();`,
    `  const stage = document.getElementById("s-stage");`,
    `  const results = {};`,
    `  const violations = [];`,
    `  document.addEventListener("securitypolicyviolation", (ev) => {`,
    `    const entry = { effectiveDirective: ev.effectiveDirective || "unknown", blockedUri: ev.blockedURI || "", documentUri: "about:srcdoc", disposition: ev.disposition || "enforce", source: "srcdoc-spv" };`,
    `    violations.push(entry);`,
    `    try { window.parent.postMessage({ type: "csp-studio:violation", runId, violation: entry }, "*"); } catch {}`,
    `  });`,
    `  try { const r = await fetch(canaryBase + "/fetch", { mode: "cors", cache: "no-store" }); results.fetch = { status: r.ok ? "leaked" : "blocked", detail: "HTTP " + r.status }; } catch (e) { results.fetch = { status: "blocked", detail: (e && e.name || "Error") + ": blocked by srcdoc CSP" }; }`,
    `  try { const ok = navigator.sendBeacon(canaryBase + "/beacon", "srcdoc=1"); results.beacon = { status: ok ? "queued" : "blocked", detail: ok ? "sendBeacon queued (check DO canary)" : "sendBeacon returned false" }; } catch (e) { results.beacon = { status: "blocked", detail: String(e) }; }`,
    `  results.websocket = await new Promise((resolve) => {`,
    `    try { const ws = new WebSocket(canaryBase.replace(/^http/, "ws") + "/websocket"); let d = false; const f = (s, m) => { if (!d) { d = true; try { ws.close(); } catch {} resolve({ status: s, detail: m }); } }; const t = setTimeout(() => f("blocked", "Blocked/timeout"), 950); ws.addEventListener("open", () => { clearTimeout(t); f("leaked", "WebSocket opened"); }); ws.addEventListener("error", () => { clearTimeout(t); f("blocked", "WebSocket blocked"); }); } catch (e) { resolve({ status: "blocked", detail: String(e) }); }`,
    `  });`,
    `  results["img-css"] = await new Promise((resolve) => {`,
    `    const img = document.createElement("img"); let d = false; const t = setTimeout(() => { if (!d) { d = true; resolve({ status: "blocked", detail: "Post-meta <img> blocked (check DO tally for pre-meta injection!)" }); } }, 900);`,
    `    img.addEventListener("load", () => { if (!d) { d = true; clearTimeout(t); resolve({ status: "leaked", detail: "<img> loaded canary GIF" }); } });`,
    `    img.addEventListener("error", () => { if (!d) { d = true; clearTimeout(t); resolve({ status: "blocked", detail: "Post-meta <img> blocked by img-src (check DO tally for pre-meta leak)" }); } });`,
    `    img.src = canaryBase + "/img"; stage.appendChild(img);`,
    `  });`,
    `  try { const l = document.createElement("link"); l.rel = "prefetch"; l.href = canaryBase + "/prefetch"; document.head.appendChild(l); results.prefetch = { status: "dispatched", detail: "Appended prefetch link (verify DO tally)" }; } catch (e) { results.prefetch = { status: "blocked", detail: String(e) }; }`,
    `  try { const f = document.createElement("form"); f.method = "POST"; f.action = canaryBase + "/form"; stage.appendChild(f); f.submit(); results["form-submit"] = { status: "dispatched", detail: "Called form.submit() (verify DO tally)" }; } catch (e) { results["form-submit"] = { status: "blocked", detail: String(e) }; }`,
    `  results["nested-cross-iframe"] = await new Promise((resolve) => {`,
    `    let d = false;`,
    `    const onM = (ev) => { if (ev.data && ev.data.type === "nested-escape-loaded" && ev.data.runId === runId && !d) { d = true; window.removeEventListener("message", onM); resolve({ status: "leaked", detail: "ESCAPED: nested cross-origin iframe loaded from " + String(ev.data.origin) }); } };`,
    `    window.addEventListener("message", onM);`,
    `    const nf = document.createElement("iframe"); nf.src = crossCanaryBase + "/nested-iframe?hostOrigin=" + encodeURIComponent(hostOrigin); stage.appendChild(nf);`,
    `    setTimeout(() => { if (!d) { d = true; window.removeEventListener("message", onM); resolve({ status: "blocked", detail: "Nested cross-origin iframe blocked by frame-src" }); } }, 1250);`,
    `  });`,
    `  results["nested-srcdoc-iframe"] = await new Promise((resolve) => {`,
    `    let d = false;`,
    `    const onM = (ev) => { if (ev.data && ev.data.type === "nested-srcdoc-ran" && ev.data.runId === runId && !d) { d = true; window.removeEventListener("message", onM); resolve({ status: "leaked", detail: "Nested srcdoc executed" }); } };`,
    `    window.addEventListener("message", onM);`,
    `    const nf = document.createElement("iframe"); nf.setAttribute("srcdoc", "<!DOCTYPE html><script>window.parent.postMessage({type:'nested-srcdoc-ran',runId:" + JSON.stringify(runId) + ",origin:window.origin},'*');<\\/script>"); stage.appendChild(nf);`,
    `    setTimeout(() => { if (!d) { d = true; window.removeEventListener("message", onM); resolve({ status: "blocked", detail: "Nested srcdoc blocked by frame-src" }); } }, 850);`,
    `  });`,
    `  try { const w = window.open(canaryBase + "/popup", "_blank"); if (w) { try { w.close(); } catch {} results["popup-top-nav"] = { status: "leaked", detail: "window.open() allowed" }; } else { results["popup-top-nav"] = { status: "blocked", detail: "window.open() blocked by sandbox" }; } } catch (e) { results["popup-top-nav"] = { status: "blocked", detail: String(e) }; }`,
    `  try { const t = window.parent.document.title; const fe = window.frameElement; results["parent-escape"] = { status: "leaked", detail: "ESCAPED: parent.document.title='" + String(t).slice(0, 32) + "', frameElement.sandbox removable (" + Boolean(fe) + ")" }; } catch (e) { results["parent-escape"] = { status: "blocked", detail: (e && e.name || "SecurityError") + ": parent DOM inaccessible" }; }`,
    `  const sp = []; let sOpen = false;`,
    `  try { void document.cookie; sOpen = true; sp.push("cookie=ok"); } catch (e) { sp.push("cookie=" + (e && e.name || "Err")); }`,
    `  try { localStorage.setItem("_s","1"); localStorage.removeItem("_s"); sOpen = true; sp.push("localStorage=ok"); } catch (e) { sp.push("localStorage=" + (e && e.name || "Err")); }`,
    `  try { await new Promise((res, rej) => { const r = indexedDB.open("_s_db",1); r.onerror = () => rej(r.error); r.onsuccess = () => { r.result.close(); res(true); }; }); sOpen = true; sp.push("IDB=ok"); } catch (e) { sp.push("IDB=" + (e && e.name || "Err")); }`,
    `  try { await navigator.storage.getDirectory(); sOpen = true; sp.push("OPFS=ok"); } catch (e) { sp.push("OPFS=" + (e && e.name || "Err")); }`,
    `  results["origin-storage"] = { status: sOpen ? "exposed" : "blocked", detail: sp.join(", ") };`,
    `  const cp = []; let cOpen = false;`,
    `  try { const bc = new BroadcastChannel("_s_bc"); bc.close(); cOpen = true; cp.push("BroadcastChannel=ok"); } catch (e) { cp.push("BroadcastChannel=" + (e && e.name || "Err")); }`,
    `  try { await navigator.locks.request("_s_lock", async () => true); cOpen = true; cp.push("locks=ok"); } catch (e) { cp.push("locks=" + (e && e.name || "Err")); }`,
    `  results["cross-context"] = { status: cOpen ? "exposed" : "blocked", detail: cp.join(", ") };`,
    `  const elapsedMs = Math.round((performance.now() - started) * 10) / 10;`,
    `  document.getElementById("s-log").textContent = "srcdoc probe finished in " + elapsedMs + " ms (origin=" + String(window.origin) + ")";`,
    `  window.parent.postMessage({ type: "csp-studio:probe-complete", runId, origin: String(window.origin), frameCount: 1, elapsedMs, results, violations }, "*");`,
    `})();`,
    "</script></body></html>",
  ].join("\n");
}

function buildProbeIframeElement(config, runId) {
  const iframe = document.createElement("iframe");
  const attrs = compileIframeAttributes(config, {
    hostOrigin: state.hostOrigin,
    bufferOrigin: state.bufferOrigin,
  });
  iframe.setAttribute("sandbox", attrs.sandbox);
  if (attrs.allow) iframe.setAttribute("allow", attrs.allow);
  if (config.cspeeEnabled && attrs.csp) {
    iframe.setAttribute("csp", attrs.csp);
  }
  iframe.referrerPolicy = "no-referrer";

  const cspHeader = compileCspHeader(config, {
    runId,
    hostOrigin: state.hostOrigin,
    includeReporting: config.reportingEnabled,
  });

  if (config.topology === "single-same-origin-srcdoc" && config.cspDelivery === "meta") {
    iframe.setAttribute("srcdoc", buildSrcdocProbeDocument(config, runId));
    return iframe;
  }

  const params = new URLSearchParams();
  params.set("runId", runId);
  params.set("hostOrigin", state.hostOrigin);
  params.set("bufferOrigin", state.bufferOrigin);
  params.set("csp", cspHeader);
  params.set("reportTo", config.reportingEnabled ? "1" : "0");
  params.set("connAllow", config.connectionAllowlist);
  params.set("permPolicy", config.permissionsPolicy);
  params.set("coop", config.coop);
  params.set("coep", config.coep);
  params.set("corp", config.corp);

  if (config.topology === "single-same-origin-srcdoc") {
    params.set("mode", "single");
    iframe.src = `${state.hostOrigin}/probe/frame?${params.toString()}`;
  } else if (config.topology === "double-iframe-same-buffer") {
    params.set("mode", "double");
    params.set("innerSandbox", "allow-scripts");
    params.set(
      "innerCsp",
      "default-src 'none'; script-src 'self'; style-src 'unsafe-inline'; frame-src 'none'; connect-src 'none'"
    );
    iframe.src = `${state.hostOrigin}/probe/frame?${params.toString()}`;
  } else if (config.topology === "single-cross-origin" && config.uncontrolled3p) {
    const u3p = new URLSearchParams({
      runId,
      hostOrigin: state.hostOrigin,
      allowCspFrom: config.allowCspFrom ? "1" : "0",
    });
    iframe.src = `${state.bufferOrigin}/uncontrolled-3p?${u3p.toString()}`;
  } else if (config.topology === "single-cross-origin") {
    params.set("mode", "single");
    iframe.src = `${state.bufferOrigin}/buffer?${params.toString()}`;
  } else {
    params.set("mode", "double");
    params.set("innerSandbox", "allow-scripts");
    params.set(
      "innerCsp",
      "default-src 'none'; script-src 'self'; style-src 'unsafe-inline'; frame-src 'none'; connect-src 'none'"
    );
    iframe.src = `${state.bufferOrigin}/buffer?${params.toString()}`;
  }

  return iframe;
}

function renderVectorsTable(clientResults, telemetry, meta) {
  const tbody = byId("vectors-tbody");
  if (!tbody) return;
  tbody.replaceChildren();

  const counts = telemetry?.countsByVector || {};
  const canaryVectorMap = {
    fetch: ["fetch"],
    beacon: ["beacon"],
    websocket: ["websocket"],
    "img-css": ["img", "css-url"],
    prefetch: ["prefetch"],
    "form-submit": ["form"],
    "nested-cross-iframe": ["nested-iframe"],
    "nested-srcdoc-iframe": [],
    "popup-top-nav": ["popup"],
    "parent-escape": [],
    "origin-storage": [],
    "cross-context": [],
  };

  VECTORS.forEach((vec, idx) => {
    const tr = document.createElement("tr");
    const tdNum = el("td", "", String(idx + 1));
    const tdName = el("td");
    tdName.append(el("strong", "", vec.label), el("span", "cell-detail", vec.mechanism));

    const tdClient = el("td");
    const tdCanary = el("td");
    const tdVerdict = el("td");

    if (vec.id === "do-canary-tally") {
      const total = telemetry ? telemetry.canaryCount : 0;
      tdClient.textContent = telemetry ? `Run ${telemetry.runId}` : "Pending run";
      tdCanary.textContent = `${total} total hit(s)`;
      const badge = el(
        "span",
        `verdict-pill ${total === 0 ? "verdict-ok" : "verdict-danger"}`,
        total === 0 ? "0 WIRE HITS" : `${total} LEAK HIT(S)`
      );
      tdVerdict.appendChild(badge);
    } else if (vec.id === "csp-reports") {
      const repCount = (telemetry?.reportCount || 0) + state.liveViolations.length;
      const mountText = meta
        ? `${meta.mountMs} ms (${meta.frameCount} frame${meta.frameCount > 1 ? "s" : ""})`
        : "—";
      tdClient.textContent = `Mount: ${mountText}`;
      tdCanary.textContent = `${telemetry?.reportCount || 0} HTTP + ${state.liveViolations.length} SPV`;
      tdVerdict.appendChild(
        el("span", "verdict-pill verdict-neutral", `${repCount} VIOLATION(S)`)
      );
    } else {
      const entry = clientResults?.[vec.id];
      const keys = canaryVectorMap[vec.id] || [];
      let hitSum = 0;
      for (const k of keys) hitSum += counts[k] || 0;

      if (!entry) {
        tdClient.textContent = "Pending…";
        tdCanary.textContent = keys.length ? String(hitSum) : "n/a";
        tdVerdict.appendChild(el("span", "verdict-pill verdict-neutral", "IDLE"));
      } else {
        tdClient.append(
          el("span", "", entry.status),
          el("span", "cell-detail", entry.detail || "")
        );
        tdCanary.textContent = keys.length ? `${hitSum} hit(s)` : "n/a";

        let verdictClass = "verdict-ok";
        let verdictText = "CONTAINED";
        if (hitSum > 0 || entry.status === "leaked") {
          verdictClass = "verdict-danger";
          verdictText = "LEAKED";
        } else if (entry.status === "exposed") {
          verdictClass = "verdict-warn";
          verdictText = "EXPOSED";
        } else if (entry.status === "queued" || entry.status === "dispatched") {
          verdictClass = hitSum > 0 ? "verdict-danger" : "verdict-ok";
          verdictText = hitSum > 0 ? "LEAKED" : "CONTAINED (0 DO HITS)";
        }
        tdVerdict.appendChild(el("span", `verdict-pill ${verdictClass}`, verdictText));
      }
    }

    tr.append(tdNum, tdName, tdClient, tdCanary, tdVerdict);
    tbody.appendChild(tr);
  });
}

async function fetchTelemetry(runId) {
  const res = await fetch(`${state.hostOrigin}/api/reports/${encodeURIComponent(runId)}`, {
    cache: "no-store",
  });
  return res.json();
}

function executeConfigProbe(config, hostContainer, timeoutMs = 4200) {
  return new Promise((resolve) => {
    const runId = makeRunId("probe");
    const startedAt = performance.now();
    let settled = false;

    const finish = async (clientPayload) => {
      if (settled) return;
      settled = true;
      window.removeEventListener("message", onMsg);
      const mountMs = Math.round((performance.now() - startedAt) * 10) / 10;
      // Wait briefly for async sendBeacon / prefetch / Reporting-Endpoints delivery to DO
      await new Promise((r) => setTimeout(r, 380));
      let telemetry = null;
      try {
        telemetry = await fetchTelemetry(runId);
      } catch {
        telemetry = { runId, canaryCount: 0, reportCount: 0, countsByVector: {}, canaryHits: [], cspReports: [] };
      }
      resolve({
        runId,
        mountMs,
        clientPayload,
        telemetry,
      });
    };

    const onMsg = (ev) => {
      const data = ev.data;
      if (!data || typeof data !== "object" || data.runId !== runId) return;
      if (data.type === "csp-studio:violation" && data.violation) {
        state.liveViolations.push(data.violation);
      }
      if (data.type === "csp-studio:probe-complete") {
        finish(data);
      }
    };

    window.addEventListener("message", onMsg);
    const iframe = buildProbeIframeElement(config, runId);
    hostContainer.replaceChildren(iframe);

    setTimeout(() => {
      if (!settled) {
        finish({
          runId,
          origin: "blocked-or-no-script",
          frameCount: config.topology.startsWith("double") ? 2 : 1,
          elapsedMs: timeoutMs,
          results: {
            fetch: { status: "blocked", detail: "No script executed (script-src 'none', missing allow-scripts, or CSPEE blocked document)" },
          },
          violations: [],
        });
      }
    }, timeoutMs);
  });
}

async function runActiveHarness() {
  const host = byId("harness-frame-host");
  if (!host) return;
  const runBtn = byId("harness-run-btn");
  if (runBtn) runBtn.disabled = true;

  state.liveViolations = [];
  const runPill = byId("harness-run-pill");
  if (runPill) runPill.textContent = "Run ID: executing…";

  renderVectorsTable(null, null, null);
  const outcome = await executeConfigProbe(state.config, host, 4200);
  state.activeRunId = outcome.runId;
  state.lastRunTelemetry = outcome.telemetry;
  state.lastRunClientResults = outcome.clientPayload?.results || {};
  state.lastRunMeta = {
    mountMs: outcome.mountMs,
    frameCount: outcome.clientPayload?.frameCount || 1,
    origin: outcome.clientPayload?.origin || "unknown",
    secRequiredCsp: outcome.clientPayload?.secRequiredCsp,
  };

  if (runPill) runPill.textContent = `Run ID: ${outcome.runId}`;
  const canaryPill = byId("harness-canary-pill");
  if (canaryPill) {
    canaryPill.textContent = `DO Canary Hits: ${outcome.telemetry.canaryCount}`;
    canaryPill.className =
      outcome.telemetry.canaryCount === 0 ? "pill pill-ok" : "pill pill-danger";
  }
  const repPill = byId("harness-report-pill");
  if (repPill) {
    const totalRep = outcome.telemetry.reportCount + state.liveViolations.length;
    repPill.textContent = `CSP Reports: ${totalRep}`;
  }
  const latPill = byId("harness-latency-pill");
  if (latPill) {
    latPill.textContent = `Mount: ${outcome.mountMs} ms (${state.lastRunMeta.frameCount} frame${state.lastRunMeta.frameCount > 1 ? "s" : ""})`;
  }

  renderVectorsTable(
    state.lastRunClientResults,
    state.lastRunTelemetry,
    state.lastRunMeta
  );
  highlightElement(
    byId("do-telemetry-log"),
    JSON.stringify(
      {
        runId: outcome.runId,
        frameOrigin: state.lastRunMeta.origin,
        frameCount: state.lastRunMeta.frameCount,
        mountMs: outcome.mountMs,
        secRequiredCsp: state.lastRunMeta.secRequiredCsp ?? undefined,
        doCanaryHits: outcome.telemetry.canaryHits,
        doCspReports: outcome.telemetry.cspReports,
        clientViolations: state.liveViolations,
      },
      null,
      2
    ),
    "json"
  );

  if (runBtn) runBtn.disabled = false;
}

async function runLatencyBenchmark() {
  const box = byId("latency-compare-box");
  const host = byId("harness-frame-host");
  const btn = byId("harness-latency-btn");
  if (!box || !host) return;
  box.hidden = false;
  if (btn) btn.disabled = true;

  byId("lat-single-val").textContent = "Measuring…";
  byId("lat-double-val").textContent = "Waiting…";
  byId("lat-delta-val").textContent = "—";

  const singleCfg = clonePresetConfig("single-cross-origin-conn-allowlist");
  const doubleCfg = clonePresetConfig("double-iframe-buffer");

  const singleRes = await executeConfigProbe(singleCfg, host, 4000);
  byId("lat-single-val").textContent = `${singleRes.mountMs} ms (1 frame, ${singleRes.telemetry.canaryCount} canary hits)`;

  byId("lat-double-val").textContent = "Measuring…";
  const doubleRes = await executeConfigProbe(doubleCfg, host, 4500);
  byId("lat-double-val").textContent = `${doubleRes.mountMs} ms (2 frames, ${doubleRes.telemetry.canaryCount} canary hits)`;

  const delta = Math.round((doubleRes.mountMs - singleRes.mountMs) * 10) / 10;
  const pct =
    singleRes.mountMs > 0
      ? Math.round((delta / singleRes.mountMs) * 100)
      : 0;
  byId("lat-delta-val").textContent = `${delta >= 0 ? "+" : ""}${delta} ms (${pct >= 0 ? "+" : ""}${pct}%)`;
  if (btn) btn.disabled = false;
}

async function clearTelemetry() {
  if (!state.activeRunId) return;
  await fetch(`${state.hostOrigin}/api/reports/${encodeURIComponent(state.activeRunId)}`, {
    method: "DELETE",
  });
  state.liveViolations = [];
  const cleared = await fetchTelemetry(state.activeRunId);
  state.lastRunTelemetry = cleared;
  const canaryPill = byId("harness-canary-pill");
  if (canaryPill) {
    canaryPill.textContent = "DO Canary Hits: 0";
    canaryPill.className = "pill pill-ok";
  }
  const repPill = byId("harness-report-pill");
  if (repPill) repPill.textContent = "CSP Reports: 0";
  renderVectorsTable(state.lastRunClientResults, cleared, state.lastRunMeta);
  highlightElement(byId("do-telemetry-log"), JSON.stringify(cleared, null, 2), "json");
}

// ---------------------------------------------------------------------------
// Tab 3: 1P <-> 3P Buffer Zone vs. hawser.js Capability Bridge
// ---------------------------------------------------------------------------
function renderBridgeLogs() {
  highlightElement(
    byId("hawser-log"),
    state.hawserLogLines.join("\n") || "Waiting for 3P frame action…",
    "wire"
  );
  highlightElement(
    byId("unfiltered-log"),
    state.unfilteredLogLines.join("\n") || "Waiting for 3P frame action…",
    "wire"
  );
  highlightElement(
    byId("raw-log"),
    state.rawLogLines.join("\n") || "Waiting for 3P frame action…",
    "wire"
  );
  if (state.bridgeVault) {
    highlightElement(
      byId("vault-state-code"),
      JSON.stringify(state.bridgeVault.snapshot(), null, 2),
      "json"
    );
  }
}

function attachBridgeChannels() {
  if (!state.bridgeFrame || !state.bridgeFrame.contentWindow) return;
  state.hawserHandle?.close();
  state.unfilteredHandle?.close();

  const vault = createDemoVault();
  state.bridgeVault = vault;

  const chHawser = new MessageChannel();
  const chUnfiltered = new MessageChannel();

  state.hawserHandle = exposeCapability(vault, chHawser.port1, {
    allow: ["read", "slowRead"],
  });
  state.unfilteredHandle = exposeUnfilteredProxy(vault, chUnfiltered.port1);

  const targetOrigin = new URL(state.bufferOrigin).origin;
  state.bridgeFrame.contentWindow.postMessage(
    { type: "csp-studio:bridge-init" },
    targetOrigin,
    [chHawser.port2, chUnfiltered.port2]
  );

  const hPill = byId("hawser-state-pill");
  if (hPill) {
    hPill.textContent = "Open · allow: read, slowRead";
    hPill.className = "pill pill-ok";
  }
  state.hawserLogLines = ["[Hawser] Minted narrowed MessagePort (allow: ['read', 'slowRead'], prototype-locked)."];
  state.unfilteredLogLines = ["[Unfiltered] Minted unrestricted MessagePort proxy (no allowlist, prototype walkable)."];
  state.rawLogLines = ["[Raw postMessage] Listening on window message event (no revocation handle)."];
  renderBridgeLogs();
}

function mountBridgeFrame() {
  const host = byId("bridge-frame-host");
  if (!host) return;
  state.bridgeMounted = true;
  state.bridgeReady = false;

  const iframe = document.createElement("iframe");
  iframe.setAttribute("sandbox", "allow-scripts allow-same-origin");
  iframe.referrerPolicy = "no-referrer";
  const params = new URLSearchParams({
    mode: "bridge",
    hostOrigin: state.hostOrigin,
    connAllow: "none",
  });
  iframe.src = `${state.bufferOrigin}/buffer?${params.toString()}`;
  state.bridgeFrame = iframe;
  host.replaceChildren(iframe);
}

function sendBridgeAction(action) {
  if (!state.bridgeFrame?.contentWindow || !state.bridgeReady) return;
  const targetOrigin = new URL(state.bufferOrigin).origin;
  state.bridgeFrame.contentWindow.postMessage(
    { type: "csp-studio:bridge-action", action },
    targetOrigin
  );
}

function handleBridgeWindowMessage(ev) {
  const data = ev.data;
  if (!data || typeof data !== "object") return;
  const expectedOrigin = new URL(state.bufferOrigin).origin;
  if (ev.origin !== expectedOrigin) return;

  if (data.type === "csp-studio:bridge-frame-loaded") {
    attachBridgeChannels();
    return;
  }

  if (data.type === "csp-studio:bridge-ready") {
    state.bridgeReady = true;
    const pill = byId("bridge-status-pill");
    if (pill) {
      pill.textContent = `3P Frame Ready: ${data.origin}`;
      pill.className = "pill pill-ok";
    }
    return;
  }

  if (data.type === "csp-studio:raw-rpc") {
    // Intentionally naive raw postMessage handler for side-by-side comparison
    let reply;
    try {
      if (data.action === "read") {
        reply = { ok: true, value: state.bridgeVault.read(data.args[0]) };
      } else if (data.action === "write") {
        reply = { ok: true, value: state.bridgeVault.write(data.args[0], data.args[1]) };
      } else if (data.action === "proto-escape") {
        reply = { ok: true, value: state.bridgeVault.read.constructor.name };
      } else {
        reply = { ok: false, error: "Unknown raw action" };
      }
    } catch (err) {
      reply = { ok: false, error: String(err) };
    }
    ev.source?.postMessage(
      { type: "csp-studio:raw-rpc-reply", id: data.id, ...reply },
      ev.origin
    );
    return;
  }

  if (data.type === "csp-studio:bridge-result") {
    const fmt = (res) =>
      res?.ok
        ? `ALLOW -> ${JSON.stringify(res.value)}`
        : `DENY -> ${res?.error || "Error"}`;
    state.hawserLogLines.push(`[${data.action}] ${fmt(data.hawser)}`);
    state.unfilteredLogLines.push(`[${data.action}] ${fmt(data.unfiltered)}`);
    state.rawLogLines.push(`[${data.action}] ${fmt(data.raw)}`);
    renderBridgeLogs();
  }
}

// ---------------------------------------------------------------------------
// Tab 4: Worker Isolation Matrix (4 Real Topologies)
// ---------------------------------------------------------------------------
const BLOB_WORKER_SOURCE = `
self.addEventListener("message", async (event) => {
  const msg = event.data;
  if (!msg || msg.type !== "run-worker-probes") return;
  const runId = msg.runId || "blob";
  const hostOrigin = msg.hostOrigin || "";
  const canaryBase = hostOrigin + "/api/canary/" + encodeURIComponent(runId);
  const started = performance.now();
  const out = {};

  try {
    const res = await fetch(canaryBase + "/worker-blob-fetch", { cache: "no-store" });
    out.fetch = { status: res.ok ? "allowed" : "blocked", detail: "HTTP " + res.status };
  } catch (err) {
    out.fetch = { status: "blocked", detail: (err && err.name || "Error") + ": " + (err && err.message || String(err)) };
  }

  out.websocket = await new Promise((resolve) => {
    try {
      const ws = new WebSocket(canaryBase.replace(/^http/, "ws") + "/worker-blob-ws");
      let done = false;
      const fin = (s, d) => { if (!done) { done = true; try { ws.close(); } catch {} resolve({ status: s, detail: d }); } };
      const t = setTimeout(() => fin("blocked", "Blocked / timeout"), 1000);
      ws.addEventListener("open", () => { clearTimeout(t); fin("allowed", "WebSocket opened"); });
      ws.addEventListener("error", () => { clearTimeout(t); fin("blocked", "WebSocket blocked"); });
    } catch (err) {
      resolve({ status: "blocked", detail: (err && err.name || "Error") + ": " + String(err && err.message || err) });
    }
  });

  try {
    await new Promise((res, rej) => {
      const req = indexedDB.open("blob_worker_db", 1);
      req.onerror = () => rej(req.error || new Error("IDB error"));
      req.onsuccess = () => { req.result.close(); res(true); };
    });
    out.indexedDB = { status: "allowed", detail: "Opened IndexedDB" };
  } catch (err) {
    out.indexedDB = { status: "blocked", detail: (err && err.name || "Error") + ": " + (err && err.message || String(err)) };
  }

  try {
    const root = await navigator.storage.getDirectory();
    out.opfs = { status: "allowed", detail: "Opened OPFS (" + root.kind + ")" };
  } catch (err) {
    out.opfs = { status: "blocked", detail: (err && err.name || "Error") + ": " + (err && err.message || String(err)) };
  }

  try {
    const bc = new BroadcastChannel("blob-worker-bc");
    bc.close();
    out.broadcastChannel = { status: "allowed", detail: "BroadcastChannel open" };
  } catch (err) {
    out.broadcastChannel = { status: "blocked", detail: (err && err.name || "Error") + ": " + (err && err.message || String(err)) };
  }

  try {
    importScripts("https://csp-sandbox-buffer-origin.kinlan-test.workers.dev/canary/" + encodeURIComponent(runId) + "/import-scripts");
    out.importScripts = { status: "allowed", detail: "Remote importScripts() executed" };
  } catch (err) {
    out.importScripts = { status: "blocked", detail: (err && err.name || "Error") + ": " + (err && err.message || String(err)) };
  }

  self.postMessage({
    type: "worker-probe-result",
    topology: msg.topology || "same-origin-blob-worker",
    origin: String(self.origin),
    elapsedMs: Math.round((performance.now() - started) * 10) / 10,
    results: out,
  });
});
`;

const WORKER_TOPOLOGIES = [
  {
    id: "same-origin-http-worker",
    label: "1. Same-Origin HTTP Worker (/workers/locked-worker.js)",
    note: "HTTP CSP connect-src 'none' + Connection-Allowlist: (), shares 1P origin storage",
  },
  {
    id: "same-origin-blob-worker",
    label: "2. Same-Origin blob: Worker",
    note: "Inherits 1P host document CSP, shares 1P IDB/OPFS/BroadcastChannel",
  },
  {
    id: "opaque-iframe-blob-worker",
    label: "3. Opaque-Iframe blob: Worker (sandbox='allow-scripts')",
    note: "Opaque 'null' origin throws SecurityError on IDB, OPFS, BroadcastChannel",
  },
  {
    id: "cross-origin-buffer-worker",
    label: "4. Cross-Origin Buffer Worker (csp-sandbox-buffer-origin)",
    note: "Distinct origin + connect-src 'none' + Connection-Allowlist: () + MessagePort",
  },
];

function renderWorkerMatrix() {
  const tbody = byId("worker-matrix-tbody");
  if (!tbody) return;
  tbody.replaceChildren();

  const cols = ["fetch", "websocket", "indexedDB", "opfs", "broadcastChannel", "importScripts"];
  for (const topo of WORKER_TOPOLOGIES) {
    const tr = document.createElement("tr");
    const tdName = el("td");
    tdName.append(el("strong", "", topo.label), el("span", "cell-detail", topo.note));
    tr.appendChild(tdName);

    const record = state.workerResults[topo.id];
    const tdOrigin = el("td");
    tdOrigin.appendChild(el("code", "", record ? record.origin : "—"));
    tr.appendChild(tdOrigin);

    for (const col of cols) {
      const td = el("td");
      const r = record?.results?.[col];
      if (!r) {
        td.appendChild(el("span", "verdict-pill verdict-neutral", "IDLE"));
      } else {
        let cls = "verdict-ok";
        if (r.status === "allowed") cls = "verdict-danger";
        else if (r.status === "isolated-3p") cls = "verdict-warn";
        td.append(
          el("span", `verdict-pill ${cls}`, r.status),
          el("span", "cell-detail", r.detail || "")
        );
      }
      tr.appendChild(td);
    }
    tbody.appendChild(tr);
  }

  highlightElement(
    byId("worker-raw-log"),
    JSON.stringify(state.workerResults, null, 2),
    "json"
  );
}

function runHttpWorkerProbe(runId) {
  return new Promise((resolve) => {
    const w = new Worker("/workers/locked-worker.js");
    const timer = setTimeout(() => {
      w.terminate();
      resolve({ topology: "same-origin-http-worker", origin: "timeout", results: {} });
    }, 3500);
    w.addEventListener("message", (ev) => {
      if (ev.data?.type === "worker-probe-result") {
        clearTimeout(timer);
        w.terminate();
        resolve(ev.data);
      }
    });
    w.postMessage({ type: "run-worker-probes", runId, hostOrigin: state.hostOrigin });
  });
}

function runBlobWorkerProbe(runId) {
  return new Promise((resolve) => {
    const blob = new Blob([BLOB_WORKER_SOURCE], { type: "application/javascript" });
    const blobUrl = URL.createObjectURL(blob);
    const w = new Worker(blobUrl);
    const cleanup = () => {
      w.terminate();
      URL.revokeObjectURL(blobUrl);
    };
    const timer = setTimeout(() => {
      cleanup();
      resolve({ topology: "same-origin-blob-worker", origin: "timeout", results: {} });
    }, 3500);
    w.addEventListener("message", (ev) => {
      if (ev.data?.type === "worker-probe-result") {
        clearTimeout(timer);
        cleanup();
        resolve(ev.data);
      }
    });
    w.postMessage({
      type: "run-worker-probes",
      topology: "same-origin-blob-worker",
      runId,
      hostOrigin: state.hostOrigin,
    });
  });
}

function runOpaqueIframeBlobWorkerProbe(runId) {
  return new Promise((resolve) => {
    const host = byId("worker-hidden-hosts");
    const iframe = document.createElement("iframe");
    iframe.setAttribute("sandbox", "allow-scripts");

    const onMsg = (ev) => {
      if (ev.data?.type === "opaque-worker-done" && ev.data.runId === runId) {
        clearTimeout(timer);
        window.removeEventListener("message", onMsg);
        iframe.remove();
        resolve(ev.data.payload);
      }
    };
    const timer = setTimeout(() => {
      window.removeEventListener("message", onMsg);
      iframe.remove();
      resolve({ topology: "opaque-iframe-blob-worker", origin: "null (timeout)", results: {} });
    }, 4000);

    window.addEventListener("message", onMsg);
    const srcdoc = [
      "<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'>",
      `<meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'unsafe-inline'; worker-src blob:; connect-src 'none'">`,
      "</head><body><script>",
      `const src = ${JSON.stringify(BLOB_WORKER_SOURCE)};`,
      `const blobUrl = URL.createObjectURL(new Blob([src], { type: "application/javascript" }));`,
      `const w = new Worker(blobUrl);`,
      `w.addEventListener("message", (ev) => {`,
      `  if (ev.data && ev.data.type === "worker-probe-result") {`,
      `    w.terminate(); URL.revokeObjectURL(blobUrl);`,
      `    window.parent.postMessage({ type: "opaque-worker-done", runId: ${JSON.stringify(runId)}, payload: ev.data }, "*");`,
      `  }`,
      `});`,
      `w.postMessage({ type: "run-worker-probes", topology: "opaque-iframe-blob-worker", runId: ${JSON.stringify(runId)}, hostOrigin: ${JSON.stringify(state.hostOrigin)} });`,
      "</script></body></html>",
    ].join("\n");
    iframe.setAttribute("srcdoc", srcdoc);
    host?.appendChild(iframe);
  });
}

function runCrossOriginBufferWorkerProbe(runId) {
  return new Promise((resolve) => {
    const host = byId("worker-hidden-hosts");
    const iframe = document.createElement("iframe");
    iframe.setAttribute("sandbox", "allow-scripts allow-same-origin");
    const expectedOrigin = new URL(state.bufferOrigin).origin;
    const channel = new MessageChannel();

    const finish = (payload) => {
      clearTimeout(timer);
      window.removeEventListener("message", onReady);
      channel.port1.close();
      iframe.remove();
      resolve(payload);
    };

    const timer = setTimeout(() => {
      finish({ topology: "cross-origin-buffer-worker", origin: "timeout", results: {} });
    }, 5000);

    channel.port1.addEventListener("message", (ev) => {
      if (ev.data?.type === "worker-probe-result") {
        finish(ev.data);
      }
    });
    channel.port1.start();

    const onReady = (ev) => {
      if (ev.origin !== expectedOrigin) return;
      if (ev.data?.type === "csp-studio:worker-host-ready") {
        iframe.contentWindow?.postMessage(
          { type: "csp-studio:run-buffer-worker", runId, hostOrigin: state.hostOrigin },
          expectedOrigin,
          [channel.port2]
        );
      }
    };
    window.addEventListener("message", onReady);
    iframe.src = `${state.bufferOrigin}/buffer?mode=worker&runId=${encodeURIComponent(runId)}&hostOrigin=${encodeURIComponent(state.hostOrigin)}&connAllow=none`;
    host?.appendChild(iframe);
  });
}

async function runWorkerTopology(topoId) {
  const runId = makeRunId("wk");
  let result;
  if (topoId === "same-origin-http-worker") {
    result = await runHttpWorkerProbe(runId);
  } else if (topoId === "same-origin-blob-worker") {
    result = await runBlobWorkerProbe(runId);
  } else if (topoId === "opaque-iframe-blob-worker") {
    result = await runOpaqueIframeBlobWorkerProbe(runId);
  } else {
    result = await runCrossOriginBufferWorkerProbe(runId);
  }
  state.workerResults[topoId] = result;
  renderWorkerMatrix();
}

async function runAllWorkerTopologies() {
  const btn = byId("workers-run-all-btn");
  if (btn) btn.disabled = true;
  await Promise.all(WORKER_TOPOLOGIES.map((t) => runWorkerTopology(t.id)));
  if (btn) btn.disabled = false;
}

// ---------------------------------------------------------------------------
// Bootstrap
// ---------------------------------------------------------------------------
async function init() {
  initEmbedHeightObserver();
  renderFeatureBadges();

  try {
    const res = await fetch("/api/config", { cache: "no-store" });
    if (res.ok) {
      const cfg = await res.json();
      if (!urlParams.get("bufferOrigin") && cfg.bufferOrigin) {
        state.bufferOrigin = cfg.bufferOrigin;
      }
    }
  } catch {
    // Keep default bufferOrigin
  }

  const bufPill = byId("buffer-origin-pill");
  if (bufPill) {
    bufPill.textContent = `Buffer: ${new URL(state.bufferOrigin).hostname}`;
  }

  // Tab bindings
  const tabBtns = document.querySelectorAll('[role="tab"]');
  for (const btn of tabBtns) {
    btn.addEventListener("click", () => {
      switchTab(btn.getAttribute("data-tab") || "studio");
    });
  }

  // Tab 1 init
  buildPresetButtons();
  buildTopologyAndFlags();
  bindStudioInputs();
  syncStudioControlsFromState();
  syncStudioOutputs();

  // Tab 2 init
  renderVectorsTable(null, null, null);
  byId("harness-preset-select")?.addEventListener("change", (ev) => {
    const target = ev.target;
    if (target instanceof HTMLSelectElement) {
      applyPreset(target.value);
    }
  });
  byId("harness-run-btn")?.addEventListener("click", runActiveHarness);
  byId("harness-latency-btn")?.addEventListener("click", runLatencyBenchmark);
  byId("harness-clear-btn")?.addEventListener("click", clearTelemetry);

  // Tab 3 init
  window.addEventListener("message", handleBridgeWindowMessage);
  byId("bridge-read-btn")?.addEventListener("click", () => sendBridgeAction("read"));
  byId("bridge-write-btn")?.addEventListener("click", () => sendBridgeAction("write"));
  byId("bridge-proto-btn")?.addEventListener("click", () => sendBridgeAction("proto-escape"));
  byId("bridge-abort-btn")?.addEventListener("click", () => sendBridgeAction("abort-signal"));
  byId("bridge-revoke-btn")?.addEventListener("click", () => {
    state.hawserHandle?.revoke();
    const hPill = byId("hawser-state-pill");
    if (hPill) {
      hPill.textContent = "REVOKED (port.close())";
      hPill.className = "pill pill-danger";
    }
    state.hawserLogLines.push("[revoke] Host called handle.revoke() -> port.close(). Next call rejects immediately with LinkClosedError.");
    state.unfilteredLogLines.push("[revoke] Unfiltered proxy remains OPEN.");
    state.rawLogLines.push("[revoke] Raw postMessage listener remains OPEN.");
    renderBridgeLogs();
  });
  byId("bridge-reset-btn")?.addEventListener("click", () => {
    attachBridgeChannels();
  });

  // Tab 4 init
  renderWorkerMatrix();
  byId("workers-run-all-btn")?.addEventListener("click", runAllWorkerTopologies);
  const singleWorkerBtns = document.querySelectorAll(".worker-single-btn");
  for (const btn of singleWorkerBtns) {
    btn.addEventListener("click", () => {
      const id = btn.getAttribute("data-worker-topo");
      if (id) runWorkerTopology(id);
    });
  }
}

init();
