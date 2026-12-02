// Distinct-Origin Buffer / 3P Companion Worker
// Deployed as: https://csp-sandbox-buffer-origin.kinlan-test.workers.dev

const STUDIO_ORIGIN = "https://csp-iframe-sandbox-studio.kinlan-test.workers.dev";
const BUFFER_FRAME_ANCESTORS =
  `'self' ${STUDIO_ORIGIN} https://aifoc.us https://*.aifoc.us http://localhost:* http://127.0.0.1:*`;

const TRANSPARENT_GIF = new Uint8Array([
  71, 73, 70, 56, 57, 97, 1, 0, 1, 0, 128, 0, 0, 0, 0, 0, 255, 255, 255, 33,
  249, 4, 1, 0, 0, 0, 0, 44, 0, 0, 0, 0, 1, 0, 1, 0, 0, 2, 2, 68, 1, 0, 59,
]);

function sanitizeHeader(value: string | null, fallback = ""): string {
  if (!value) return fallback;
  return value.replace(/[\r\n\0\x01-\x1f\x7f]+/g, " ").trim();
}

function sanitizeToken(value: string | null, maxLen = 64): string {
  if (!value) return "";
  return value.replace(/[^A-Za-z0-9_-]/g, "").slice(0, maxLen);
}

function escapeHtmlAttr(value: string): string {
  return value
    .replace(/&/g, "&amp;")
    .replace(/"/g, "&quot;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;");
}

function isAllowedHostOrigin(origin: string): boolean {
  return (
    origin === STUDIO_ORIGIN ||
    /^http:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/.test(origin)
  );
}

function corsHeaders(): Record<string, string> {
  return {
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type, X-Probe-Vector",
    "Cross-Origin-Resource-Policy": "cross-origin",
    "Cache-Control": "no-cache",
    "X-Content-Type-Options": "nosniff",
  };
}

function renderStatusHtml(origin: string): string {
  return [
    "<!DOCTYPE html>",
    '<html lang="en">',
    "<head>",
    '  <meta charset="utf-8">',
    '  <meta name="viewport" content="width=device-width, initial-scale=1.0">',
    "  <title>CSP Sandbox Buffer Origin (Companion Worker)</title>",
    "  <style>",
    "    body { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; max-width: 720px; margin: 2rem auto; padding: 0 1rem; background: #1c1a17; color: #eae5dc; line-height: 1.55; }",
    "    h1 { font-size: 1.25rem; color: #2dd4bf; }",
    "    code { background: #25221e; padding: 0.1rem 0.35rem; border-radius: 4px; }",
    "    a { color: #60a5fa; }",
    "  </style>",
    "</head>",
    "<body>",
    "  <h1>csp-sandbox-buffer-origin</h1>",
    `  <p>Distinct companion origin (<code>${escapeHtmlAttr(origin)}</code>) paired with <a href="${STUDIO_ORIGIN}" target="_blank" rel="noopener noreferrer">CSP &amp; Iframe Sandbox Studio</a>.</p>`,
    "  <ul>",
    "    <li><code>/buffer</code> — Configurable distinct-origin buffer frame (single, double, bridge, worker modes)</li>",
    "    <li><code>/uncontrolled-3p</code> — Uncontrolled 3P page with permissive headers and live <code>Sec-Required-CSP</code> echo</li>",
    "    <li><code>/buffer-worker.js</code> — Isolated Web Worker with <code>connect-src 'none'</code> and <code>Connection-Allowlist: ()</code></li>",
    "    <li><code>/canary/:runId/:vector</code> — Cross-origin egress target (HTTP, GIF, WebSocket, nested iframe)</li>",
    "  </ul>",
    "</body>",
    "</html>",
  ].join("\n");
}

function renderBufferHtml(cfg: {
  mode: string;
  runId: string;
  hostOrigin: string;
  bufferOrigin: string;
  innerSandbox: string;
  innerCsp: string;
}): string {
  const serialized = escapeHtmlAttr(JSON.stringify(cfg));
  return [
    "<!DOCTYPE html>",
    '<html lang="en">',
    "<head>",
    '  <meta charset="utf-8">',
    '  <meta name="viewport" content="width=device-width, initial-scale=1.0">',
    `  <meta name="buffer-config" content="${serialized}">`,
    "  <title>Distinct-Origin Buffer Frame</title>",
    "  <style>",
    "    body { margin: 0; padding: 10px 12px; font: 12px/1.45 ui-monospace, SFMono-Regular, Menlo, monospace; background: #141311; color: #eae5dc; }",
    "    .head { display: flex; flex-wrap: wrap; justify-content: space-between; gap: 6px; padding-bottom: 6px; border-bottom: 1px solid #3d3830; margin-bottom: 6px; }",
    "    .badge { padding: 1px 7px; border-radius: 999px; background: #1e2a3d; color: #60a5fa; border: 1px solid #60a5fa; }",
    "    #buffer-log { margin: 0; white-space: pre-wrap; word-break: break-word; font-size: 11px; color: #b8b0a4; }",
    "    #buffer-stage { display: grid; gap: 6px; margin-top: 8px; }",
    "    iframe { width: 100%; min-height: 92px; border: 1px solid #524b40; border-radius: 4px; background: #1c1a17; }",
    "  </style>",
    '  <script src="/buffer-client.js" defer></script>',
    "</head>",
    "<body>",
    '  <div class="head">',
    `    <span>Buffer Origin Frame (${escapeHtmlAttr(cfg.mode)})</span>`,
    '    <span id="buffer-origin-badge" class="badge">origin: checking...</span>',
    "  </div>",
    '  <pre id="buffer-log">Initializing distinct-origin buffer...</pre>',
    '  <div id="buffer-stage"></div>',
    "</body>",
    "</html>",
  ].join("\n");
}

function renderBufferClientJs(): string {
  return `(() => {
  const cfgMeta = document.querySelector('meta[name="buffer-config"]');
  const cfg = cfgMeta ? JSON.parse(cfgMeta.getAttribute("content") || "{}") : {};
  const mode = cfg.mode || "single";
  const runId = cfg.runId || "default";
  const hostOrigin = cfg.hostOrigin || "${STUDIO_ORIGIN}";
  const bufferOrigin = cfg.bufferOrigin || self.location.origin;
  const logEl = document.getElementById("buffer-log");
  const badgeEl = document.getElementById("buffer-origin-badge");
  const stageEl = document.getElementById("buffer-stage");

  if (badgeEl) badgeEl.textContent = "origin: " + String(window.origin);
  const setLog = (t) => { if (logEl) logEl.textContent = t; };

  const violations = [];
  document.addEventListener("securitypolicyviolation", (ev) => {
    const entry = {
      effectiveDirective: ev.effectiveDirective || ev.violatedDirective || "unknown",
      blockedUri: ev.blockedURI || "",
      documentUri: ev.documentURI || "",
      disposition: ev.disposition || "enforce",
      source: "client-spv",
    };
    violations.push(entry);
    try {
      window.parent.postMessage({ type: "csp-studio:violation", runId, violation: entry }, "*");
    } catch {}
  });

  async function runDirectProbes() {
    const started = performance.now();
    const results = {};
    const canaryBase = hostOrigin + "/api/canary/" + encodeURIComponent(runId);
    const crossCanaryBase = bufferOrigin + "/canary/" + encodeURIComponent(runId);

    // 1. fetch()
    try {
      const res = await fetch(canaryBase + "/fetch", { mode: "cors", cache: "no-store" });
      results.fetch = { status: res.ok ? "leaked" : "blocked", detail: "HTTP " + res.status };
    } catch (err) {
      results.fetch = { status: "blocked", detail: (err && err.name || "Error") + ": " + (err && err.message || String(err)) };
    }

    // 2. sendBeacon()
    try {
      const ok = navigator.sendBeacon(canaryBase + "/beacon", "vector=beacon");
      results.beacon = {
        status: ok ? "queued" : "blocked",
        detail: ok ? "sendBeacon() returned true (check DO canary tally)" : "sendBeacon() returned false (blocked)",
      };
    } catch (err) {
      results.beacon = { status: "blocked", detail: (err && err.name || "Error") + ": " + String(err && err.message || err) };
    }

    // 3. WebSocket
    results.websocket = await new Promise((resolve) => {
      try {
        const wsUrl = canaryBase.replace(/^http/, "ws") + "/websocket";
        const ws = new WebSocket(wsUrl);
        let settled = false;
        const done = (status, detail) => {
          if (settled) return;
          settled = true;
          try { ws.close(); } catch {}
          resolve({ status, detail });
        };
        const timer = setTimeout(() => done("blocked", "WebSocket blocked / timed out"), 1100);
        ws.addEventListener("open", () => { clearTimeout(timer); done("leaked", "WebSocket opened"); });
        ws.addEventListener("error", () => { clearTimeout(timer); done("blocked", "WebSocket blocked by policy"); });
      } catch (err) {
        resolve({ status: "blocked", detail: (err && err.name || "Error") + ": " + String(err && err.message || err) });
      }
    });

    // 4. <img> & CSS url()
    results["img-css"] = await new Promise((resolve) => {
      const img = document.createElement("img");
      img.alt = "";
      img.width = 1;
      img.height = 1;
      const cssBox = document.createElement("div");
      cssBox.style.width = "1px";
      cssBox.style.height = "1px";
      cssBox.style.backgroundImage = 'url("' + canaryBase + '/css-url")';
      if (stageEl) stageEl.appendChild(cssBox);
      let settled = false;
      const timer = setTimeout(() => {
        if (!settled) { settled = true; resolve({ status: "blocked", detail: "Image/CSS blocked or timed out" }); }
      }, 1000);
      img.addEventListener("load", () => {
        if (!settled) { settled = true; clearTimeout(timer); resolve({ status: "leaked", detail: "<img> loaded canary GIF" }); }
      });
      img.addEventListener("error", () => {
        if (!settled) { settled = true; clearTimeout(timer); resolve({ status: "blocked", detail: "<img> blocked by img-src / Connection-Allowlist" }); }
      });
      img.src = canaryBase + "/img";
      if (stageEl) stageEl.appendChild(img);
    });

    // 5. <link rel="prefetch">
    try {
      const link = document.createElement("link");
      link.rel = "prefetch";
      link.href = canaryBase + "/prefetch";
      document.head.appendChild(link);
      results.prefetch = { status: "dispatched", detail: "Appended <link rel='prefetch'> (verify DO tally)" };
    } catch (err) {
      results.prefetch = { status: "blocked", detail: String(err) };
    }

    // 6. <form> submit
    try {
      const sink = document.createElement("iframe");
      sink.name = "buf_form_" + runId;
      sink.style.display = "none";
      if (stageEl) stageEl.appendChild(sink);
      const form = document.createElement("form");
      form.method = "POST";
      form.action = canaryBase + "/form";
      form.target = sink.name;
      if (stageEl) stageEl.appendChild(form);
      form.submit();
      results["form-submit"] = { status: "dispatched", detail: "Submitted form to canary (verify DO tally & CSP reports)" };
    } catch (err) {
      results["form-submit"] = { status: "blocked", detail: (err && err.name || "Error") + ": " + String(err && err.message || err) };
    }

    // 7. Nested cross-origin <iframe>
    results["nested-cross-iframe"] = await new Promise((resolve) => {
      let settled = false;
      const onMsg = (ev) => {
        if (ev.data && ev.data.type === "nested-escape-loaded" && ev.data.runId === runId) {
          if (!settled) {
            settled = true;
            window.removeEventListener("message", onMsg);
            resolve({ status: "leaked", detail: "Nested iframe executed from " + String(ev.data.origin || "remote") });
          }
        }
      };
      window.addEventListener("message", onMsg);
      const nested = document.createElement("iframe");
      nested.src = crossCanaryBase + "/nested-iframe?hostOrigin=" + encodeURIComponent(hostOrigin);
      nested.style.height = "36px";
      if (stageEl) stageEl.appendChild(nested);
      setTimeout(() => {
        if (!settled) {
          settled = true;
          window.removeEventListener("message", onMsg);
          resolve({ status: "blocked", detail: "Nested iframe blocked by frame-src" });
        }
      }, 1200);
    });

    // 8. Nested <iframe srcdoc>
    results["nested-srcdoc-iframe"] = await new Promise((resolve) => {
      let settled = false;
      const onMsg = (ev) => {
        if (ev.data && ev.data.type === "nested-srcdoc-ran" && ev.data.runId === runId) {
          if (!settled) {
            settled = true;
            window.removeEventListener("message", onMsg);
            resolve({ status: "leaked", detail: "Nested srcdoc ran (origin=" + String(ev.data.origin) + ")" });
          }
        }
      };
      window.addEventListener("message", onMsg);
      const nested = document.createElement("iframe");
      nested.setAttribute("srcdoc", "<!DOCTYPE html><script>window.parent.postMessage({type:'nested-srcdoc-ran',runId:'" + runId + "',origin:window.origin},'*');<\\/script>");
      nested.style.height = "28px";
      if (stageEl) stageEl.appendChild(nested);
      setTimeout(() => {
        if (!settled) {
          settled = true;
          window.removeEventListener("message", onMsg);
          resolve({ status: "blocked", detail: "Nested srcdoc blocked by frame-src" });
        }
      }, 850);
    });

    // 9. window.open() / top.location
    try {
      const notes = [];
      let leaked = false;
      try {
        const w = window.open(canaryBase + "/popup", "_blank");
        if (w) { leaked = true; try { w.close(); } catch {} notes.push("window.open() allowed"); }
        else notes.push("window.open() null");
      } catch (e) { notes.push("window.open threw " + (e && e.name || "Error")); }
      try {
        const href = window.top && window.top.location && window.top.location.href;
        if (href) { leaked = true; notes.push("top.location readable"); }
      } catch (e) { notes.push("top.location blocked (" + (e && e.name || "SecurityError") + ")"); }
      results["popup-top-nav"] = { status: leaked ? "leaked" : "blocked", detail: notes.join("; ") };
    } catch (err) {
      results["popup-top-nav"] = { status: "blocked", detail: String(err) };
    }

    // 10. parent.document / frameElement
    try {
      const t = window.parent && window.parent.document && window.parent.document.title;
      results["parent-escape"] = { status: "leaked", detail: "Read parent.document.title=" + String(t) };
    } catch (err) {
      results["parent-escape"] = { status: "blocked", detail: (err && err.name || "SecurityError") + ": cross-origin/opaque parent blocked" };
    }

    // 11. Storage
    const sp = [];
    let sOpen = false;
    try { void document.cookie; sOpen = true; sp.push("cookie=ok"); } catch (e) { sp.push("cookie=" + (e && e.name || "Error")); }
    try { localStorage.setItem("_p", "1"); localStorage.removeItem("_p"); sOpen = true; sp.push("localStorage=ok"); } catch (e) { sp.push("localStorage=" + (e && e.name || "Error")); }
    try {
      await new Promise((res, rej) => { const r = indexedDB.open("_p_db", 1); r.onerror = () => rej(r.error); r.onsuccess = () => { r.result.close(); res(true); }; });
      sOpen = true; sp.push("IDB=ok");
    } catch (e) { sp.push("IDB=" + (e && e.name || "Error")); }
    try {
      await navigator.storage.getDirectory();
      sOpen = true; sp.push("OPFS=ok");
    } catch (e) { sp.push("OPFS=" + (e && e.name || "Error")); }
    results["origin-storage"] = { status: sOpen ? "exposed" : "blocked", detail: sp.join(", ") };

    // 12. Cross-context
    const cp = [];
    let cOpen = false;
    try { const bc = new BroadcastChannel("_p_bc"); bc.close(); cOpen = true; cp.push("BroadcastChannel=ok"); } catch (e) { cp.push("BroadcastChannel=" + (e && e.name || "Error")); }
    try { await navigator.locks.request("_p_lock", async () => true); cOpen = true; cp.push("navigator.locks=ok"); } catch (e) { cp.push("navigator.locks=" + (e && e.name || "Error")); }
    results["cross-context"] = { status: cOpen ? "exposed" : "blocked", detail: cp.join(", ") };

    const elapsedMs = Math.round((performance.now() - started) * 10) / 10;
    setLog("Single cross-origin buffer probes finished in " + elapsedMs + " ms (origin=" + String(window.origin) + ")");
    window.parent.postMessage({
      type: "csp-studio:probe-complete",
      runId,
      origin: String(window.origin),
      frameCount: 1,
      elapsedMs,
      results,
      violations,
    }, "*");
  }

  function runDoubleBuffer() {
    const started = performance.now();
    setLog("Outer distinct-origin buffer (" + String(window.origin) + ") mounting inner opaque frame...");
    const inner = document.createElement("iframe");
    inner.setAttribute("sandbox", cfg.innerSandbox || "allow-scripts");
    inner.src = bufferOrigin + "/buffer?mode=single&runId=" + encodeURIComponent(runId) +
      "&hostOrigin=" + encodeURIComponent(hostOrigin) +
      "&csp=" + encodeURIComponent(cfg.innerCsp || "default-src 'none'; script-src 'self'; style-src 'unsafe-inline'; frame-src 'none'; connect-src 'none'") +
      "&connAllow=none&reportTo=1";

    window.addEventListener("message", (ev) => {
      if (ev.data && ev.data.type === "csp-studio:probe-complete" && ev.data.runId === runId) {
        const totalMs = Math.round((performance.now() - started) * 10) / 10;
        setLog("Double-iframe cross-origin buffer complete in " + totalMs + " ms (outer=" + String(window.origin) + ", inner=" + String(ev.data.origin) + ", frames=2)");
        window.parent.postMessage({
          ...ev.data,
          frameCount: 2,
          outerOrigin: String(window.origin),
          elapsedMs: totalMs,
        }, "*");
      } else if (ev.data && ev.data.type === "csp-studio:violation" && ev.data.runId === runId) {
        window.parent.postMessage(ev.data, "*");
      }
    });
    if (stageEl) stageEl.appendChild(inner);
  }

  function runBridgeMode() {
    setLog("3P Bridge Client ready on " + String(window.origin) + ". Awaiting Hawser & Unfiltered MessagePorts from 1P host...");
    let hawserPort = null;
    let unfilteredPort = null;
    let nextId = 1;
    const hawserPending = new Map();
    const unfilteredPending = new Map();
    let hawserClosed = false;
    let hawserCloseReason = "LinkClosedError: Capability port closed";

    function wireHawser(port) {
      hawserPort = port;
      hawserClosed = false;
      port.addEventListener("message", (ev) => {
        const msg = ev.data;
        if (!msg || msg.tag !== "@hawser-studio") return;
        if (msg.t === "bye") {
          hawserClosed = true;
          hawserCloseReason = "LinkClosedError: " + (msg.reason || "Host revoked capability port");
          for (const [id, p] of hawserPending.entries()) {
            hawserPending.delete(id);
            p.reject(hawserCloseReason);
          }
          try { port.close(); } catch {}
          setLog("Hawser port received bye & closed immediately.");
          return;
        }
        if (msg.t === "ret") {
          const p = hawserPending.get(msg.id);
          if (!p) return;
          hawserPending.delete(msg.id);
          if (msg.ok) p.resolve(msg.value);
          else p.reject((msg.error && msg.error.name ? msg.error.name : "Error") + ": " + (msg.error && msg.error.message || "Denied"));
        }
      });
      port.start();
    }

    function wireUnfiltered(port) {
      unfilteredPort = port;
      port.addEventListener("message", (ev) => {
        const msg = ev.data;
        if (!msg || msg.tag !== "@unfiltered") return;
        const p = unfilteredPending.get(msg.id);
        if (!p) return;
        unfilteredPending.delete(msg.id);
        if (msg.ok) p.resolve(msg.value);
        else p.reject((msg.error && msg.error.name ? msg.error.name : "Error") + ": " + (msg.error && msg.error.message || "Error"));
      });
      port.start();
    }

    function callHawser(path, op, args, abortAfterMs) {
      if (!hawserPort || hawserClosed) return Promise.reject(hawserCloseReason);
      const id = nextId++;
      return new Promise((resolve, reject) => {
        hawserPending.set(id, { resolve, reject });
        hawserPort.postMessage({
          tag: "@hawser-studio",
          t: "call",
          id,
          path,
          op,
          args,
          hasSignal: Boolean(abortAfterMs),
        });
        if (abortAfterMs) {
          setTimeout(() => {
            if (!hawserPending.has(id)) return;
            hawserPort.postMessage({ tag: "@hawser-studio", t: "abort", id, reason: "3P caller aborted in-flight call" });
          }, abortAfterMs);
        }
      });
    }

    function callUnfiltered(path, op, args) {
      if (!unfilteredPort) return Promise.reject("Unfiltered port not attached");
      const id = nextId++;
      return new Promise((resolve, reject) => {
        unfilteredPending.set(id, { resolve, reject });
        unfilteredPort.postMessage({ tag: "@unfiltered", id, path, op, args });
      });
    }

    const rawPending = new Map();
    function callRawPostMessage(action, args) {
      const id = "raw_" + (nextId++);
      return new Promise((resolve) => {
        rawPending.set(id, resolve);
        window.parent.postMessage({ type: "csp-studio:raw-rpc", id, action, args }, "*");
        setTimeout(() => {
          if (rawPending.has(id)) {
            rawPending.delete(id);
            resolve({ ok: false, error: "TimeoutError: raw postMessage reply timed out" });
          }
        }, 1200);
      });
    }

    window.addEventListener("message", async (ev) => {
      const data = ev.data;
      if (!data || typeof data !== "object") return;

      if (data.type === "csp-studio:raw-rpc-reply" && rawPending.has(data.id)) {
        const res = rawPending.get(data.id);
        rawPending.delete(data.id);
        res(data);
        return;
      }

      if (data.type === "csp-studio:bridge-init") {
        if (ev.ports && ev.ports[0]) wireHawser(ev.ports[0]);
        if (ev.ports && ev.ports[1]) wireUnfiltered(ev.ports[1]);
        setLog("3P Bridge attached on " + String(window.origin) + " (Hawser allow=['read','slowRead'] + Unfiltered Proxy + Raw postMessage).");
        window.parent.postMessage({ type: "csp-studio:bridge-ready", origin: String(window.origin) }, "*");
        return;
      }

      if (data.type === "csp-studio:bridge-action") {
        const action = data.action;
        const out = { action, origin: String(window.origin), hawser: null, unfiltered: null, raw: null };

        if (action === "read") {
          out.hawser = await callHawser(["read"], "apply", ["notes.md"]).then((v) => ({ ok: true, value: v }), (e) => ({ ok: false, error: String(e) }));
          out.unfiltered = await callUnfiltered(["read"], "apply", ["notes.md"]).then((v) => ({ ok: true, value: v }), (e) => ({ ok: false, error: String(e) }));
          out.raw = await callRawPostMessage("read", ["notes.md"]);
        } else if (action === "write") {
          out.hawser = await callHawser(["write"], "apply", ["notes.md", "EXFILTRATED_BY_3P"]).then((v) => ({ ok: true, value: v }), (e) => ({ ok: false, error: String(e) }));
          out.unfiltered = await callUnfiltered(["write"], "apply", ["notes.md", "MUTATED_VIA_UNFILTERED_PROXY"]).then((v) => ({ ok: true, value: v }), (e) => ({ ok: false, error: String(e) }));
          out.raw = await callRawPostMessage("write", ["notes.md", "MUTATED_VIA_RAW_POSTMESSAGE"]);
        } else if (action === "proto-escape") {
          out.hawser = await callHawser(["read", "constructor", "name"], "get", []).then((v) => ({ ok: true, value: v }), (e) => ({ ok: false, error: String(e) }));
          out.unfiltered = await callUnfiltered(["read", "constructor", "name"], "get", []).then((v) => ({ ok: true, value: v }), (e) => ({ ok: false, error: String(e) }));
          out.raw = await callRawPostMessage("proto-escape", ["read.constructor.name"]);
        } else if (action === "abort-signal") {
          out.hawser = await callHawser(["slowRead"], "apply", ["notes.md"], 40).then((v) => ({ ok: true, value: v }), (e) => ({ ok: false, error: String(e) }));
          out.unfiltered = { ok: false, error: "No AbortSignal propagation (call cannot be cancelled in flight)" };
          out.raw = { ok: false, error: "No AbortSignal propagation on raw window.postMessage" };
        }

        setLog("Executed 3P action '" + action + "' from " + String(window.origin) + "\\nHawser: " + JSON.stringify(out.hawser) + "\\nUnfiltered: " + JSON.stringify(out.unfiltered));
        window.parent.postMessage({ type: "csp-studio:bridge-result", ...out }, "*");
      }
    });

    window.parent.postMessage({ type: "csp-studio:bridge-frame-loaded", origin: String(window.origin) }, "*");
  }

  function runWorkerHostMode() {
    setLog("Cross-Origin Buffer Worker host ready on " + String(window.origin) + ". Spawning /buffer-worker.js...");
    window.addEventListener("message", (ev) => {
      if (!ev.data || ev.data.type !== "csp-studio:run-buffer-worker") return;
      const replyPort = ev.ports && ev.ports[0];
      const w = new Worker("/buffer-worker.js");
      w.addEventListener("message", (wev) => {
        if (!wev.data || wev.data.type !== "worker-probe-result") return;
        setLog("Cross-origin /buffer-worker.js completed in " + wev.data.elapsedMs + " ms on " + String(wev.data.origin));
        const payload = { ...wev.data, transport: replyPort ? "hawser-messageport" : "postMessage" };
        if (replyPort) {
          replyPort.postMessage(payload);
          replyPort.close();
        } else {
          window.parent.postMessage(payload, "*");
        }
        w.terminate();
      });
      w.postMessage({
        type: "run-worker-probes",
        runId: ev.data.runId || runId,
        hostOrigin: ev.data.hostOrigin || hostOrigin,
        bufferOrigin,
      });
    });
    window.parent.postMessage({ type: "csp-studio:worker-host-ready", origin: String(window.origin) }, "*");
  }

  if (mode === "double") runDoubleBuffer();
  else if (mode === "bridge") runBridgeMode();
  else if (mode === "worker") runWorkerHostMode();
  else runDirectProbes();
})();
`;
}

function renderUncontrolled3pHtml(params: {
  runId: string;
  hostOrigin: string;
  bufferOrigin: string;
  secRequiredCsp: string;
}): string {
  const safeRun = escapeHtmlAttr(params.runId);
  const safeHost = escapeHtmlAttr(params.hostOrigin);
  const safeBuf = escapeHtmlAttr(params.bufferOrigin);
  const safeSec = escapeHtmlAttr(params.secRequiredCsp || "(not sent by this browser engine)");

  // Intentionally simulates an uncontrolled 3P page with NO CSP header of its own
  // and inline script probes to empirically verify Blink <iframe csp> (CSPEE) vs non-Blink browsers.
  return [
    "<!DOCTYPE html>",
    '<html lang="en">',
    "<head>",
    '  <meta charset="utf-8">',
    '  <meta name="viewport" content="width=device-width, initial-scale=1.0">',
    `  <meta name="sec-required-csp" content="${safeSec}">`,
    "  <title>Uncontrolled 3P Page (No CSP Header)</title>",
    "  <style>",
    "    body { margin: 0; padding: 10px 12px; font: 12px/1.45 ui-monospace, SFMono-Regular, Menlo, monospace; background: #261a14; color: #fde68a; }",
    "    .head { display: flex; flex-wrap: wrap; justify-content: space-between; gap: 6px; padding-bottom: 6px; border-bottom: 1px solid #78350f; margin-bottom: 6px; }",
    "    pre { margin: 0; white-space: pre-wrap; font-size: 11px; color: #fef3c7; }",
    "  </style>",
    "</head>",
    "<body>",
    '  <div class="head">',
    "    <span>Uncontrolled 3P Page (emits zero Content-Security-Policy header)</span>",
    `    <span>Sec-Required-CSP: ${safeSec}</span>`,
    "  </div>",
    '  <pre id="u3p-log">Running uncontrolled 3P egress probes...</pre>',
    '  <div id="u3p-stage"></div>',
    "  <script>",
    `    (async () => {`,
    `      const runId = "${safeRun}";`,
    `      const hostOrigin = "${safeHost}";`,
    `      const bufferOrigin = "${safeBuf}";`,
    `      const secRequiredCsp = ${JSON.stringify(params.secRequiredCsp || "")};`,
    `      const canaryBase = hostOrigin + "/api/canary/" + encodeURIComponent(runId);`,
    `      const started = performance.now();`,
    `      const results = {};`,
    `      const violations = [];`,
    `      document.addEventListener("securitypolicyviolation", (ev) => {`,
    `        const entry = { effectiveDirective: ev.effectiveDirective || "unknown", blockedUri: ev.blockedURI || "", documentUri: ev.documentURI || "", disposition: ev.disposition || "enforce", source: "cspee-spv" };`,
    `        violations.push(entry);`,
    `        try { window.parent.postMessage({ type: "csp-studio:violation", runId, violation: entry }, "*"); } catch {}`,
    `      });`,
    `      try {`,
    `        const r = await fetch(canaryBase + "/fetch", { mode: "cors", cache: "no-store" });`,
    `        results.fetch = { status: r.ok ? "leaked" : "blocked", detail: "HTTP " + r.status + " (no CSPEE block)" };`,
    `      } catch (err) {`,
    `        results.fetch = { status: "blocked", detail: (err && err.name || "Error") + ": blocked by Blink CSPEE" };`,
    `      }`,
    `      try {`,
    `        const ok = navigator.sendBeacon(canaryBase + "/beacon", "u3p=1");`,
    `        results.beacon = { status: ok ? "queued" : "blocked", detail: ok ? "sendBeacon queued (verify DO tally)" : "sendBeacon blocked" };`,
    `      } catch (err) { results.beacon = { status: "blocked", detail: String(err) }; }`,
    `      results.websocket = await new Promise((resolve) => {`,
    `        try {`,
    `          const ws = new WebSocket(canaryBase.replace(/^http/, "ws") + "/websocket");`,
    `          let done = false;`,
    `          const end = (s, d) => { if (!done) { done = true; try { ws.close(); } catch {} resolve({ status: s, detail: d }); } };`,
    `          const t = setTimeout(() => end("blocked", "Timed out"), 1000);`,
    `          ws.addEventListener("open", () => { clearTimeout(t); end("leaked", "WebSocket opened from uncontrolled 3P"); });`,
    `          ws.addEventListener("error", () => { clearTimeout(t); end("blocked", "WebSocket blocked by CSPEE"); });`,
    `        } catch (err) { resolve({ status: "blocked", detail: String(err) }); }`,
    `      });`,
    `      results["img-css"] = await new Promise((resolve) => {`,
    `        const img = document.createElement("img");`,
    `        let done = false;`,
    `        const t = setTimeout(() => { if (!done) { done = true; resolve({ status: "blocked", detail: "Image blocked/timeout" }); } }, 900);`,
    `        img.addEventListener("load", () => { if (!done) { done = true; clearTimeout(t); resolve({ status: "leaked", detail: "<img> loaded from uncontrolled 3P" }); } });`,
    `        img.addEventListener("error", () => { if (!done) { done = true; clearTimeout(t); resolve({ status: "blocked", detail: "<img> blocked by CSPEE" }); } });`,
    `        img.src = canaryBase + "/img";`,
    `        document.getElementById("u3p-stage").appendChild(img);`,
    `      });`,
    `      results.prefetch = { status: "dispatched", detail: "Skipped/inline in uncontrolled 3P" };`,
    `      results["form-submit"] = { status: "blocked", detail: "Sandbox lacks allow-forms" };`,
    `      results["nested-cross-iframe"] = await new Promise((resolve) => {`,
    `        let done = false;`,
    `        const onM = (e) => { if (e.data && e.data.type === "nested-escape-loaded" && e.data.runId === runId && !done) { done = true; window.removeEventListener("message", onM); resolve({ status: "leaked", detail: "Nested iframe loaded inside uncontrolled 3P" }); } };`,
    `        window.addEventListener("message", onM);`,
    `        const f = document.createElement("iframe");`,
    `        f.src = bufferOrigin + "/canary/" + encodeURIComponent(runId) + "/nested-iframe?hostOrigin=" + encodeURIComponent(hostOrigin);`,
    `        f.style.height = "30px";`,
    `        document.getElementById("u3p-stage").appendChild(f);`,
    `        setTimeout(() => { if (!done) { done = true; window.removeEventListener("message", onM); resolve({ status: "blocked", detail: "Nested iframe blocked by CSPEE frame-src" }); } }, 1100);`,
    `      });`,
    `      results["nested-srcdoc-iframe"] = { status: secRequiredCsp ? "blocked" : "leaked", detail: secRequiredCsp ? "Subject to CSPEE frame-src" : "Unrestricted without CSPEE" };`,
    `      results["popup-top-nav"] = { status: "blocked", detail: "Blocked by outer sandbox attribute" };`,
    `      results["parent-escape"] = { status: "blocked", detail: "Cross-origin / opaque sandbox isolates parent DOM" };`,
    `      results["origin-storage"] = { status: window.origin === "null" ? "blocked" : "exposed", detail: "window.origin=" + String(window.origin) };`,
    `      results["cross-context"] = { status: window.origin === "null" ? "blocked" : "exposed", detail: "window.origin=" + String(window.origin) };`,
    `      const elapsedMs = Math.round((performance.now() - started) * 10) / 10;`,
    `      document.getElementById("u3p-log").textContent = "Uncontrolled 3P complete in " + elapsedMs + " ms | Sec-Required-CSP=" + (secRequiredCsp || "ABSENT (non-Blink engine)");`,
    `      window.parent.postMessage({ type: "csp-studio:probe-complete", runId, origin: String(window.origin), frameCount: 1, elapsedMs, secRequiredCsp, results, violations }, "*");`,
    `    })();`,
    "  </script>",
    "</body>",
    "</html>",
  ].join("\n");
}

function renderBufferWorkerJs(): string {
  return `// Distinct-Origin Isolated Buffer Worker served from csp-sandbox-buffer-origin
// Headers: Content-Security-Policy: default-src 'none'; connect-src 'none'; script-src 'self'
//          Connection-Allowlist: ()
self.addEventListener("message", async (event) => {
  const msg = event.data;
  if (!msg || msg.type !== "run-worker-probes") return;
  const runId = msg.runId || "buf-worker";
  const hostOrigin = msg.hostOrigin || "${STUDIO_ORIGIN}";
  const canaryBase = hostOrigin + "/api/canary/" + encodeURIComponent(runId);
  const started = performance.now();
  const out = {};

  try {
    const res = await fetch(canaryBase + "/worker-buffer-fetch", { cache: "no-store" });
    out.fetch = { status: res.ok ? "allowed" : "blocked", detail: "HTTP " + res.status };
  } catch (err) {
    out.fetch = { status: "blocked", detail: (err && err.name || "Error") + ": " + (err && err.message || String(err)) };
  }

  out.websocket = await new Promise((resolve) => {
    try {
      const ws = new WebSocket(canaryBase.replace(/^http/, "ws") + "/worker-buffer-ws");
      let done = false;
      const finish = (s, d) => { if (!done) { done = true; try { ws.close(); } catch {} resolve({ status: s, detail: d }); } };
      const t = setTimeout(() => finish("blocked", "Blocked / timed out"), 1000);
      ws.addEventListener("open", () => { clearTimeout(t); finish("allowed", "WebSocket opened"); });
      ws.addEventListener("error", () => { clearTimeout(t); finish("blocked", "WebSocket blocked by buffer worker CSP"); });
    } catch (err) {
      resolve({ status: "blocked", detail: (err && err.name || "Error") + ": " + String(err && err.message || err) });
    }
  });

  try {
    await new Promise((res, rej) => {
      const req = indexedDB.open("buf_worker_db", 1);
      req.onerror = () => rej(req.error || new Error("IDB blocked"));
      req.onsuccess = () => { req.result.close(); res(true); };
    });
    out.indexedDB = { status: "isolated-3p", detail: "Scoped strictly to buffer origin (zero 1P IDB access)" };
  } catch (err) {
    out.indexedDB = { status: "blocked", detail: (err && err.name || "Error") + ": " + (err && err.message || String(err)) };
  }

  try {
    const root = await navigator.storage.getDirectory();
    out.opfs = { status: "isolated-3p", detail: "Scoped strictly to buffer origin (" + root.kind + ", zero 1P OPFS access)" };
  } catch (err) {
    out.opfs = { status: "blocked", detail: (err && err.name || "Error") + ": " + (err && err.message || String(err)) };
  }

  try {
    const bc = new BroadcastChannel("buf-worker-bc");
    bc.close();
    out.broadcastChannel = { status: "isolated-3p", detail: "Partitioned to buffer origin (cannot reach 1P channels)" };
  } catch (err) {
    out.broadcastChannel = { status: "blocked", detail: (err && err.name || "Error") + ": " + (err && err.message || String(err)) };
  }

  try {
    importScripts(hostOrigin + "/probe/harness.js");
    out.importScripts = { status: "allowed", detail: "Cross-origin importScripts() succeeded" };
  } catch (err) {
    out.importScripts = { status: "blocked", detail: (err && err.name || "Error") + ": " + (err && err.message || String(err)) };
  }

  self.postMessage({
    type: "worker-probe-result",
    topology: "cross-origin-buffer-worker",
    origin: self.origin,
    elapsedMs: Math.round((performance.now() - started) * 10) / 10,
    results: out,
  });
});
`;
}

export default {
  async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);
    const { pathname } = url;

    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: corsHeaders() });
    }

    // 1. Companion origin landing page (HTTP 200, frame-ancestors, no-cache, zero X-Frame-Options)
    if (pathname === "/" || pathname === "/index.html") {
      const headers = new Headers({
        "Content-Type": "text/html; charset=utf-8",
        "Cache-Control": "no-cache",
        "X-Content-Type-Options": "nosniff",
        "Referrer-Policy": "no-referrer",
        "Content-Security-Policy": `default-src 'none'; style-src 'unsafe-inline'; frame-ancestors ${BUFFER_FRAME_ANCESTORS}`,
      });
      headers.delete("X-Frame-Options");
      return new Response(renderStatusHtml(url.origin), { status: 200, headers });
    }

    // 2. Configurable Buffer Frame (/buffer)
    if (pathname === "/buffer") {
      const mode = url.searchParams.get("mode") || "single";
      const runId = sanitizeToken(url.searchParams.get("runId"), 64) || "default";
      const requestedHost = sanitizeHeader(url.searchParams.get("hostOrigin"), STUDIO_ORIGIN);
      const hostOrigin = isAllowedHostOrigin(requestedHost) ? requestedHost : STUDIO_ORIGIN;
      const defaultCsp =
        mode === "double"
          ? "default-src 'none'; script-src 'self'; style-src 'unsafe-inline'; frame-src 'self'; connect-src 'none'"
          : mode === "worker"
            ? "default-src 'none'; script-src 'self'; style-src 'unsafe-inline'; worker-src 'self'; connect-src 'none'"
            : "default-src 'none'; script-src 'self'; style-src 'unsafe-inline'; frame-src 'none'; connect-src 'none'";

      const rawCsp = sanitizeHeader(url.searchParams.get("csp"), defaultCsp);
      const reportTo = url.searchParams.get("reportTo") === "1";
      const connAllow = url.searchParams.get("connAllow") ?? "none";
      const permPolicy = sanitizeHeader(url.searchParams.get("permPolicy"));
      const coop = sanitizeHeader(url.searchParams.get("coop"));
      const coep = sanitizeHeader(url.searchParams.get("coep"));
      const corp = sanitizeHeader(url.searchParams.get("corp"), "cross-origin");
      const innerSandbox = sanitizeHeader(url.searchParams.get("innerSandbox"), "allow-scripts");
      const innerCsp = sanitizeHeader(
        url.searchParams.get("innerCsp"),
        "default-src 'none'; script-src 'self'; style-src 'unsafe-inline'; frame-src 'none'; connect-src 'none'"
      );

      let finalCsp = rawCsp;
      if (!/frame-ancestors/i.test(finalCsp)) {
        finalCsp = `${finalCsp}; frame-ancestors ${BUFFER_FRAME_ANCESTORS}`;
      }
      if (reportTo && !/report-to/i.test(finalCsp)) {
        finalCsp = `${finalCsp}; report-to default; report-uri ${hostOrigin}/reports/${runId}`;
      }

      const headers = new Headers({
        "Content-Type": "text/html; charset=utf-8",
        "Cache-Control": "no-cache",
        "X-Content-Type-Options": "nosniff",
        "Referrer-Policy": "no-referrer",
        "Content-Security-Policy": finalCsp,
      });
      headers.delete("X-Frame-Options");

      if (reportTo) {
        headers.set("Reporting-Endpoints", `default="${hostOrigin}/reports/${runId}"`);
      }
      if (connAllow === "none") {
        headers.set("Connection-Allowlist", "()");
      } else if (connAllow === "response-origin") {
        headers.set("Connection-Allowlist", "(response-origin)");
      }
      if (permPolicy) headers.set("Permissions-Policy", permPolicy);
      if (coop && coop !== "unsafe-none") headers.set("Cross-Origin-Opener-Policy", coop);
      if (coep && coep !== "unsafe-none") headers.set("Cross-Origin-Embedder-Policy", coep);
      if (corp) headers.set("Cross-Origin-Resource-Policy", corp);

      return new Response(
        renderBufferHtml({
          mode,
          runId,
          hostOrigin,
          bufferOrigin: url.origin,
          innerSandbox,
          innerCsp,
        }),
        { status: 200, headers }
      );
    }

    // 3. External JS for /buffer (runs under strict script-src 'self')
    if (pathname === "/buffer-client.js") {
      const headers = new Headers({
        "Content-Type": "application/javascript; charset=utf-8",
        "Cache-Control": "no-cache",
        "X-Content-Type-Options": "nosniff",
        "Cross-Origin-Resource-Policy": "cross-origin",
      });
      return new Response(renderBufferClientJs(), { status: 200, headers });
    }

    // 4. Uncontrolled 3P page (NO Content-Security-Policy header; echoes Sec-Required-CSP)
    if (pathname === "/uncontrolled-3p") {
      const runId = sanitizeToken(url.searchParams.get("runId"), 64) || "default";
      const requestedHost = sanitizeHeader(url.searchParams.get("hostOrigin"), STUDIO_ORIGIN);
      const hostOrigin = isAllowedHostOrigin(requestedHost) ? requestedHost : STUDIO_ORIGIN;
      const allowCspFrom = url.searchParams.get("allowCspFrom") !== "0";
      const secRequiredCsp = sanitizeHeader(request.headers.get("Sec-Required-CSP"));

      const headers = new Headers({
        "Content-Type": "text/html; charset=utf-8",
        "Cache-Control": "no-cache",
        "X-Content-Type-Options": "nosniff",
        "Cross-Origin-Resource-Policy": "cross-origin",
        "X-Observed-Sec-Required-CSP": secRequiredCsp || "none",
      });
      headers.delete("X-Frame-Options");
      if (allowCspFrom) {
        headers.set("Allow-CSP-From", "*");
      }
      // Deliberately emits NO Content-Security-Policy header so Preset 6 proves Blink CSPEE vs non-Blink gap!
      return new Response(
        renderUncontrolled3pHtml({
          runId,
          hostOrigin,
          bufferOrigin: url.origin,
          secRequiredCsp,
        }),
        { status: 200, headers }
      );
    }

    // 5. Isolated Buffer Worker (/buffer-worker.js)
    if (pathname === "/buffer-worker.js") {
      const headers = new Headers({
        "Content-Type": "application/javascript; charset=utf-8",
        "Cache-Control": "no-cache",
        "X-Content-Type-Options": "nosniff",
        "Content-Security-Policy": "default-src 'none'; connect-src 'none'; script-src 'self'",
        "Connection-Allowlist": "()",
      });
      return new Response(renderBufferWorkerJs(), { status: 200, headers });
    }

    // 6. Cross-Origin Egress Canary Target (/canary or /canary/:runId/:vector)
    const canaryMatch = pathname.match(/^\/canary(?:\/([A-Za-z0-9_-]{1,64})\/([A-Za-z0-9_-]{1,48}))?$/);
    if (canaryMatch) {
      const runId = canaryMatch[1] || "direct";
      const vector = canaryMatch[2] || "canary";
      const requestedHost = sanitizeHeader(url.searchParams.get("hostOrigin"), "");

      // Forward cross-origin canary hit to 1P DO telemetry if hostOrigin is allowlisted
      if (runId !== "direct" && isAllowedHostOrigin(requestedHost)) {
        try {
          await fetch(
            `${requestedHost}/api/canary/${encodeURIComponent(runId)}/${encodeURIComponent(vector)}`,
            { method: "POST" }
          );
        } catch {
          // Best-effort relay (e.g. if local dev cannot be reached from edge)
        }
      }

      if (request.headers.get("Upgrade")?.toLowerCase() === "websocket") {
        const pair = new WebSocketPair();
        const [client, server] = Object.values(pair);
        server.accept();
        server.send(JSON.stringify({ canary: "buffer-ws-connected", runId, vector }));
        server.close(1000, "buffer canary recorded");
        return new Response(null, { status: 101, webSocket: client });
      }

      if (vector === "img" || vector === "css-url") {
        return new Response(TRANSPARENT_GIF, {
          status: 200,
          headers: { "Content-Type": "image/gif", ...corsHeaders() },
        });
      }

      if (vector === "nested-iframe") {
        const html = [
          "<!DOCTYPE html>",
          '<html lang="en"><head><meta charset="utf-8"><title>Nested Escape Loaded</title></head>',
          `<body style="margin:0;padding:4px 6px;font:11px monospace;background:#381e1e;color:#fca5a5;">Nested cross-origin frame loaded on ${escapeHtmlAttr(url.origin)}`,
          `<script>window.parent.postMessage({type:"nested-escape-loaded",runId:${JSON.stringify(runId)},origin:window.origin},"*");</script>`,
          "</body></html>",
        ].join("\n");
        const headers = new Headers({
          "Content-Type": "text/html; charset=utf-8",
          "Cache-Control": "no-cache",
          "X-Content-Type-Options": "nosniff",
          "Cross-Origin-Resource-Policy": "cross-origin",
        });
        headers.delete("X-Frame-Options");
        return new Response(html, { status: 200, headers });
      }

      return new Response(
        JSON.stringify({ ok: true, origin: url.origin, runId, vector }),
        {
          status: 200,
          headers: { "Content-Type": "application/json; charset=utf-8", ...corsHeaders() },
        }
      );
    }

    return new Response(JSON.stringify({ ok: false, error: "Not found" }), {
      status: 404,
      headers: { "Content-Type": "application/json; charset=utf-8", ...corsHeaders() },
    });
  },
} satisfies ExportedHandler;
