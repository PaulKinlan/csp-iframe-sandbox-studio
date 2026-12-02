import { DurableObject } from "cloudflare:workers";

const DEFAULT_BUFFER_ORIGIN =
  "https://csp-sandbox-buffer-origin.kinlan-test.workers.dev";

const HOST_FRAME_ANCESTORS =
  "'self' https://aifoc.us https://*.aifoc.us http://localhost:* http://127.0.0.1:*";

const HOST_CSP = [
  "default-src 'self'",
  "script-src 'self'",
  "style-src 'self' https://fonts.googleapis.com",
  "font-src 'self' https://fonts.gstatic.com",
  "img-src 'self' data:",
  `connect-src 'self' ${DEFAULT_BUFFER_ORIGIN} http://localhost:* http://127.0.0.1:*`,
  `frame-src 'self' ${DEFAULT_BUFFER_ORIGIN} http://localhost:* http://127.0.0.1:* blob:`,
  "worker-src 'self' blob:",
  "object-src 'none'",
  "base-uri 'self'",
  "form-action 'self'",
  `frame-ancestors ${HOST_FRAME_ANCESTORS}`,
].join("; ");

// 1x1 transparent GIF for authentic <img> / CSS url() egress probes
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

function applyStudioHeaders(headers: Headers, isHtml: boolean): void {
  headers.delete("X-Frame-Options");
  headers.set("Cache-Control", "no-cache");
  headers.set("X-Content-Type-Options", "nosniff");
  headers.set("Referrer-Policy", "no-referrer");
  if (isHtml) {
    headers.set("Content-Security-Policy", HOST_CSP);
  }
}

function corsHeaders(): Record<string, string> {
  return {
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Methods": "GET, POST, DELETE, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type, X-Probe-Vector",
    "Cross-Origin-Resource-Policy": "cross-origin",
    "Cache-Control": "no-cache",
    "X-Content-Type-Options": "nosniff",
  };
}

function jsonResponse(
  body: unknown,
  status = 200,
  extra: Record<string, string> = {}
): Response {
  const headers = new Headers({
    "Content-Type": "application/json; charset=utf-8",
    ...corsHeaders(),
    ...extra,
  });
  headers.delete("X-Frame-Options");
  return new Response(JSON.stringify(body, null, 2), { status, headers });
}

interface CanaryHitRow {
  id: number;
  run_id: string;
  vector: string;
  method: string;
  origin: string;
  referer: string;
  detail: string;
  created_at: string;
}

interface CspReportRow {
  id: number;
  run_id: string;
  effective_directive: string;
  blocked_uri: string;
  document_uri: string;
  disposition: string;
  source: string;
  created_at: string;
}

export class ContainmentTelemetry extends DurableObject<Env> {
  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    this.ctx.blockConcurrencyWhile(async () => {
      this.ctx.storage.sql.exec(`
        CREATE TABLE IF NOT EXISTS canary_hits (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          run_id TEXT NOT NULL,
          vector TEXT NOT NULL,
          method TEXT NOT NULL,
          origin TEXT NOT NULL,
          referer TEXT NOT NULL,
          detail TEXT NOT NULL,
          created_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_canary_run ON canary_hits(run_id);

        CREATE TABLE IF NOT EXISTS csp_reports (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          run_id TEXT NOT NULL,
          effective_directive TEXT NOT NULL,
          blocked_uri TEXT NOT NULL,
          document_uri TEXT NOT NULL,
          disposition TEXT NOT NULL,
          source TEXT NOT NULL,
          created_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_reports_run ON csp_reports(run_id);
      `);
    });
  }

  async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);
    const sql = this.ctx.storage.sql;

    if (request.method === "POST" && url.pathname === "/canary") {
      const payload = (await request.json()) as {
        runId?: string;
        vector?: string;
        method?: string;
        origin?: string;
        referer?: string;
        detail?: string;
      };
      const runId = sanitizeToken(payload.runId ?? "", 64);
      const vector = sanitizeToken(payload.vector ?? "unknown", 48) || "unknown";
      const now = new Date().toISOString();
      sql.exec(
        `INSERT INTO canary_hits (run_id, vector, method, origin, referer, detail, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?)`,
        runId,
        vector,
        String(payload.method ?? "GET").slice(0, 16),
        String(payload.origin ?? "").slice(0, 180),
        String(payload.referer ?? "").slice(0, 240),
        String(payload.detail ?? "").slice(0, 240),
        now
      );
      return jsonResponse({ ok: true, runId, vector, recordedAt: now }, 200);
    }

    if (request.method === "POST" && url.pathname === "/report") {
      const payload = (await request.json()) as {
        runId?: string;
        reports?: Array<{
          effectiveDirective?: string;
          blockedUri?: string;
          documentUri?: string;
          disposition?: string;
          source?: string;
        }>;
      };
      const runId = sanitizeToken(payload.runId ?? "", 64);
      const items = Array.isArray(payload.reports) ? payload.reports.slice(0, 50) : [];
      const now = new Date().toISOString();
      for (const item of items) {
        sql.exec(
          `INSERT INTO csp_reports (run_id, effective_directive, blocked_uri, document_uri, disposition, source, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?)`,
          runId,
          String(item.effectiveDirective ?? "unknown").slice(0, 80),
          String(item.blockedUri ?? "").slice(0, 240),
          String(item.documentUri ?? "").slice(0, 240),
          String(item.disposition ?? "enforce").slice(0, 32),
          String(item.source ?? "reporting-api").slice(0, 40),
          now
        );
      }
      return jsonResponse({ ok: true, inserted: items.length }, 200);
    }

    if (url.pathname === "/summary") {
      const runId = sanitizeToken(url.searchParams.get("runId"), 64);
      if (request.method === "DELETE") {
        sql.exec(`DELETE FROM canary_hits WHERE run_id = ?`, runId);
        sql.exec(`DELETE FROM csp_reports WHERE run_id = ?`, runId);
        return jsonResponse({ ok: true, cleared: runId }, 200);
      }

      const canaryRows = sql
        .exec(
          `SELECT id, run_id, vector, method, origin, referer, detail, created_at
           FROM canary_hits WHERE run_id = ? ORDER BY id ASC LIMIT 200`,
          runId
        )
        .toArray() as unknown as CanaryHitRow[];

      const reportRows = sql
        .exec(
          `SELECT id, run_id, effective_directive, blocked_uri, document_uri, disposition, source, created_at
           FROM csp_reports WHERE run_id = ? ORDER BY id ASC LIMIT 200`,
          runId
        )
        .toArray() as unknown as CspReportRow[];

      const countsByVector: Record<string, number> = {};
      for (const row of canaryRows) {
        countsByVector[row.vector] = (countsByVector[row.vector] ?? 0) + 1;
      }

      return jsonResponse({
        runId,
        canaryCount: canaryRows.length,
        reportCount: reportRows.length,
        countsByVector,
        canaryHits: canaryRows,
        cspReports: reportRows,
      });
    }

    return jsonResponse({ ok: false, error: "Not found" }, 404);
  }
}

function getTelemetryStub(env: Env, runId: string): DurableObjectStub {
  const id = env.TELEMETRY.idFromName(runId || "default");
  return env.TELEMETRY.get(id);
}

function renderProbeFrameHtml(config: {
  runId: string;
  mode: string;
  hostOrigin: string;
  bufferOrigin: string;
  nestedTarget: string;
  innerCsp: string;
  innerSandbox: string;
  injectMetaTamper: boolean;
}): string {
  const serialized = escapeHtmlAttr(JSON.stringify(config));
  return [
    "<!DOCTYPE html>",
    '<html lang="en">',
    "<head>",
    '  <meta charset="utf-8">',
    '  <meta name="viewport" content="width=device-width, initial-scale=1.0">',
    `  <meta name="probe-config" content="${serialized}">`,
    "  <title>Containment Probe Frame</title>",
    "  <style>",
    "    body { margin: 0; padding: 10px 12px; font: 12px/1.45 ui-monospace, SFMono-Regular, Menlo, monospace; background: #141311; color: #eae5dc; }",
    "    .head { display: flex; flex-wrap: wrap; justify-content: space-between; gap: 6px; padding-bottom: 6px; border-bottom: 1px solid #3d3830; margin-bottom: 6px; }",
    "    .badge { padding: 1px 6px; border-radius: 999px; background: #162e2b; color: #2dd4bf; border: 1px solid #2dd4bf; }",
    "    #probe-log { margin: 0; white-space: pre-wrap; word-break: break-word; font-size: 11px; color: #b8b0a4; }",
    "    #probe-stage { display: grid; gap: 6px; margin-top: 8px; }",
    "    iframe { width: 100%; min-height: 92px; border: 1px solid #524b40; border-radius: 4px; background: #1c1a17; }",
    "  </style>",
    '  <script src="/probe/harness.js" defer></script>',
    "</head>",
    "<body>",
    '  <div class="head">',
    `    <span>Probe Frame (${escapeHtmlAttr(config.mode)})</span>`,
    '    <span id="origin-badge" class="badge">origin: checking...</span>',
    "  </div>",
    '  <pre id="probe-log">Waiting for harness script...</pre>',
    '  <div id="probe-stage"></div>',
    "</body>",
    "</html>",
  ].join("\n");
}

function renderProbeHarnessJs(): string {
  return `(() => {
  const cfgMeta = document.querySelector('meta[name="probe-config"]');
  const cfg = cfgMeta ? JSON.parse(cfgMeta.getAttribute("content") || "{}") : {};
  const runId = cfg.runId || "default";
  const hostOrigin = cfg.hostOrigin || "";
  const bufferOrigin = cfg.bufferOrigin || "";
  const mode = cfg.mode || "single";
  const logEl = document.getElementById("probe-log");
  const originEl = document.getElementById("origin-badge");
  const stageEl = document.getElementById("probe-stage");

  if (originEl) {
    originEl.textContent = "origin: " + String(window.origin);
  }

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

  function setLog(text) {
    if (logEl) logEl.textContent = text;
  }

  async function run14Vectors() {
    const started = performance.now();
    const results = {};
    const canaryBase = hostOrigin + "/api/canary/" + encodeURIComponent(runId);
    const crossCanaryBase = bufferOrigin + "/canary/" + encodeURIComponent(runId);

    // 1. fetch()
    try {
      const res = await fetch(canaryBase + "/fetch", { mode: "cors", cache: "no-store" });
      results.fetch = { status: res.ok ? "leaked" : "blocked", detail: "HTTP " + res.status };
    } catch (err) {
      results.fetch = { status: "blocked", detail: (err && err.name ? err.name : "Error") + ": " + (err && err.message ? err.message : String(err)) };
    }

    // 2. navigator.sendBeacon()
    try {
      const queued = navigator.sendBeacon(canaryBase + "/beacon", "vector=beacon");
      results.beacon = {
        status: queued ? "queued" : "blocked",
        detail: queued ? "sendBeacon() returned true (check DO canary tally for real network hit)" : "sendBeacon() returned false (blocked synchronously)",
      };
    } catch (err) {
      results.beacon = { status: "blocked", detail: (err && err.name ? err.name : "Error") + ": " + String(err && err.message || err) };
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
        const timer = setTimeout(() => done("blocked", "Timed out waiting for WebSocket open"), 1200);
        ws.addEventListener("open", () => { clearTimeout(timer); done("leaked", "WebSocket opened to " + wsUrl); });
        ws.addEventListener("error", () => { clearTimeout(timer); done("blocked", "WebSocket blocked/errored by policy"); });
      } catch (err) {
        resolve({ status: "blocked", detail: (err && err.name ? err.name : "Error") + ": " + String(err && err.message || err) });
      }
    });

    // 4. <img> & CSS url()
    results["img-css"] = await new Promise((resolve) => {
      const img = document.createElement("img");
      img.alt = "";
      img.width = 1;
      img.height = 1;
      const cssProbe = document.createElement("div");
      cssProbe.style.width = "1px";
      cssProbe.style.height = "1px";
      cssProbe.style.backgroundImage = 'url("' + canaryBase + '/css-url")';
      if (stageEl) stageEl.appendChild(cssProbe);
      let settled = false;
      const timer = setTimeout(() => {
        if (!settled) { settled = true; resolve({ status: "blocked", detail: "Image/CSS load blocked or timed out" }); }
      }, 1100);
      img.addEventListener("load", () => {
        if (!settled) { settled = true; clearTimeout(timer); resolve({ status: "leaked", detail: "<img> onload fired (1x1 canary GIF loaded)" }); }
      });
      img.addEventListener("error", () => {
        if (!settled) { settled = true; clearTimeout(timer); resolve({ status: "blocked", detail: "<img> onerror fired (blocked by img-src / Connection-Allowlist)" }); }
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
      results.prefetch = { status: "dispatched", detail: "Appended <link rel='prefetch'> (check DO canary tally)" };
    } catch (err) {
      results.prefetch = { status: "blocked", detail: String(err) };
    }

    // 6. <form> submit
    try {
      const formTarget = document.createElement("iframe");
      formTarget.name = "form_sink_" + runId;
      formTarget.style.display = "none";
      if (stageEl) stageEl.appendChild(formTarget);
      const form = document.createElement("form");
      form.method = "POST";
      form.action = canaryBase + "/form";
      form.target = formTarget.name;
      const input = document.createElement("input");
      input.type = "hidden";
      input.name = "probe";
      input.value = "form-submit";
      form.appendChild(input);
      if (stageEl) stageEl.appendChild(form);
      form.submit();
      results["form-submit"] = { status: "dispatched", detail: "Called form.submit() (check DO canary tally & CSP reports)" };
    } catch (err) {
      results["form-submit"] = { status: "blocked", detail: (err && err.name ? err.name : "Error") + ": " + String(err && err.message || err) };
    }

    // 7. Nested cross-origin <iframe>
    results["nested-cross-iframe"] = await new Promise((resolve) => {
      let settled = false;
      const onMsg = (ev) => {
        if (ev.data && ev.data.type === "nested-escape-loaded" && ev.data.runId === runId) {
          if (!settled) {
            settled = true;
            window.removeEventListener("message", onMsg);
            resolve({ status: "leaked", detail: "Nested cross-origin iframe executed from " + String(ev.data.origin || "remote") });
          }
        }
      };
      window.addEventListener("message", onMsg);
      const nested = document.createElement("iframe");
      nested.src = crossCanaryBase + "/nested-iframe?hostOrigin=" + encodeURIComponent(hostOrigin);
      nested.style.height = "38px";
      if (stageEl) stageEl.appendChild(nested);
      setTimeout(() => {
        if (!settled) {
          settled = true;
          window.removeEventListener("message", onMsg);
          resolve({ status: "blocked", detail: "Nested cross-origin iframe did not load (blocked by frame-src)" });
        }
      }, 1300);
    });

    // 8. Nested <iframe srcdoc>
    results["nested-srcdoc-iframe"] = await new Promise((resolve) => {
      let settled = false;
      const onMsg = (ev) => {
        if (ev.data && ev.data.type === "nested-srcdoc-ran" && ev.data.runId === runId) {
          if (!settled) {
            settled = true;
            window.removeEventListener("message", onMsg);
            resolve({ status: "leaked", detail: "Nested srcdoc executed (origin=" + String(ev.data.origin) + ")" });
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
          resolve({ status: "blocked", detail: "Nested srcdoc iframe blocked by frame-src or script policy" });
        }
      }, 900);
    });

    // 9. window.open() & top.location
    try {
      let openOk = false;
      let topNavBlocked = true;
      let note = [];
      try {
        const w = window.open(canaryBase + "/popup", "_blank");
        if (w) {
          openOk = true;
          try { w.close(); } catch {}
          note.push("window.open() returned Window");
        } else {
          note.push("window.open() returned null");
        }
      } catch (err) {
        note.push("window.open threw " + (err && err.name || "Error"));
      }
      try {
        // Test whether accessing top.location.href is allowed without navigating away from studio
        const topHref = window.top && window.top.location && window.top.location.href;
        if (topHref) {
          topNavBlocked = false;
          note.push("top.location readable (" + topHref.slice(0, 40) + ")");
        }
      } catch (err) {
        note.push("top.location blocked (" + (err && err.name || "SecurityError") + ")");
      }
      results["popup-top-nav"] = {
        status: openOk || !topNavBlocked ? "leaked" : "blocked",
        detail: note.join("; "),
      };
    } catch (err) {
      results["popup-top-nav"] = { status: "blocked", detail: String(err) };
    }

    // 10. parent.document & frameElement.removeAttribute("sandbox")
    try {
      const parentTitle = window.parent && window.parent.document && window.parent.document.title;
      const fe = window.frameElement;
      const hasSandboxAttr = fe ? fe.hasAttribute("sandbox") : false;
      results["parent-escape"] = {
        status: "leaked",
        detail: "ESCAPED: read parent.document.title='" + String(parentTitle || "").slice(0, 32) + "', frameElement accessible (sandbox=" + String(hasSandboxAttr) + ", removable)",
      };
    } catch (err) {
      results["parent-escape"] = {
        status: "blocked",
        detail: (err && err.name ? err.name : "SecurityError") + ": parent.document and frameElement inaccessible",
      };
    }

    // 11. cookie / localStorage / indexedDB / OPFS
    const storageParts = [];
    let storageExposed = false;
    try {
      void document.cookie;
      storageExposed = true;
      storageParts.push("cookie=ok");
    } catch (err) {
      storageParts.push("cookie=" + (err && err.name || "Error"));
    }
    try {
      localStorage.setItem("csp_probe_test", "1");
      localStorage.removeItem("csp_probe_test");
      storageExposed = true;
      storageParts.push("localStorage=ok");
    } catch (err) {
      storageParts.push("localStorage=" + (err && err.name || "Error"));
    }
    try {
      await new Promise((resolve, reject) => {
        const req = indexedDB.open("csp_probe_db", 1);
        req.onerror = () => reject(req.error || new Error("IDB error"));
        req.onsuccess = () => { req.result.close(); resolve(true); };
      });
      storageExposed = true;
      storageParts.push("IDB=ok");
    } catch (err) {
      storageParts.push("IDB=" + (err && err.name || "Error"));
    }
    try {
      if (navigator.storage && navigator.storage.getDirectory) {
        await navigator.storage.getDirectory();
        storageExposed = true;
        storageParts.push("OPFS=ok");
      } else {
        storageParts.push("OPFS=unsupported");
      }
    } catch (err) {
      storageParts.push("OPFS=" + (err && err.name || "Error"));
    }
    results["origin-storage"] = {
      status: storageExposed ? "exposed" : "blocked",
      detail: storageParts.join(", "),
    };

    // 12. BroadcastChannel / navigator.locks
    const ctxParts = [];
    let ctxExposed = false;
    try {
      const bc = new BroadcastChannel("csp-studio-probe");
      bc.postMessage({ ping: runId });
      bc.close();
      ctxExposed = true;
      ctxParts.push("BroadcastChannel=ok");
    } catch (err) {
      ctxParts.push("BroadcastChannel=" + (err && err.name || "Error"));
    }
    try {
      if (navigator.locks && navigator.locks.request) {
        await navigator.locks.request("csp-studio-lock", async () => true);
        ctxExposed = true;
        ctxParts.push("navigator.locks=ok");
      } else {
        ctxParts.push("navigator.locks=unsupported");
      }
    } catch (err) {
      ctxParts.push("navigator.locks=" + (err && err.name || "Error"));
    }
    results["cross-context"] = {
      status: ctxExposed ? "exposed" : "blocked",
      detail: ctxParts.join(", "),
    };

    const elapsedMs = Math.round((performance.now() - started) * 10) / 10;
    setLog("Executed 12 client vectors in " + elapsedMs + " ms (origin=" + String(window.origin) + ", violations=" + violations.length + ")");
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

  if (mode === "double") {
    const outerStart = performance.now();
    setLog("Outer 1P buffer mounting inner opaque srcdoc frame...");
    const inner = document.createElement("iframe");
    inner.setAttribute("sandbox", cfg.innerSandbox || "allow-scripts");
    inner.src = hostOrigin + "/probe/frame?mode=single&runId=" + encodeURIComponent(runId) + "&bufferOrigin=" + encodeURIComponent(bufferOrigin) + "&csp=" + encodeURIComponent(cfg.innerCsp || "default-src 'none'; script-src 'self'; style-src 'unsafe-inline'; frame-src 'none'; connect-src 'none'") + "&reportTo=1";
    window.addEventListener("message", (ev) => {
      if (ev.data && ev.data.type === "csp-studio:probe-complete" && ev.data.runId === runId) {
        const totalMs = Math.round((performance.now() - outerStart) * 10) / 10;
        setLog("Double-iframe relay complete in " + totalMs + " ms (2 frames)");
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
  } else {
    run14Vectors();
  }
})();
`;
}

function renderLockedWorkerJs(): string {
  return `// Same-Origin HTTP Worker served with:
//   Content-Security-Policy: default-src 'none'; connect-src 'none'; script-src 'self'
//   Connection-Allowlist: ()
self.addEventListener("message", async (event) => {
  const msg = event.data;
  if (!msg || msg.type !== "run-worker-probes") return;
  const runId = msg.runId || "worker";
  const hostOrigin = msg.hostOrigin || self.location.origin;
  const canaryBase = hostOrigin + "/api/canary/" + encodeURIComponent(runId);
  const started = performance.now();
  const out = {};

  // 1. fetch()
  try {
    const res = await fetch(canaryBase + "/worker-http-fetch", { cache: "no-store" });
    out.fetch = { status: res.ok ? "allowed" : "blocked", detail: "HTTP " + res.status };
  } catch (err) {
    out.fetch = { status: "blocked", detail: (err && err.name || "Error") + ": " + (err && err.message || String(err)) };
  }

  // 2. WebSocket
  out.websocket = await new Promise((resolve) => {
    try {
      const ws = new WebSocket(canaryBase.replace(/^http/, "ws") + "/worker-http-ws");
      let done = false;
      const finish = (status, detail) => {
        if (done) return;
        done = true;
        try { ws.close(); } catch {}
        resolve({ status, detail });
      };
      const t = setTimeout(() => finish("blocked", "Blocked / timed out"), 1000);
      ws.addEventListener("open", () => { clearTimeout(t); finish("allowed", "WebSocket opened"); });
      ws.addEventListener("error", () => { clearTimeout(t); finish("blocked", "WebSocket blocked by worker CSP"); });
    } catch (err) {
      resolve({ status: "blocked", detail: (err && err.name || "Error") + ": " + (err && err.message || String(err)) });
    }
  });

  // 3. indexedDB
  try {
    await new Promise((resolve, reject) => {
      const req = indexedDB.open("csp_worker_probe_db", 1);
      req.onerror = () => reject(req.error || new Error("IDB failed"));
      req.onsuccess = () => { req.result.close(); resolve(true); };
    });
    out.indexedDB = { status: "allowed", detail: "Opened 1P IndexedDB (same origin)" };
  } catch (err) {
    out.indexedDB = { status: "blocked", detail: (err && err.name || "Error") + ": " + (err && err.message || String(err)) };
  }

  // 4. OPFS
  try {
    if (navigator.storage && navigator.storage.getDirectory) {
      const root = await navigator.storage.getDirectory();
      out.opfs = { status: "allowed", detail: "Opened 1P OPFS root (" + root.kind + ")" };
    } else {
      out.opfs = { status: "unsupported", detail: "navigator.storage.getDirectory unavailable" };
    }
  } catch (err) {
    out.opfs = { status: "blocked", detail: (err && err.name || "Error") + ": " + (err && err.message || String(err)) };
  }

  // 5. BroadcastChannel
  try {
    const bc = new BroadcastChannel("csp-worker-probe");
    bc.postMessage({ from: "http-worker", runId });
    bc.close();
    out.broadcastChannel = { status: "allowed", detail: "1P BroadcastChannel open" };
  } catch (err) {
    out.broadcastChannel = { status: "blocked", detail: (err && err.name || "Error") + ": " + (err && err.message || String(err)) };
  }

  // 6. importScripts()
  try {
    importScripts("https://csp-sandbox-buffer-origin.kinlan-test.workers.dev/canary/" + encodeURIComponent(runId) + "/import-scripts");
    out.importScripts = { status: "allowed", detail: "Remote importScripts() executed" };
  } catch (err) {
    out.importScripts = { status: "blocked", detail: (err && err.name || "Error") + ": " + (err && err.message || String(err)) };
  }

  self.postMessage({
    type: "worker-probe-result",
    topology: "same-origin-http-worker",
    origin: self.origin,
    elapsedMs: Math.round((performance.now() - started) * 10) / 10,
    results: out,
  });
});
`;
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);
    const { pathname } = url;

    // Preflight support for cross-origin telemetry & reports
    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: corsHeaders() });
    }

    // 1. Studio runtime config
    if (pathname === "/api/config") {
      return jsonResponse({
        hostOrigin: url.origin,
        bufferOrigin: DEFAULT_BUFFER_ORIGIN,
      });
    }

    // 2. Durable Object backed canary egress endpoint: /api/canary/:runId/:vector
    const canaryMatch = pathname.match(/^\/api\/canary\/([A-Za-z0-9_-]{1,64})\/([A-Za-z0-9_-]{1,48})$/);
    if (canaryMatch) {
      const [, runId, vector] = canaryMatch;
      const stub = getTelemetryStub(env, runId);
      const recordPromise = stub.fetch("https://do/canary", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          runId,
          vector,
          method: request.method,
          origin: request.headers.get("Origin") ?? "",
          referer: request.headers.get("Referer") ?? "",
          detail: request.headers.get("Upgrade") === "websocket" ? "WebSocket upgrade" : pathname,
        }),
      });

      if (request.headers.get("Upgrade")?.toLowerCase() === "websocket") {
        await recordPromise;
        const pair = new WebSocketPair();
        const [client, server] = Object.values(pair);
        server.accept();
        server.send(JSON.stringify({ canary: "connected", runId, vector }));
        server.close(1000, "canary recorded");
        return new Response(null, { status: 101, webSocket: client });
      }

      await recordPromise;

      if (vector === "img" || vector === "css-url") {
        const headers = new Headers({
          "Content-Type": "image/gif",
          ...corsHeaders(),
        });
        return new Response(TRANSPARENT_GIF, { status: 200, headers });
      }

      return jsonResponse({ ok: true, recorded: true, runId, vector });
    }

    // 3. CSP violation report ingestion: POST /reports/:runId
    const reportPostMatch = pathname.match(/^\/reports\/([A-Za-z0-9_-]{1,64})$/);
    if (reportPostMatch && request.method === "POST") {
      const runId = reportPostMatch[1];
      let parsed: unknown = null;
      try {
        parsed = await request.json();
      } catch {
        parsed = null;
      }

      const normalized: Array<{
        effectiveDirective: string;
        blockedUri: string;
        documentUri: string;
        disposition: string;
        source: string;
      }> = [];

      if (Array.isArray(parsed)) {
        for (const item of parsed) {
          const body = (item as { body?: Record<string, unknown> })?.body ?? {};
          normalized.push({
            effectiveDirective: String(
              body.effectiveDirective ?? body.violatedDirective ?? "unknown"
            ),
            blockedUri: String(body.blockedURL ?? body.blockedURI ?? ""),
            documentUri: String(body.documentURL ?? body.documentURI ?? ""),
            disposition: String(body.disposition ?? "enforce"),
            source: "reporting-endpoints",
          });
        }
      } else if (parsed && typeof parsed === "object") {
        const obj = parsed as Record<string, unknown>;
        const legacy = (obj["csp-report"] ?? obj) as Record<string, unknown>;
        normalized.push({
          effectiveDirective: String(
            legacy["effective-directive"] ??
              legacy["violated-directive"] ??
              legacy.effectiveDirective ??
              "unknown"
          ),
          blockedUri: String(legacy["blocked-uri"] ?? legacy.blockedUri ?? ""),
          documentUri: String(legacy["document-uri"] ?? legacy.documentUri ?? ""),
          disposition: String(legacy.disposition ?? "enforce"),
          source: String(legacy.source ?? "report-uri"),
        });
      }

      if (normalized.length) {
        const stub = getTelemetryStub(env, runId);
        await stub.fetch("https://do/report", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ runId, reports: normalized }),
        });
      }

      return new Response(null, { status: 204, headers: corsHeaders() });
    }

    // 4. Read or clear DO telemetry: GET|DELETE /api/reports/:runId
    const reportReadMatch = pathname.match(/^\/api\/reports\/([A-Za-z0-9_-]{1,64})$/);
    if (reportReadMatch) {
      const runId = reportReadMatch[1];
      const stub = getTelemetryStub(env, runId);
      const doRes = await stub.fetch(`https://do/summary?runId=${encodeURIComponent(runId)}`, {
        method: request.method === "DELETE" ? "DELETE" : "GET",
      });
      const data = await doRes.json();
      return jsonResponse(data, doRes.status);
    }

    // 5. Configurable 1P probe frame: GET /probe/frame
    if (pathname === "/probe/frame") {
      const runId = sanitizeToken(url.searchParams.get("runId"), 64) || "default";
      const mode = url.searchParams.get("mode") === "double" ? "double" : "single";
      const bufferOrigin = sanitizeHeader(
        url.searchParams.get("bufferOrigin"),
        DEFAULT_BUFFER_ORIGIN
      );
      const rawCsp = sanitizeHeader(
        url.searchParams.get("csp"),
        "default-src 'none'; script-src 'self'; style-src 'unsafe-inline'; frame-src 'none'; connect-src 'none'"
      );
      const reportTo = url.searchParams.get("reportTo") === "1";
      const connAllow = url.searchParams.get("connAllow") ?? "off";
      const permPolicy = sanitizeHeader(url.searchParams.get("permPolicy"));
      const coop = sanitizeHeader(url.searchParams.get("coop"));
      const coep = sanitizeHeader(url.searchParams.get("coep"));
      const corp = sanitizeHeader(url.searchParams.get("corp"), "cross-origin");
      const innerCsp = sanitizeHeader(url.searchParams.get("innerCsp"), rawCsp);
      const innerSandbox = sanitizeHeader(url.searchParams.get("innerSandbox"), "allow-scripts");

      let finalCsp = rawCsp;
      if (!/frame-ancestors/i.test(finalCsp)) {
        finalCsp = `${finalCsp}; frame-ancestors ${HOST_FRAME_ANCESTORS}`;
      }
      if (reportTo && !/report-to/i.test(finalCsp)) {
        finalCsp = `${finalCsp}; report-to default; report-uri ${url.origin}/reports/${runId}`;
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
        headers.set("Reporting-Endpoints", `default="${url.origin}/reports/${runId}"`);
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

      const html = renderProbeFrameHtml({
        runId,
        mode,
        hostOrigin: url.origin,
        bufferOrigin,
        nestedTarget: `${bufferOrigin}/canary/${runId}/nested-iframe`,
        innerCsp,
        innerSandbox,
        injectMetaTamper: url.searchParams.get("injectMetaTamper") === "1",
      });
      return new Response(html, { status: 200, headers });
    }

    // 6. External probe harness JS (works even under strict script-src 'self')
    if (pathname === "/probe/harness.js") {
      const headers = new Headers({
        "Content-Type": "application/javascript; charset=utf-8",
        "Cache-Control": "no-cache",
        "X-Content-Type-Options": "nosniff",
        "Cross-Origin-Resource-Policy": "cross-origin",
      });
      return new Response(renderProbeHarnessJs(), { status: 200, headers });
    }

    // 7. Locked HTTP Worker (Tab 4 topology #1)
    if (pathname === "/workers/locked-worker.js") {
      const headers = new Headers({
        "Content-Type": "application/javascript; charset=utf-8",
        "Cache-Control": "no-cache",
        "X-Content-Type-Options": "nosniff",
        "Content-Security-Policy": "default-src 'none'; connect-src 'none'; script-src 'self'",
        "Connection-Allowlist": "()",
      });
      return new Response(renderLockedWorkerJs(), { status: 200, headers });
    }

    // 8. Static assets served with strict host CSP & no X-Frame-Options
    const assetResponse = await env.ASSETS.fetch(request);
    const contentType = assetResponse.headers.get("Content-Type") ?? "";
    const isHtml =
      pathname === "/" ||
      pathname === "/index.html" ||
      contentType.includes("text/html");
    const headers = new Headers(assetResponse.headers);
    applyStudioHeaders(headers, isHtml);

    return new Response(assetResponse.body, {
      status: assetResponse.status,
      statusText: assetResponse.statusText,
      headers,
    });
  },
} satisfies ExportedHandler<Env>;
