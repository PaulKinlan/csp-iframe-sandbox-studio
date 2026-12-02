# CSP & Iframe Sandbox Studio

Dual-origin Cloudflare Worker lab for testing browser containment primitives empirically against a SQLite Durable Object telemetry canary.

## Live Origins

- **Primary 1P Host (`wrangler.jsonc`, `src/worker.ts`)**: `https://csp-iframe-sandbox-studio.kinlan-test.workers.dev`
- **Distinct-Origin Buffer / 3P Companion (`wrangler.buffer.jsonc`, `src/buffer-worker.ts`)**: `https://csp-sandbox-buffer-origin.kinlan-test.workers.dev`

## Four Workbench Tabs

1. **CSP, `sandbox`, CSPEE & `Connection-Allowlist` Studio**: Configures all 9 HTML `sandbox` flags, HTTP CSP directives (`default-src`, `script-src`, `frame-src`, `connect-src`, `img-src`, `style-src`, `worker-src`, `form-action`, `base-uri`, HTTP `CSP: sandbox`, `require-trusted-types-for 'script'`), `<iframe csp>` CSPEE with live browser feature detection, `Connection-Allowlist: ()` vs `(response-origin)`, `Permissions-Policy`, `COOP`/`COEP`/`CORP`, 4 framing topologies, and 6 one-click presets testing the double-iframe pushback.
2. **14-Vector Live Breakout & Egress Harness (DO-Backed)**: Executes live egress, framing, navigation, storage, and breakout probes against `ContainmentTelemetry` (SQLite Durable Object) and `Reporting-Endpoints`, including a single-frame vs double-iframe mount latency comparison.
3. **1P ↔ 3P Buffer Zone vs. `hawser.js` Capability Bridge**: Compares a prototype-locked, allowlisted, revocable `MessagePort` RPC bridge (`allow: ["read", "slowRead"]`, `FORBIDDEN = new Set(["__proto__", "constructor", "prototype"])`, `AbortSignal`, instant `port.close()`) side-by-side against an unfiltered `MessagePort` proxy and raw `window.postMessage` across the cross-origin frame.
4. **Worker Isolation Matrix (4 Real Topologies)**: Tests `fetch()`, `WebSocket`, `indexedDB`, `OPFS`, `BroadcastChannel`, and `importScripts()` across a same-origin HTTP Worker (`/workers/locked-worker.js`), same-origin `blob:` Worker, opaque-iframe `blob:` Worker, and cross-origin buffer Worker (`/buffer-worker.js`).

## Verification & Deployment

```bash
npx wrangler types
npm run check
npx wrangler deploy -c wrangler.buffer.jsonc
npx wrangler deploy
```
