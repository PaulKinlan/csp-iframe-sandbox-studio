import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs/promises";
import path from "node:path";

const ROOT = path.resolve(import.meta.dirname, "..");

async function readText(relPath) {
  return fs.readFile(path.join(ROOT, relPath), "utf8");
}

test("studio UI JS has zero forbidden DOM sinks, eval, or new Function", async () => {
  const files = [
    "public/app.js",
    "public/lib/csp-matrix.js",
    "public/lib/hawser-bridge.js",
    "public/lib/syntax-highlight.js",
  ];
  const forbidden = [
    /\binnerHTML\b/,
    /\bouterHTML\b/,
    /\binsertAdjacentHTML\b/,
    /\bsetHTMLUnsafe\b/,
    /\bdocument\.write\b/,
    /\beval\s*\(/,
    /\bnew\s+Function\b/,
  ];

  for (const rel of files) {
    const src = await readText(rel);
    for (const pattern of forbidden) {
      assert.doesNotMatch(
        src,
        pattern,
        `${rel} must not contain forbidden pattern ${pattern}`
      );
    }
  }
});

test("index.html has zero inline scripts, zero on*= handlers, zero <text> inside <svg>, and rel='noopener noreferrer' on external links", async () => {
  const html = await readText("public/index.html");

  // Every <script> tag must have a src attribute and empty body
  const scriptTags = [...html.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/gi)];
  assert.ok(scriptTags.length >= 1);
  for (const [, attrs, body] of scriptTags) {
    assert.match(attrs, /\bsrc=/i, "Every <script> in index.html must be external");
    assert.equal(body.trim(), "", "Inline script body must be empty");
  }

  assert.doesNotMatch(html, /\son[a-z]+\s*=/i, "Zero on*= attributes in index.html");

  const svgBlocks = [...html.matchAll(/<svg\b[\s\S]*?<\/svg>/gi)];
  for (const [svg] of svgBlocks) {
    assert.doesNotMatch(svg, /<text\b/i, "Zero <text> inside <svg>");
  }

  const externalLinks = [...html.matchAll(/<a\b[^>]*href="https?:\/\/[^"]+"[^>]*>/gi)];
  assert.ok(externalLinks.length >= 3);
  for (const [tag] of externalLinks) {
    assert.match(tag, /target="_blank"/i, `External link missing target="_blank": ${tag}`);
    assert.match(tag, /rel="noopener noreferrer"/i, `External link missing rel="noopener noreferrer": ${tag}`);
  }
});

test("prose contains zero anthropomorphism terms", async () => {
  const files = [
    "public/index.html",
    "public/app.js",
    "public/lib/csp-matrix.js",
    "public/lib/hawser-bridge.js",
    "src/worker.ts",
    "src/buffer-worker.ts",
  ];
  const banned = /\b(thinks|believes|knows|understands|wants|learns|remembers|brain)\b/i;
  for (const rel of files) {
    const src = await readText(rel);
    assert.doesNotMatch(src, banned, `Found anthropomorphic term in ${rel}`);
  }
});

test("package-lock.json has zero airlock-proxy references and wrangler configs define dual-origin architecture", async () => {
  const lock = await readText("package-lock.json");
  assert.doesNotMatch(lock, /airlock-proxy/i);

  const primaryWrangler = JSON.parse(await readText("wrangler.jsonc"));
  assert.equal(primaryWrangler.name, "csp-iframe-sandbox-studio");
  assert.deepEqual(primaryWrangler.migrations[0].new_sqlite_classes, [
    "ContainmentTelemetry",
  ]);
  const rwf = primaryWrangler.assets.run_worker_first;
  for (const required of [
    "/",
    "/index.html",
    "/styles.css",
    "/app.js",
    "/lib/*",
    "/workers/*",
    "/probe/*",
    "/api/*",
    "/reports/*",
  ]) {
    assert.ok(rwf.includes(required), `run_worker_first missing ${required}`);
  }

  const bufferWrangler = JSON.parse(await readText("wrangler.buffer.jsonc"));
  assert.equal(bufferWrangler.name, "csp-sandbox-buffer-origin");
  assert.equal(bufferWrangler.main, "src/buffer-worker.ts");
});

test("both Cloudflare Workers set strict headers, frame-ancestors, and delete X-Frame-Options", async () => {
  const hostSrc = await readText("src/worker.ts");
  const bufSrc = await readText("src/buffer-worker.ts");

  assert.match(hostSrc, /class ContainmentTelemetry extends DurableObject/);
  assert.match(hostSrc, /frame-ancestors/);
  assert.match(hostSrc, /headers\.delete\("X-Frame-Options"\)/);
  assert.match(hostSrc, /"Connection-Allowlist"/);
  assert.match(hostSrc, /"Reporting-Endpoints"/);
  assert.match(hostSrc, /\/workers\/locked-worker\.js/);

  assert.match(bufSrc, /https:\/\/csp-iframe-sandbox-studio\.kinlan-test\.workers\.dev/);
  assert.match(bufSrc, /headers\.delete\("X-Frame-Options"\)/);
  assert.match(bufSrc, /\/uncontrolled-3p/);
  assert.match(bufSrc, /Sec-Required-CSP/);
  assert.match(bufSrc, /\/buffer-worker\.js/);
  assert.match(bufSrc, /"Connection-Allowlist"/);
});
