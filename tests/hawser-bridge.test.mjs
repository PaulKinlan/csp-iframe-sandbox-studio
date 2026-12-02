import test from "node:test";
import assert from "node:assert/strict";
import {
  FORBIDDEN,
  LinkClosedError,
  createDemoVault,
  exposeCapability,
  exposeUnfilteredProxy,
  step,
  wrapCapability,
  wrapUnfilteredProxy,
} from "../public/lib/hawser-bridge.js";

test("FORBIDDEN blocks __proto__, constructor, prototype and step() stops before Object/Function prototypes", () => {
  assert.ok(FORBIDDEN.has("__proto__"));
  assert.ok(FORBIDDEN.has("constructor"));
  assert.ok(FORBIDDEN.has("prototype"));

  const vault = createDemoVault();
  assert.equal(typeof step(vault, "read"), "function");
  assert.throws(() => step(vault, "constructor"), TypeError);
  assert.throws(() => step(vault, "__proto__"), TypeError);
  assert.throws(() => step(vault, "prototype"), TypeError);
  // Object.prototype & Function.prototype are unreachable
  assert.equal(step(vault, "toString"), undefined);
  assert.equal(step(vault.read, "bind"), undefined);
});

test("Hawser narrows allow=['read'] (NotAllowedError on write) vs Unfiltered Proxy mutation", async () => {
  const vault = createDemoVault();
  const ch1 = new MessageChannel();
  const ch2 = new MessageChannel();

  const hHandle = exposeCapability(vault, ch1.port1, { allow: ["read"] });
  const hClient = wrapCapability(ch1.port2);

  const uHandle = exposeUnfilteredProxy(vault, ch2.port1);
  const uClient = wrapUnfilteredProxy(ch2.port2);

  try {
    const content = await hClient.call(["read"], ["notes.md"]);
    assert.match(String(content), /Public project notes/);

    await assert.rejects(
      () => hClient.call(["write"], ["notes.md", "tampered"]),
      (err) => err?.name === "NotAllowedError"
    );

    // Unfiltered proxy allows disallowed write()
    const writeRes = await uClient.call(["write"], ["notes.md", "MUTATED"]);
    assert.equal(writeRes.written, "notes.md");
    assert.equal(vault.read("notes.md"), "MUTATED");
  } finally {
    hHandle.close();
    hClient.close();
    uHandle.close();
    uClient.close();
  }
});

test("Hawser blocks prototype-walk constructor escape while Unfiltered Proxy exposes Function constructor", async () => {
  const vault = createDemoVault();
  const ch1 = new MessageChannel();
  const ch2 = new MessageChannel();

  const hHandle = exposeCapability(vault, ch1.port1, { allow: ["read"] });
  const hClient = wrapCapability(ch1.port2);

  const uHandle = exposeUnfilteredProxy(vault, ch2.port1);
  const uClient = wrapUnfilteredProxy(ch2.port2);

  try {
    await assert.rejects(
      () => hClient.get(["read", "constructor", "name"]),
      (err) => err instanceof TypeError && /cannot be reached/.test(err.message)
    );

    const leakedCtorName = await uClient.get(["read", "constructor", "name"]);
    assert.equal(leakedCtorName, "Function");
  } finally {
    hHandle.close();
    hClient.close();
    uHandle.close();
    uClient.close();
  }
});

test("Hawser propagates AbortSignal cancellation for in-flight calls", async () => {
  const vault = createDemoVault();
  const ch = new MessageChannel();
  const handle = exposeCapability(vault, ch.port1, { allow: ["slowRead"] });
  const client = wrapCapability(ch.port2);

  try {
    const controller = new AbortController();
    const callPromise = client.call(["slowRead"], ["notes.md"], {
      signal: controller.signal,
    });
    setTimeout(() => controller.abort(), 25);

    await assert.rejects(
      () => callPromise,
      (err) => err?.name === "AbortError"
    );
  } finally {
    handle.close();
    client.close();
  }
});

test("Hawser revoke() closes port immediately and rejects subsequent calls with LinkClosedError", async () => {
  const vault = createDemoVault();
  const ch = new MessageChannel();
  const handle = exposeCapability(vault, ch.port1, { allow: ["read"] });
  const client = wrapCapability(ch.port2);

  try {
    const first = await client.call(["read"], ["notes.md"]);
    assert.ok(typeof first === "string");

    handle.revoke();
    // Allow microtask/message delivery of bye frame
    await new Promise((r) => setTimeout(r, 25));
    assert.equal(handle.isClosed(), true);

    await assert.rejects(
      () => client.call(["read"], ["notes.md"]),
      (err) => err instanceof LinkClosedError || err?.name === "LinkClosedError"
    );
  } finally {
    client.close();
  }
});
