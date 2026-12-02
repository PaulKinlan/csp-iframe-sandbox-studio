// Narrowed, prototype-locked, revocable MessagePort capability RPC modeled on
// Paul Kinlan's hawser.js (/Users/paulkinlan/Code/port-authority/sites/shared/hawser.js),
// paired with an intentionally unfiltered comparison proxy for Tab 3 side-by-side proofs.

export const FORBIDDEN = new Set(["__proto__", "constructor", "prototype"]);
const HAWSER_TAG = "@hawser-studio";
const hasOwn = Object.prototype.hasOwnProperty;

export class LinkClosedError extends Error {
  /**
   * @param {string} [message]
   */
  constructor(message = "The capability link has been closed or revoked") {
    super(message);
    this.name = "LinkClosedError";
  }
}

/**
 * Prototype-locked own-surface property step matching hawser.js:
 * Own properties and user class methods are reachable; FORBIDDEN keys,
 * Object.prototype, and Function.prototype are unreachable.
 * @param {any} object
 * @param {string} key
 */
export function step(object, key) {
  if (typeof key !== "string" || FORBIDDEN.has(key)) {
    throw new TypeError(`"${String(key)}" cannot be reached over a link`);
  }
  if (
    object === null ||
    (typeof object !== "object" && typeof object !== "function")
  ) {
    throw new TypeError(
      `Cannot read "${key}" of ${object === null ? "null" : typeof object}`
    );
  }
  for (
    let o = object;
    o && o !== Object.prototype && o !== Function.prototype;
    o = Object.getPrototypeOf(o)
  ) {
    if (hasOwn.call(o, key)) {
      return object[key];
    }
  }
  return undefined;
}

/**
 * Normalize an allowlist of dotted paths or path arrays into string[][].
 * @param {ReadonlyArray<string | ReadonlyArray<string>>} allow
 * @returns {string[][]}
 */
export function normalizeAllowList(allow) {
  return allow.map((entry) =>
    Array.isArray(entry)
      ? entry.map(String)
      : entry === ""
        ? []
        : String(entry).split(".")
  );
}

/**
 * Prefix check: path starts with prefix.
 * @param {ReadonlyArray<string>} path
 * @param {ReadonlyArray<string>} prefix
 */
function startsWith(path, prefix) {
  return (
    prefix.length <= path.length && prefix.every((seg, idx) => seg === path[idx])
  );
}

/**
 * Check whether every allowlist permits the requested path.
 * @param {ReadonlyArray<ReadonlyArray<ReadonlyArray<string>>>} lists
 * @param {ReadonlyArray<string>} path
 */
export function permitted(lists, path) {
  return lists.every((list) => list.some((entry) => startsWith(path, entry)));
}

/**
 * Serialize an Error or DOMException cleanly across postMessage.
 * @param {any} err
 */
function serializeError(err) {
  if (err && typeof err === "object") {
    return {
      name: typeof err.name === "string" ? err.name : "Error",
      message: typeof err.message === "string" ? err.message : String(err),
    };
  }
  return { name: "Error", message: String(err) };
}

/**
 * Revive a serialized error into the matching Error / DOMException type.
 * @param {{ name?: string, message?: string }} wire
 */
function reviveError(wire) {
  const name = wire?.name || "Error";
  const message = wire?.message || "Remote call failed";
  if (name === "LinkClosedError") return new LinkClosedError(message);
  if (name === "TypeError") return new TypeError(message);
  if (name === "ReferenceError") return new ReferenceError(message);
  if (
    name === "NotAllowedError" ||
    name === "AbortError" ||
    name === "TimeoutError" ||
    name === "SecurityError"
  ) {
    return new DOMException(message, name);
  }
  const err = new Error(message);
  err.name = name;
  return err;
}

/**
 * Expose a narrowed, prototype-locked, revocable capability over a MessagePort.
 * @param {object} target
 * @param {MessagePort} port
 * @param {{ allow?: ReadonlyArray<string | ReadonlyArray<string>>, signal?: AbortSignal, onAudit?: (entry: any) => void }} [options]
 */
export function exposeCapability(target, port, options = {}) {
  const allows = options.allow ? [normalizeAllowList(options.allow)] : [];
  const onAudit = typeof options.onAudit === "function" ? options.onAudit : null;
  /** @type {Map<number, AbortController>} */
  const activeSignals = new Map();
  let closed = false;
  /** @type {(reason: Error) => void} */
  let resolveClosed = () => {};
  const closedPromise = new Promise((resolve) => {
    resolveClosed = resolve;
  });

  /**
   * @param {any} entry
   */
  const audit = (entry) => {
    if (onAudit) onAudit({ bridge: "hawser", ts: Date.now(), ...entry });
  };

  /**
   * @param {MessageEvent} event
   */
  const onMessage = (event) => {
    const msg = event.data;
    if (closed || !msg || typeof msg !== "object" || msg.tag !== HAWSER_TAG) {
      return;
    }

    if (msg.t === "abort") {
      const ctrl = activeSignals.get(msg.id);
      if (ctrl) {
        activeSignals.delete(msg.id);
        ctrl.abort(new DOMException(msg.reason || "Aborted by caller", "AbortError"));
        audit({ op: "abort", id: msg.id, outcome: "aborted" });
      }
      return;
    }

    if (msg.t === "bye") {
      revoke(new LinkClosedError("Peer closed capability link"), true);
      return;
    }

    if (msg.t !== "call") return;

    const { id, path, op, args = [], hasSignal = false } = msg;
    /** @type {AbortController | null} */
    let callController = null;
    if (hasSignal) {
      callController = new AbortController();
      activeSignals.set(id, callController);
    }

    (async () => {
      if (!Array.isArray(path)) {
        throw new TypeError("Malformed call path");
      }
      for (const seg of path) {
        if (typeof seg !== "string" || FORBIDDEN.has(seg)) {
          throw new TypeError(`"${String(seg)}" cannot be reached over a link`);
        }
      }
      if (!permitted(allows, path)) {
        throw new DOMException(
          `"${path.join(".")}" is not available on this link`,
          "NotAllowedError"
        );
      }

      const parent = path
        .slice(0, -1)
        .reduce((obj, key) => step(obj, key), target);
      const value = path.length ? step(parent, path[path.length - 1]) : target;
      const callArgs = callController ? [...args, callController.signal] : args;

      if (op === "get") {
        return value;
      }
      if (op === "apply") {
        if (typeof value !== "function") {
          throw new TypeError(`${path.join(".") || "target"} is not a function`);
        }
        return await Reflect.apply(value, path.length ? parent : undefined, callArgs);
      }
      throw new TypeError(`Unsupported operation "${String(op)}"`);
    })().then(
      (value) => {
        activeSignals.delete(id);
        if (closed) return;
        audit({ path: path.join("."), op, outcome: "allow", value });
        try {
          port.postMessage({ tag: HAWSER_TAG, t: "ret", id, ok: true, value });
        } catch (err) {
          port.postMessage({
            tag: HAWSER_TAG,
            t: "ret",
            id,
            ok: false,
            error: serializeError(err),
          });
        }
      },
      (err) => {
        activeSignals.delete(id);
        const serialized = serializeError(err);
        audit({
          path: Array.isArray(path) ? path.join(".") : String(path),
          op,
          outcome: "deny",
          error: serialized,
        });
        if (closed) return;
        try {
          port.postMessage({
            tag: HAWSER_TAG,
            t: "ret",
            id,
            ok: false,
            error: serialized,
          });
        } catch {
          // Port already closed
        }
      }
    );
  };

  /**
   * @param {Error} [reason]
   * @param {boolean} [fromPeer]
   */
  const revoke = (
    reason = new LinkClosedError("Capability port revoked by host"),
    fromPeer = false
  ) => {
    if (closed) return;
    if (!fromPeer) {
      try {
        port.postMessage({
          tag: HAWSER_TAG,
          t: "bye",
          reason: reason.message,
        });
      } catch {
        // Ignore send failure when closing
      }
    }
    closed = true;
    port.removeEventListener("message", onMessage);
    for (const ctrl of activeSignals.values()) {
      ctrl.abort(reason);
    }
    activeSignals.clear();
    try {
      port.close();
    } catch {
      // Ignore double-close
    }
    audit({ op: "revoke", outcome: "revoked", detail: reason.message });
    resolveClosed(reason);
  };

  port.addEventListener("message", onMessage);
  port.start?.();

  if (options.signal) {
    if (options.signal.aborted) {
      revoke(
        options.signal.reason instanceof Error
          ? options.signal.reason
          : new LinkClosedError("Aborted before link start")
      );
    } else {
      options.signal.addEventListener(
        "abort",
        () =>
          revoke(
            options.signal?.reason instanceof Error
              ? options.signal.reason
              : new LinkClosedError("Host AbortSignal triggered revocation")
          ),
        { once: true }
      );
    }
  }

  return {
    closed: closedPromise,
    isClosed: () => closed,
    close: () => revoke(new LinkClosedError("Link closed by host")),
    revoke,
  };
}

/**
 * Wrap the client end of a Hawser capability MessagePort.
 * @param {MessagePort} port
 * @param {{ timeout?: number, signal?: AbortSignal }} [options]
 */
export function wrapCapability(port, options = {}) {
  const timeoutMs = options.timeout ?? 0;
  let nextId = 1;
  let closed = false;
  /** @type {Error} */
  let closeReason = new LinkClosedError();
  /** @type {Map<number, { resolve: (v: any) => void, reject: (e: any) => void, cleanup: () => void }>} */
  const pending = new Map();

  /**
   * @param {Error} reason
   * @param {boolean} [fromPeer]
   */
  const close = (
    reason = new LinkClosedError("Capability link closed"),
    fromPeer = false
  ) => {
    if (closed) return;
    if (!fromPeer) {
      try {
        port.postMessage({ tag: HAWSER_TAG, t: "bye", reason: reason.message });
      } catch {
        // Ignore
      }
    }
    closed = true;
    closeReason = reason;
    port.removeEventListener("message", onMessage);
    for (const [id, entry] of pending.entries()) {
      pending.delete(id);
      entry.cleanup();
      entry.reject(reason);
    }
    try {
      port.close();
    } catch {
      // Ignore
    }
  };

  /**
   * @param {MessageEvent} event
   */
  const onMessage = (event) => {
    const msg = event.data;
    if (!msg || typeof msg !== "object" || msg.tag !== HAWSER_TAG) return;
    if (msg.t === "bye") {
      close(new LinkClosedError(msg.reason || "Host revoked capability port"), true);
      return;
    }
    if (msg.t === "ret") {
      const entry = pending.get(msg.id);
      if (!entry) return;
      pending.delete(msg.id);
      entry.cleanup();
      if (msg.ok) {
        entry.resolve(msg.value);
      } else {
        entry.reject(reviveError(msg.error));
      }
    }
  };

  port.addEventListener("message", onMessage);
  port.start?.();

  if (options.signal) {
    if (options.signal.aborted) {
      close(new LinkClosedError("Client AbortSignal already aborted"));
    } else {
      options.signal.addEventListener(
        "abort",
        () => close(new LinkClosedError("Client AbortSignal aborted")),
        { once: true }
      );
    }
  }

  /**
   * @param {string[]} path
   * @param {"apply" | "get"} op
   * @param {any[]} args
   * @param {{ signal?: AbortSignal }} [callOptions]
   */
  const invoke = (path, op, args = [], callOptions = {}) => {
    if (closed) return Promise.reject(closeReason);
    const id = nextId++;
    const signal = callOptions.signal;
    if (signal?.aborted) {
      return Promise.reject(new DOMException("Call aborted before dispatch", "AbortError"));
    }

    return new Promise((resolve, reject) => {
      /** @type {Array<() => void>} */
      const undo = [];
      const cleanup = () => {
        for (const fn of undo) fn();
      };

      if (timeoutMs > 0) {
        const timer = setTimeout(() => {
          const entry = pending.get(id);
          if (!entry) return;
          pending.delete(id);
          entry.cleanup();
          entry.reject(
            new DOMException(`Capability call timed out after ${timeoutMs} ms`, "TimeoutError")
          );
        }, timeoutMs);
        undo.push(() => clearTimeout(timer));
      }

      if (signal) {
        const onAbort = () => {
          try {
            port.postMessage({
              tag: HAWSER_TAG,
              t: "abort",
              id,
              reason: "Caller AbortSignal fired",
            });
          } catch {
            // Ignore
          }
          const entry = pending.get(id);
          if (!entry) return;
          pending.delete(id);
          entry.cleanup();
          entry.reject(new DOMException("Caller AbortSignal fired", "AbortError"));
        };
        signal.addEventListener("abort", onAbort, { once: true });
        undo.push(() => signal.removeEventListener("abort", onAbort));
      }

      pending.set(id, { resolve, reject, cleanup });
      try {
        port.postMessage({
          tag: HAWSER_TAG,
          t: "call",
          id,
          path,
          op,
          args,
          hasSignal: Boolean(signal),
        });
      } catch (err) {
        pending.delete(id);
        cleanup();
        reject(err);
      }
    });
  };

  return {
    call: (/** @type {string[]} */ path, /** @type {any[]} */ args = [], /** @type {{ signal?: AbortSignal }} */ callOptions = {}) =>
      invoke(path, "apply", args, callOptions),
    get: (/** @type {string[]} */ path) => invoke(path, "get", []),
    isClosed: () => closed,
    close: () => close(),
  };
}

/**
 * Intentionally unfiltered MessagePort proxy (models naive Comlink-style
 * dispatch with no allowlist, no FORBIDDEN set, and full prototype walk).
 * Used strictly for side-by-side comparison against exposeCapability().
 * @param {any} target
 * @param {MessagePort} port
 * @param {{ onAudit?: (entry: any) => void }} [options]
 */
export function exposeUnfilteredProxy(target, port, options = {}) {
  const onAudit = typeof options.onAudit === "function" ? options.onAudit : null;
  let closed = false;

  /**
   * @param {MessageEvent} event
   */
  const onMessage = (event) => {
    const msg = event.data;
    if (closed || !msg || typeof msg !== "object" || msg.tag !== "@unfiltered") {
      return;
    }
    const { id, path = [], op = "apply", args = [] } = msg;
    (async () => {
      // Deliberately walks prototype chain with zero FORBIDDEN check or allowlist.
      let parent = target;
      for (let i = 0; i < path.length - 1; i += 1) {
        parent = parent[path[i]];
      }
      const value = path.length ? parent[path[path.length - 1]] : target;
      if (op === "get") {
        return typeof value === "function" ? `[Function: ${value.name || "anonymous"}]` : value;
      }
      if (typeof value === "function") {
        return await value.apply(parent, args);
      }
      return value;
    })().then(
      (value) => {
        if (onAudit) {
          onAudit({
            bridge: "unfiltered",
            ts: Date.now(),
            path: path.join("."),
            op,
            outcome: "allow",
            value,
          });
        }
        port.postMessage({ tag: "@unfiltered", id, ok: true, value });
      },
      (err) => {
        const serialized = serializeError(err);
        if (onAudit) {
          onAudit({
            bridge: "unfiltered",
            ts: Date.now(),
            path: path.join("."),
            op,
            outcome: "error",
            error: serialized,
          });
        }
        port.postMessage({ tag: "@unfiltered", id, ok: false, error: serialized });
      }
    );
  };

  port.addEventListener("message", onMessage);
  port.start?.();

  return {
    close: () => {
      closed = true;
      port.removeEventListener("message", onMessage);
      port.close();
    },
  };
}

/**
 * Client for exposeUnfilteredProxy().
 * @param {MessagePort} port
 */
export function wrapUnfilteredProxy(port) {
  let nextId = 1;
  /** @type {Map<number, { resolve: (v: any) => void, reject: (e: any) => void }>} */
  const pending = new Map();

  /**
   * @param {MessageEvent} event
   */
  const onMessage = (event) => {
    const msg = event.data;
    if (!msg || typeof msg !== "object" || msg.tag !== "@unfiltered") return;
    const entry = pending.get(msg.id);
    if (!entry) return;
    pending.delete(msg.id);
    if (msg.ok) entry.resolve(msg.value);
    else entry.reject(reviveError(msg.error));
  };

  port.addEventListener("message", onMessage);
  port.start?.();

  /**
   * @param {string[]} path
   * @param {"apply" | "get"} op
   * @param {any[]} args
   */
  const send = (path, op, args = []) => {
    const id = nextId++;
    return new Promise((resolve, reject) => {
      pending.set(id, { resolve, reject });
      port.postMessage({ tag: "@unfiltered", id, path, op, args });
    });
  };

  return {
    call: (/** @type {string[]} */ path, /** @type {any[]} */ args = []) =>
      send(path, "apply", args),
    get: (/** @type {string[]} */ path) => send(path, "get", []),
    close: () => {
      port.removeEventListener("message", onMessage);
      port.close();
    },
  };
}

/**
 * Synthetic demo vault class used in Tab 3 and unit tests.
 */
export class DemoVault {
  constructor() {
    /** @type {Map<string, string>} */
    this._files = new Map([
      ["notes.md", "Public project notes (read-only capability target)."],
      ["secrets.env", "SYNTHETIC_DEMO_KEY=demo_only_not_real"],
    ]);
  }

  /**
   * @param {string} name
   */
  read(name) {
    if (!this._files.has(name)) {
      throw new ReferenceError(`File not found: ${name}`);
    }
    return this._files.get(name) ?? "";
  }

  /**
   * @param {string} name
   * @param {string} content
   */
  write(name, content) {
    this._files.set(String(name), String(content));
    return { written: name, bytes: String(content).length };
  }

  /**
   * @param {string} name
   * @param {AbortSignal} [signal]
   */
  slowRead(name, signal) {
    return new Promise((resolve, reject) => {
      if (signal?.aborted) {
        reject(new DOMException("Aborted before timer started", "AbortError"));
        return;
      }
      const timer = setTimeout(() => {
        resolve(this.read(name));
      }, 450);
      signal?.addEventListener(
        "abort",
        () => {
          clearTimeout(timer);
          reject(new DOMException("Aborted in flight via AbortSignal", "AbortError"));
        },
        { once: true }
      );
    });
  }

  snapshot() {
    return Object.fromEntries(this._files.entries());
  }
}

export function createDemoVault() {
  return new DemoVault();
}
