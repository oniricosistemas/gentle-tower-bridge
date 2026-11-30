import http from "node:http";
import { isIP } from "node:net";
import { TextDecoder } from "node:util";
import { parseTowerAnnouncement } from "./tower-process.mjs";

const ERROR_BODY = '{"error":"Request denied"}';
const DEFAULT_LIMITS = Object.freeze({
  urlBytes: 2048, headerBytes: 16384, headerCount: 64, pairBytes: 1024,
  responseBytes: 1024 * 1024, pairAttempts: 5, rateAddresses: 1024,
  rateWindowMs: 60_000, timeoutMs: 10_000, connections: 64,
  streams: 16, eventBytes: 64 * 1024,
});

function securityHeaders(res) {
  res.setHeader("Cache-Control", "no-store");
  res.setHeader("Content-Type", "application/json");
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'");
  res.setHeader("Referrer-Policy", "no-referrer");
  res.setHeader("X-Frame-Options", "DENY");
  // Never reuse a connection with unread rejected input.
  res.setHeader("Connection", "close");
}

function deny(res) {
  securityHeaders(res);
  res.statusCode = 400;
  res.end(ERROR_BODY);
}

function isPrivateLanIPv4(host) {
  if (isIP(host) !== 4) return false;
  const [a, b] = host.split(".").map(Number);
  return a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168);
}

function configuration(options) {
  const { authority, origins = [], bindHost = "127.0.0.1", port = 0 } = options;
  try {
    const loopback = ["127.0.0.1", "::1"].includes(bindHost);
    const insecureLan = options.allowInsecureLanBind === true;
    const vpn = options.allowVpnBind === true;
    const autoAuthority = authority === undefined && loopback && port === 0;
    const checkedAuthority = autoAuthority ? "127.0.0.1" : authority;
    const url = new URL(`http://${checkedAuthority}`);
    const bindLiteral = isIP(bindHost) === 6 ? new URL(`http://[${bindHost}]/`).hostname : bindHost;
    if (typeof checkedAuthority !== "string" || url.host !== checkedAuthority || url.pathname !== "/" ||
        url.username || url.password || url.search || url.hash || /[\s\\]/.test(authority) ||
        !Array.isArray(origins) || origins.some(origin => {
          const parsed = new URL(origin);
          return !["http:", "https:"].includes(parsed.protocol) || parsed.origin !== origin;
        }) || !isIP(bindHost) || ["0.0.0.0", "[::]", "[::ffff:0:0]"].includes(bindLiteral) ||
        (vpn && insecureLan) ||
        (insecureLan && (loopback || !isPrivateLanIPv4(bindHost) ||
          options.origins === undefined || authority === undefined)) ||
        (!loopback && !insecureLan && (options.allowVpnBind !== true || options.origins === undefined)) ||
        !Number.isInteger(port) || port < 0 || port > 65535) throw Error();
    const limits = { ...DEFAULT_LIMITS, ...options.limits };
    if (Object.keys(limits).some(key => !(key in DEFAULT_LIMITS)) ||
        !Object.values(limits).every(n => Number.isSafeInteger(n) && n > 0) || limits.pairBytes > 1024 ||
        typeof options.auth?.exchangePairing !== "function" || typeof options.auth?.authenticate !== "function" ||
        typeof options.auth?.subscribeInvalidation !== "function" ||
        typeof options.getTarget !== "function" ||
        (options.subscribeTargetInvalidation !== undefined && typeof options.subscribeTargetInvalidation !== "function") ||
        typeof (options.now ?? Date.now) !== "function" ||
        typeof (options.setTimeout ?? setTimeout) !== "function" ||
        typeof (options.clearTimeout ?? clearTimeout) !== "function") throw Error();
    return { authority, origins: new Set(origins), bindHost, port, limits };
  } catch {
    throw new Error("Invalid gateway configuration");
  }
}

// No URL parser is used on untrusted request targets: normalization must not turn
// a rejected spelling (including percent-encoded or dot segments) into authority.
function admission(req, config) {
  const { limits, authority, origins } = config;
  if (typeof req.url !== "string" || Buffer.byteLength(req.url) > limits.urlBytes ||
      !["/bridge/pair", "/api/sessions", "/api/events"].includes(req.url)) return null;
  if (!Array.isArray(req.rawHeaders) || req.rawHeaders.length % 2 ||
      req.rawHeaders.length / 2 > limits.headerCount) return null;
  const headers = Object.create(null);
  let bytes = 2;
  for (let i = 0; i < req.rawHeaders.length; i += 2) {
    const name = req.rawHeaders[i];
    const value = req.rawHeaders[i + 1];
    if (typeof name !== "string" || typeof value !== "string" ||
        !/^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/.test(name) || /[^\x20-\x7e]/.test(value)) return null;
    bytes += Buffer.byteLength(name) + Buffer.byteLength(value) + 4;
    const lower = name.toLowerCase();
    // Reject duplicates rather than relying on Node's field-specific merging.
    if (lower in headers) return null;
    headers[lower] = value;
  }
  if (typeof authority !== "string" || bytes > limits.headerBytes || headers.host !== authority ||
      (headers.origin !== undefined && !origins.has(headers.origin)) ||
      headers["transfer-encoding"] !== undefined || headers.upgrade !== undefined ||
      headers.expect !== undefined || headers["content-encoding"] !== undefined ||
      (headers.connection !== undefined && !/^(?:close|keep-alive)$/i.test(headers.connection)) ||
      (headers["content-length"] !== undefined && !/^(?:0|[1-9][0-9]*)$/.test(headers["content-length"]))) return null;
  if (req.url === "/bridge/pair") {
    if (req.method !== "POST" || headers["content-type"] !== "application/json" ||
        headers.authorization !== undefined || Number(headers["content-length"] ?? 0) > limits.pairBytes) return null;
    return { kind: "pair", headers };
  }
  if (req.method !== "GET" || Number(headers["content-length"] ?? 0) !== 0 ||
      !/^Bearer [A-Za-z0-9_-]{43}$/.test(headers.authorization ?? "")) return null;
  if (req.url === "/api/events" && headers["last-event-id"] !== undefined) return null;
  return { kind: req.url === "/api/events" ? "events" : "sessions", headers };
}

async function collect(source, maxBytes, signal) {
  const chunks = [];
  let size = 0;
  // Race each iterator step against cancellation, including stalled injected transports.
  const iterator = source[Symbol.asyncIterator]();
  let abort;
  const aborted = new Promise((_, reject) => {
    abort = () => reject(new Error("Cancelled"));
    signal.addEventListener("abort", abort, { once: true });
    if (signal.aborted) abort();
  });
  try {
    while (true) {
      const { value, done } = await Promise.race([iterator.next(), aborted]);
      if (done) break;
      const chunk = Buffer.from(value);
      size += chunk.length;
      if (size > maxBytes) throw new Error("Bound exceeded");
      chunks.push(chunk);
    }
    return Buffer.concat(chunks);
  } finally {
    signal.removeEventListener("abort", abort);
  }
}

function builtInTransport(url, { headers, signal, maxHeaderSize }) {
  return new Promise((resolve, reject) => {
    const req = http.request(url, { method: "GET", headers, signal, agent: false, maxHeaderSize }, res => {
      // Node consumes HTTP transfer framing. Only its ordinary framing may be
      // removed here; semantic hop-by-hop fields remain forbidden by SSE policy.
      const headers = { ...res.headers };
      if (/^(?:close|keep-alive)$/i.test(headers.connection ?? "")) delete headers.connection;
      if (headers["transfer-encoding"] === "chunked") delete headers["transfer-encoding"];
      resolve({ statusCode: res.statusCode, headers, body: res });
    });
    req.on("error", reject);
    req.end();
  });
}

// Match one JSON property, not JSON.parse's last-value-wins duplicate keys.
const JSON_STRING = String.raw`"(?:[^"\\\x00-\x1f]|\\(?:["\\/bfnrt]|u[0-9a-fA-F]{4}))*"`;
const PAIR_JSON = new RegExp(String.raw`^\s*\{\s*${JSON_STRING}\s*:\s*${JSON_STRING}\s*\}\s*$`);

const JSON_MEDIA_TYPE = /^application\/(?:json|[a-z0-9][a-z0-9!#$&^_.+-]*\+json)(?:\s*;\s*charset\s*=\s*(?:utf-8|"utf-8"))?\s*$/i;
const NORMALIZATION_PASSES = 4;

function leaks(value, target) {
  const token = new URL(target.url).pathname.slice(1, -1);
  let text = String(value);
  for (let pass = 0; pass <= NORMALIZATION_PASSES; pass++) {
    if (text.includes(token) || text.includes(target.url)) return true;
    if (pass === NORMALIZATION_PASSES) {
      // More decodable escapes mean an ambiguous deeper spelling: deny, not skip.
      return /%[0-9a-f]{2}|\\u[0-9a-f]{4}/i.test(text);
    }
    // Decode ASCII-compatible byte escapes independently. An unrelated "100%"
    // or invalid UTF-8 percent sequence cannot suppress another valid run.
    // Unicode escapes are also checked in raw JSON, including overwritten keys.
    const decoded = decodeEscapes(text);
    if (decoded === text) return false;
    text = decoded;
  }
  return true;
}

function jsonLeaks(value, target) {
  // Iterative traversal also handles deeply nested JSON without recursion limits.
  const pending = [value];
  while (pending.length) {
    const item = pending.pop();
    if (typeof item === "string") {
      if (leaks(item, target)) return true;
    } else if (item !== null && typeof item === "object") {
      for (const [key, child] of Object.entries(item)) {
        if (leaks(key, target)) return true;
        pending.push(child);
      }
    }
  }
  return false;
}

function checkAbort(signal) {
  if (signal.aborted) throw new Error("Cancelled");
}

// The factory is not invoked for already-cancelled operations. Always remove the
// observer, even if the provider never settles. Late transport results are closed.
async function cancellable(factory, signal, late) {
  checkAbort(signal);
  let abort;
  const cancelled = new Promise((_, reject) => {
    abort = () => reject(new Error("Cancelled"));
    signal.addEventListener("abort", abort, { once: true });
  });
  try {
    const work = Promise.resolve().then(() => { checkAbort(signal); return factory(); });
    work.then(value => { if (signal.aborted) late?.(value); }, () => {});
    const result = await Promise.race([work, cancelled]);
    checkAbort(signal);
    return result;
  } finally { signal.removeEventListener("abort", abort); }
}

const SSE_MEDIA_TYPE = /^text\/event-stream(?:\s*;\s*charset\s*=\s*(?:utf-8|"utf-8"))?\s*$/i;
const SSE_FORBIDDEN = /^(?:content-encoding|set-cookie2?|cookie|location|authorization|authentication-info|www-authenticate|proxy-.*|access-control-.*|connection|keep-alive|te|trailer|transfer-encoding|upgrade)$/i;

function decodeEscapes(text) {
  return text.replace(/\\u([0-9a-f]{4})/gi, (_, hex) => String.fromCharCode(parseInt(hex, 16)))
    .replace(/%([0-9a-f]{2})/gi, (_, hex) => String.fromCharCode(parseInt(hex, 16)));
}

function normalize(text) {
  for (let pass = 0; pass < NORMALIZATION_PASSES; pass++) text = decodeEscapes(text);
  return text;
}

// Fixed-size suffixes detect capability fragments concatenated across fields or
// events, without retaining the stream. Raw and semantic channels stay separate.
function eventGuard(target) {
  // Include room for an incomplete Unicode/percent escape at a boundary.
  const length = new URL(target.url).pathname.slice(1, -1).length + 6;
  const tails = { raw: "", fields: "", json: "", keys: "" };
  return (channel, text) => {
    const combined = tails[channel] + text;
    if (leaks(combined, target)) throw new Error("Invalid event");
    tails[channel] = normalize(combined).slice(-length);
  };
}

function validateEvent(text, target, guard) {
  if (/[\x00-\x08\x0b-\x1f\x7f\ufeff]/.test(text)) throw new Error("Invalid event");
  guard("raw", text);
  const data = [];
  for (const line of text.slice(0, -2).split("\n")) {
    if (!line) continue;
    const colon = line.indexOf(":");
    const field = colon === -1 ? line : line.slice(0, colon);
    let value = colon === -1 ? "" : line.slice(colon + 1);
    if (value.startsWith(" ")) value = value.slice(1);
    if (field !== "" && !["data", "event", "id", "retry"].includes(field)) throw new Error("Invalid event");
    if (field === "event" && !/^[A-Za-z0-9_-]{1,64}$/.test(value)) throw new Error("Invalid event");
    if (field === "id" && !/^[A-Za-z0-9_.-]{0,128}$/.test(value)) throw new Error("Invalid event");
    if (field === "retry" && (!/^[0-9]{1,10}$/.test(value) || Number(value) > 2147483647)) throw new Error("Invalid event");
    guard("fields", value);
    if (field === "data") data.push(value);
  }
  const joined = data.join("\n");
  let parsed;
  try { parsed = JSON.parse(joined); } catch { return; } // Plain text data is permitted.
  if (jsonLeaks(parsed, target)) throw new Error("Invalid event");
  // Depth-first iterator frames preserve array/insertion order: visit each key
  // and its subtree before its next sibling. No recursion or breadth queue;
  // frames and object entries are bounded by the already-limited JSON event.
  const frames = [{ entries: [[null, parsed]].values(), array: true }];
  while (frames.length) {
    const frame = frames[frames.length - 1];
    const next = frame.entries.next();
    if (next.done) { frames.pop(); continue; }
    const [key, item] = next.value;
    if (!frame.array) guard("keys", key);
    if (typeof item === "string") guard("json", item);
    else if (item && typeof item === "object") {
      const array = Array.isArray(item);
      frames.push({ entries: array ? item.entries() : Object.entries(item).values(), array });
    }
  }
}

async function drain(res, signal) {
  let ready;
  try {
    await cancellable(() => new Promise(resolve => { ready = resolve; res.once("drain", ready); }), signal);
  } finally { if (ready) res.off("drain", ready); }
}

async function streamEvents(body, res, target, limit, signal, ensureLive) {
  // One allocated event buffer, never an accumulating stream or chunk list.
  const event = Buffer.alloc(limit);
  let used = 0;
  const iterator = body[Symbol.asyncIterator]();
  const guard = eventGuard(target);
  while (true) {
    const { value, done } = await cancellable(() => iterator.next(), signal);
    if (done) {
      if (used) throw new Error("Unterminated event");
      ensureLive(); res.end(); return;
    }
    if (!(value instanceof Uint8Array)) throw new Error("Invalid transport bytes");
    for (const byte of value) {
      ensureLive();
      if (used >= limit) throw new Error("Event bound exceeded");
      event[used++] = byte;
      if (used >= 2 && event[used - 1] === 10 && event[used - 2] === 10) {
        const bytes = event.subarray(0, used);
        const text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes);
        validateEvent(text, target, guard);
        ensureLive();
        if (!res.write(Buffer.from(bytes))) await drain(res, signal);
        used = 0;
      }
    }
  }
}

/** Core only: no extension wiring, logs, relay, redirects or UI. */
export function createGateway(options = {}) {
  const config = configuration(options);
  const { limits } = config;
  const transport = options.transport ?? builtInTransport;
  const now = options.now ?? Date.now;
  const rate = new Map();
  const schedule = options.setTimeout ?? setTimeout;
  const unschedule = options.clearTimeout ?? clearTimeout;
  const operations = new Set();
  let active = 0;
  let streams = 0;
  let closed = false;
  let listenPromise, closePromise, drained;
  const sockets = new Set();
  const invalidateTarget = () => {
    for (const controller of operations) controller.abort();
  };
  let unsubscribeTarget;

  function clockTime() {
    const time = now();
    if (!Number.isSafeInteger(time) || time < 0) throw new Error("Invalid clock");
    return time;
  }

  function alarm(at, callback) {
    let timer;
    let stopped = false;
    const tick = () => {
      if (stopped) return;
      const remaining = at - clockTime();
      if (remaining <= 0) callback();
      else timer = schedule(tick, Math.min(remaining, 2147483647));
    };
    tick();
    return () => { stopped = true; unschedule(timer); };
  }

  function allowPair(address) {
    const time = now();
    if (typeof address !== "string" || !Number.isSafeInteger(time) || time < 0) return false;
    for (const [key, value] of rate) if (time >= value.until) rate.delete(key);
    let entry = rate.get(address);
    if (!entry) {
      if (rate.size >= limits.rateAddresses) return false;
      entry = { until: time + limits.rateWindowMs, attempts: 0 };
      rate.set(address, entry);
    }
    return ++entry.attempts <= limits.pairAttempts;
  }

  async function handler(req, res) {
    let stopDeadline, stopExpiry, unsubscribe;
    let deadlineAt;
    let controller;
    let upstream;
    let admitted = false, streaming = false;
    const abort = () => controller?.abort();
    const upstreamClose = () => { if (!upstream?.body?.readableEnded) abort(); };
    try {
      const request = admission(req, config);
      if (closed || !request || active >= limits.connections ||
          (request.kind === "events" && streams >= limits.streams)) return deny(res);
      active++;
      admitted = true;
      if (request.kind === "events") { streams++; streaming = true; }
      controller = new AbortController();
      operations.add(controller);
      req.on?.("aborted", abort);
      req.on?.("error", abort);
      res.on?.("close", abort);
      res.on?.("error", abort);
      if (req.aborted || res.destroyed) abort();
      deadlineAt = clockTime() + limits.timeoutMs;
      stopDeadline = alarm(deadlineAt, abort);
      if (request.kind === "pair") {
        if (!allowPair(req.socket?.remoteAddress)) return deny(res);
        const body = await collect(req, limits.pairBytes, controller.signal);
        if ((request.headers["content-length"] !== undefined &&
            body.length !== Number(request.headers["content-length"])) || !PAIR_JSON.test(body.toString("utf8"))) return deny(res);
        const value = JSON.parse(body.toString("utf8"));
        if (Object.keys(value)[0] !== "credential" || !/^[A-Za-z0-9_-]{43}$/.test(value.credential)) return deny(res);
        const result = options.auth.exchangePairing(value.credential);
        if (!result) return deny(res);
        securityHeaders(res);
        res.statusCode = 200;
        res.end(JSON.stringify({ token: result.token, sessionId: result.sessionId, expiresAt: result.expiresAt }));
        return;
      }
      // Verify that even a synthetic/unframed GET has no body before touching auth.
      await collect(req, 0, controller.signal);
      const session = options.auth.authenticate(request.headers.authorization.slice(7));
      if (!session) return deny(res);
      const ensureLive = () => {
        if (clockTime() >= Math.min(session.expiresAt, deadlineAt)) abort();
        checkAbort(controller.signal);
      };
      unsubscribe = options.auth.subscribeInvalidation(event => {
        if (event.sessionId === session.sessionId) abort();
      });
      stopExpiry = alarm(session.expiresAt, abort);
      ensureLive();
      const target = parseTowerAnnouncement(JSON.stringify(await cancellable(() => options.getTarget(), controller.signal)));
      ensureLive();
      const destination = new URL(request.kind === "events" ? "api/events" : "api/sessions", target.url);
      const headers = {};
      if (request.kind === "events") headers.accept = "text/event-stream";
      else if (request.headers.accept === "application/json") headers.accept = "application/json";
      upstream = await cancellable(() => transport(destination, { method: "GET", headers,
        signal: controller.signal, maxHeaderSize: limits.headerBytes }), controller.signal,
        value => value?.body?.destroy?.());
      upstream.body?.on?.("error", abort);
      upstream.body?.on?.("close", upstreamClose);
      ensureLive();
      if (upstream.statusCode !== 200) return deny(res);
      const entries = Object.entries(upstream.headers);
      let headerBytes = 0;
      let contentType;
      for (const [key, value] of entries) {
        headerBytes += Buffer.byteLength(key) + Buffer.byteLength(String(value)) + 4;
        if (leaks(key, target) || leaks(value, target)) return deny(res);
        if (request.kind === "events" && SSE_FORBIDDEN.test(key)) return deny(res);
        if (key.toLowerCase() === "content-encoding" && value !== "identity") return deny(res);
        if (key.toLowerCase() === "content-type") {
          if (contentType !== undefined || typeof value !== "string" ||
              !(request.kind === "events" ? SSE_MEDIA_TYPE : JSON_MEDIA_TYPE).test(value)) return deny(res);
          contentType = value;
        }
      }
      if (contentType === undefined || entries.length > limits.headerCount || headerBytes > limits.headerBytes) return deny(res);
      if (request.kind === "events") {
        ensureLive();
        securityHeaders(res);
        res.setHeader("Content-Type", "text/event-stream");
        res.statusCode = 200;
        res.flushHeaders?.();
        await streamEvents(upstream.body, res, target, limits.eventBytes, controller.signal, ensureLive);
        return;
      }
      const body = await collect(upstream.body, limits.responseBytes, controller.signal);
      const text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(body);
      const value = JSON.parse(text);
      if (leaks(text, target) || jsonLeaks(value, target)) return deny(res);
      ensureLive();
      // No upstream response headers survive: content type and defenses are fixed.
      securityHeaders(res);
      res.statusCode = 200;
      res.end(body);
    } catch {
      if (!res.headersSent) deny(res);
      else res.destroy?.();
    } finally {
      stopDeadline?.(); stopExpiry?.(); unsubscribe?.();
      req.off?.("aborted", abort); req.off?.("error", abort);
      res.off?.("close", abort); res.off?.("error", abort);
      controller?.abort();
      operations.delete(controller);
      upstream?.body?.off?.("error", abort);
      upstream?.body?.off?.("close", upstreamClose);
      upstream?.body?.destroy?.();
      if (admitted) active--;
      if (streaming) streams--;
      if (!active) drained?.();
    }
  }

  const serverFactory = options.serverFactory ?? http.createServer;
  const server = serverFactory({ maxHeaderSize: limits.headerBytes, requestTimeout: limits.timeoutMs,
    headersTimeout: limits.timeoutMs, connectionsCheckingInterval: Math.min(limits.timeoutMs, 1000),
    keepAliveTimeout: 1, joinDuplicateHeaders: false }, handler);
  server.maxConnections = limits.connections;
  server.on("connection", socket => {
    if (closed || sockets.size >= limits.connections) { socket.destroy(); return; }
    sockets.add(socket);
    socket.once("close", () => sockets.delete(socket));
  });
  // Do not silently discard fields beyond Node's parser header-count limit.
  server.maxHeadersCount = 0;
  server.on("checkContinue", (_req, res) => deny(res));
  server.on("checkExpectation", (_req, res) => deny(res));
  const rawDenied = `HTTP/1.1 400 Bad Request\r\nConnection: close\r\nCache-Control: no-store\r\nContent-Type: application/json\r\nX-Content-Type-Options: nosniff\r\nContent-Length: ${Buffer.byteLength(ERROR_BODY)}\r\n\r\n${ERROR_BODY}`;
  for (const event of ["upgrade", "connect"]) server.on(event, (_req, socket) => socket.end(rawDenied));
  server.on("clientError", (_error, socket) => { if (socket.writable) socket.end(rawDenied); });
  unsubscribeTarget = options.subscribeTargetInvalidation?.(invalidateTarget);
  return {
    handler, server, invalidateTarget,
    close() {
      if (closePromise) return closePromise;
      closed = true;
      unsubscribeTarget?.(); unsubscribeTarget = undefined;
      invalidateTarget();
      const operationsDone = active ? new Promise(resolve => { drained = resolve; }) : Promise.resolve();
      const stopServer = () => new Promise(resolve => {
        server.close(() => resolve());
        server.closeIdleConnections?.();
        server.closeAllConnections?.();
        for (const socket of sockets) socket.destroy();
      });
      // Listen is allowed to settle, but a close racing it never reopens admission.
      const cleanup = (async () => {
        await listenPromise?.catch(() => {});
        await Promise.all([stopServer(), operationsDone]);
      })();
      closePromise = new Promise((resolve, reject) => {
        const timer = setTimeout(() => reject(new Error("Gateway close timeout")), limits.timeoutMs);
        cleanup.then(() => { clearTimeout(timer); resolve(); }, error => { clearTimeout(timer); reject(error); });
      });
      return closePromise;
    },
    // No arguments accepted: callers cannot override the validated bind via listen().
    listen() {
      if (closed) return Promise.reject(new Error("Gateway is closed"));
      if (listenPromise) return listenPromise;
      listenPromise = new Promise((resolve, reject) => {
        const failed = () => {
          server.off("error", failed); server.off("listening", ready);
          reject(new Error("Gateway listen failed"));
        };
        const ready = () => {
          server.off("error", failed);
          const address = server.address();
          if (config.authority === undefined) {
            config.authority = `${isIP(address.address) === 6 ? `[${address.address}]` : address.address}:${address.port}`;
          }
          resolve(address);
        };
        server.once("error", failed);
        server.once("listening", ready);
        try { server.listen(config.port, config.bindHost); } catch { failed(); }
      });
      return listenPromise;
    },
  };
}
