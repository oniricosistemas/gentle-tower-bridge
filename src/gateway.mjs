import http from "node:http";
import { isIP } from "node:net";
import { TextDecoder } from "node:util";
import { parseTowerAnnouncement } from "./tower-process.mjs";
import { isPrivateLanIPv4 } from "./network.mjs";

const ERROR_BODY = '{"error":"Request denied"}';
const DEFAULT_LIMITS = Object.freeze({
  urlBytes: 2048, headerBytes: 16384, headerCount: 64, pairBytes: 1024,
  responseBytes: 1024 * 1024, requestBytes: 1024 * 1024, pairAttempts: 5, rateAddresses: 1024,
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

function configuration(options) {
  const { authority, origins = [], bindHost = "127.0.0.1", port = 0 } = options;
  try {
    const loopback = ["127.0.0.1", "::1"].includes(bindHost);
    const insecureLan = options.allowInsecureLanBind === true;
    const vpn = options.allowVpnBind === true;
    const serveTowerUi = options.serveTowerUi === true;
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
        (serveTowerUi && !insecureLan) ||
        (insecureLan && (loopback || !isPrivateLanIPv4(bindHost) || port === 0 || port === 80 ||
          options.origins === undefined || authority !== `${bindHost}:${port}`)) ||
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
    return { authority, origins: new Set(origins), bindHost, port, limits, serveTowerUi };
  } catch {
    throw new Error("Invalid gateway configuration");
  }
}

// No URL parser is used on untrusted request targets: normalization must not turn
// a rejected spelling (including percent-encoded or dot segments) into authority.
const API_ROUTES = Object.freeze(["/bridge/pair", "/api/sessions", "/api/events"]);
// Printable path without whitespace, controls or backslashes. The capability
// prefix itself is verified against the live target inside the handler.
const UI_PATH = /^\/[^\x00-\x20\x7f\\]*$/;
// UI request filter: proxy-forwarding, hop-by-hop, client identity and
// authorization headers never reach the upstream; this origin's cookies pass through.
const UI_REQUEST_STRIPPED = /^(host|connection|keep-alive|transfer-encoding|upgrade|te|trailer|proxy-.*|forwarded|x-forwarded-.*|via|origin|accept-encoding|content-length|authorization|x-real-ip|.*client-ip|cf-connecting-ip|cf-pseudo-ipv4|client-ip-version|x-original-forwarded-for|x-remote-addr|x-remote-ip)$/i;
const UI_RESPONSE_STRIPPED = /^(connection|keep-alive|transfer-encoding|upgrade|trailer|proxy-.*|access-control-.*|content-encoding)$/i;
// This is the exact policy the real Gentle Tower serves on its dashboard index
// and assets (browser-proven working), applied ONLY when the upstream omits CSP.
// It is deliberately NOT `default-src 'none'` because that would break the
// dashboard's scripts/styles if it ever applied.
const UI_FALLBACK_CSP = "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'";
// Not-running shape gate: without the live target there is no capability to
// compare against, so shape is the only signal that this could be the
// dashboard's own URL; S5 requires the real dashboard URL to get the
// not-running response when Tower is down. Every other path is denied exactly
// as with Tower up, closing a liveness oracle for unshaped probes. Residual
// (accepted): a shaped probe still distinguishes 503/400 — without the target
// a fake capability is indistinguishable from a real one.
const UI_CAPABILITY_SHAPE = /^\/[A-Za-z0-9_-]{20,}(\/|$)/;

function admission(req, config) {
  const { limits, authority, origins, serveTowerUi } = config;
  if (typeof req.url !== "string" || Buffer.byteLength(req.url) > limits.urlBytes) return null;
  const apiRoute = API_ROUTES.includes(req.url);
  const uiCandidate = !apiRoute && serveTowerUi === true && UI_PATH.test(req.url);
  if (!apiRoute && !uiCandidate) return null;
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
      headers["transfer-encoding"] !== undefined || headers.upgrade !== undefined ||
      headers.expect !== undefined || headers["content-encoding"] !== undefined ||
      (headers.connection !== undefined && !/^(?:close|keep-alive)$/i.test(headers.connection)) ||
      (headers["content-length"] !== undefined && !/^(?:0|[1-9][0-9]*)$/.test(headers["content-length"]))) return null;
  if (uiCandidate) {
    // UI POSTs require this listener's exact LAN origin; reads may omit it.
    // The API origins list never grants UI admission.
    if ((req.method === "POST" || headers.origin !== undefined) &&
        headers.origin !== `http://${authority}`) return null;
    if (!["GET", "HEAD", "POST"].includes(req.method)) return null;
    if (Number(headers["content-length"] ?? 0) > limits.requestBytes) return null;
    // Only POST may carry a body; GET/HEAD framing stays unambiguous.
    if (req.method !== "POST" && Number(headers["content-length"] ?? 0) !== 0) return null;
    return { kind: "ui", headers, url: req.url, method: req.method };
  }
  if (headers.origin !== undefined && !origins.has(headers.origin)) return null;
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

function builtInTransport(url, { headers, signal, maxHeaderSize, method = "GET", body }) {
  return new Promise((resolve, reject) => {
    const req = http.request(url, { method, headers, signal, agent: false, maxHeaderSize }, res => {
      // Node consumes HTTP transfer framing. Only its ordinary framing may be
      // removed here; semantic hop-by-hop fields remain forbidden by SSE policy.
      const headers = { ...res.headers };
      if (/^(?:close|keep-alive)$/i.test(headers.connection ?? "")) delete headers.connection;
      if (headers["transfer-encoding"] === "chunked") delete headers["transfer-encoding"];
      resolve({ statusCode: res.statusCode, headers, body: res });
    });
    req.on("error", reject);
    if (body !== undefined) req.end(body);
    else req.end();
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

// Controlled-decode bound for the UI path-admission gate below. Mirrors the
// bounded fail-closed precedent of NORMALIZATION_PASSES: output still changing
// at the cap is denied as ambiguous.
const DECODE_PASSES = 8;

// Byte-wise Latin-1 percent decode used ONLY for pattern decisions in the
// controlled-decode gate below; its result is never forwarded and no UTF-8
// interpretation happens (Latin-1 bytes are enough for the patterns checked).
// Every well-formed %XX becomes String.fromCharCode(XX); any other % (a
// malformed escape) stays literal.
function decodeLatin1Percent(text) {
  return text.replace(/%([0-9a-f]{2})/gi, (_, hex) => String.fromCharCode(parseInt(hex, 16)));
}

// Dangerous forms checked on every controlled-decode pass output: dot
// segments, a literal backslash, encoded separators still on the surface, and
// control bytes. 0x20 is deliberately excluded: a decoded %20 space is a
// legitimate path character and must not be denied.
function dangerousPath(text) {
  return /(^|\/)\.\.?(\/|$)/.test(text) || text.includes("\\") ||
    /%2e|%2f|%5c/i.test(text) || /[\x00-\x1f\x7f]/.test(text);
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

// Raw byte relay for the opt-in UI proxy: the dashboard owns its framing.
// Deadline, abort and connection bounds still apply; unlike the API SSE path
// no grammar/leak validation runs because the client already presented the
// capability and the upstream is the loopback Tower it came from.
async function relayStream(body, res, signal) {
  const iterator = body[Symbol.asyncIterator]();
  while (true) {
    const { value, done } = await cancellable(() => iterator.next(), signal);
    if (done) { res.end(); return; }
    if (!(value instanceof Uint8Array)) throw new Error("Invalid transport bytes");
    if (!res.write(Buffer.from(value))) await drain(res, signal);
  }
}

/** Core only: no extension wiring, logs or redirects. */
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
      if (request.kind === "ui") {
        const targetValue = options.getTarget();
        if (!targetValue) {
          // Shape-gated before parseTowerAnnouncement (which needs the target):
          // only a capability-shaped path can be the dashboard's own URL.
          if (!UI_CAPABILITY_SHAPE.test(request.url.split("?")[0])) return deny(res);
          securityHeaders(res);
          res.statusCode = 503;
          res.end('{"error":"Tower not running"}');
          return;
        }
        const target = parseTowerAnnouncement(JSON.stringify(targetValue));
        const targetUrl = new URL(target.url);
        const capability = targetUrl.pathname.replace(/\/$/, "");
        // A non-root capability prefix is required for the subtree gate to mean anything.
        if (capability === "" || !capability.startsWith("/")) return deny(res);
        const pathOnly = request.url.split("?")[0];
        // Only the live capability subtree exists; dot segments are rejected so
        // URL normalization can never escape it.
        if (pathOnly !== capability && !pathOnly.startsWith(`${capability}/`)) return deny(res);
        if (/(^|\/)\.\.?(\/|$)/.test(pathOnly)) return deny(res);
        // Duplicate slashes create empty segments that both subtree checks pass
        // and the upstream would receive literally; fail-closed like dot segments.
        if (pathOnly.includes("//")) return deny(res);
        // No encoded separators or backslashes: an upstream that decodes before
        // splitting must not reinterpret the subtree suffix.
        if (/%2e|%2f|%5c/i.test(pathOnly)) return deny(res);
        // Controlled decode: an upstream that decodes before splitting must not be
        // able to reinterpret the subtree suffix at any encoding depth. Each pass
        // decodes well-formed %XX to its Latin-1 byte (pattern checks only — the
        // forwarded path stays raw); stable output means no further encoding layers.
        // The pass cap fails closed like the API-side normalization bound.
        let previous = pathOnly;
        let stable = false;
        for (let pass = 0; pass < DECODE_PASSES; pass++) {
          const next = decodeLatin1Percent(previous);
          if (next === previous) { stable = true; break; }
          if (dangerousPath(next)) return deny(res);
          previous = next;
        }
        if (!stable) return deny(res);
        const destination = new URL(request.url, targetUrl);
        // The WHATWG parser resolves percent-encoded dot segments, so the raw
        // check above is not enough: re-check the normalized destination so no
        // spelling can leave the live capability subtree.
        const normalizedPath = destination.pathname.replace(/\/$/, "");
        if (destination.origin !== targetUrl.origin ||
            (normalizedPath !== capability && !normalizedPath.startsWith(`${capability}/`))) return deny(res);
        // Only a request that will actually be forwarded is read: buffering the
        // body before the Tower/capability checks lets a LAN client pin up to
        // limits.requestBytes per POST inside limits.connections for a request
        // that is denied anyway. The content-length mismatch deny must run
        // after the body is read (it compares body.length).
        const body = request.method === "POST"
          ? await collect(req, limits.requestBytes, controller.signal)
          : await collect(req, 0, controller.signal);
        if (request.headers["content-length"] !== undefined &&
            body.length !== Number(request.headers["content-length"])) return deny(res);
        const forward = {};
        for (const [key, value] of Object.entries(request.headers)) {
          if (!UI_REQUEST_STRIPPED.test(key)) forward[key] = value;
        }
        // Tower checks POST Origin against its own loopback origin, not the LAN origin.
        if (request.method === "POST") forward.origin = targetUrl.origin;
        if (body.length) forward["content-length"] = String(body.length);
        upstream = await cancellable(() => transport(destination, {
          method: request.method, headers: forward, body: body.length ? body : undefined,
          signal: controller.signal, maxHeaderSize: limits.headerBytes,
        }), controller.signal, value => value?.body?.destroy?.());
        upstream.body?.on?.("error", abort);
        upstream.body?.on?.("close", upstreamClose);
        const denyUpstream = () => { upstream?.body?.destroy?.(); return deny(res); };
        const ensureDeadline = () => {
          if (clockTime() >= deadlineAt) abort();
          checkAbort(controller.signal);
        };
        ensureDeadline();
        const status = upstream.statusCode;
        // Only successful upstream responses are forwarded: redirects would
        // carry the loopback upstream origin and error pages may leak internals.
        if (!Number.isInteger(status) || status < 200 || status >= 300) return denyUpstream();
        const entries = Object.entries(upstream.headers);
        // headerCount/headerBytes bound only the upstream headers actually
        // forwarded to the client (the three copied fields below). Validation
        // above still runs over EVERY upstream header; the gateway's own fixed
        // response headers (Cache-Control, nosniff, etc.) are constant and not
        // counted. Total received header bytes remain bounded by the
        // transport's maxHeaderSize (limits.headerBytes passed to transport),
        // so dropping discarded headers from the accounting does not unbound
        // the gateway's work.
        let forwardedCount = 0;
        let forwardedHeaderBytes = 0;
        let contentType;
        let contentSecurityPolicy;
        let frameOptions;
        for (const [key, value] of entries) {
          const lower = key.toLowerCase();
          const text = String(value);
          if (!/^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/.test(key) || /[^\x20-\x7e]/.test(text)) return denyUpstream();
          if (lower === "content-encoding" && text.toLowerCase() !== "identity") return denyUpstream();
          if (UI_RESPONSE_STRIPPED.test(lower)) continue;
          if (lower === "content-type") {
            if (contentType !== undefined || !/^[\x20-\x7e]+$/.test(text) ||
                !/^[!#$%&'*+.^_`|~0-9A-Za-z-]+\//.test(text)) return denyUpstream();
            contentType = text;
          } else if (lower === "content-security-policy") contentSecurityPolicy = text;
          else if (lower === "x-frame-options") frameOptions = text;
          else continue;
          // Only copied headers count toward the client-facing bounds.
          forwardedCount++;
          forwardedHeaderBytes += Buffer.byteLength(key) + Buffer.byteLength(text) + 4;
        }
        const bodyless = request.method === "HEAD" || status === 204 || status === 205;
        if ((!bodyless && contentType === undefined) ||
            forwardedCount > limits.headerCount || forwardedHeaderBytes > limits.headerBytes) return denyUpstream();
        if (bodyless) {
          await collect(upstream.body, 0, controller.signal);
          ensureDeadline();
        }
        // Validation phase: resolve the body and reserve the stream slot before
        // the first res.setHeader/res.statusCode, so every fallible step can
        // still respond over an untouched ServerResponse.
        const sse = !bodyless && /^text\/event-stream\b/i.test(contentType);
        let responseBody;
        if (sse) {
          // SSE-ness is known only after the upstream response, so the stream
          // slot is taken here, matching /api/events limits.streams semantics.
          if (streams >= limits.streams) return denyUpstream();
          streams++; streaming = true;
        } else if (!bodyless) {
          responseBody = await collect(upstream.body, limits.responseBytes, controller.signal);
          ensureDeadline();
        }
        res.setHeader("Cache-Control", "no-store");
        res.setHeader("X-Content-Type-Options", "nosniff");
        res.setHeader("Referrer-Policy", "no-referrer");
        if (contentType !== undefined) res.setHeader("Content-Type", contentType);
        res.setHeader("Content-Security-Policy", contentSecurityPolicy ?? UI_FALLBACK_CSP);
        res.setHeader("X-Frame-Options", frameOptions ?? "DENY");
        res.setHeader("Connection", "close");
        res.statusCode = status;
        if (bodyless) {
          res.end();
          return;
        }
        if (sse) {
          res.flushHeaders?.();
          await relayStream(upstream.body, res, controller.signal);
          return;
        }
        res.end(responseBody);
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
