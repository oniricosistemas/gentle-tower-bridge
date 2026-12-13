import assert from "node:assert/strict";
import test from "node:test";
import { Readable } from "node:stream";
import { EventEmitter } from "node:events";
import http from "node:http";
import net from "node:net";
import { DeviceAuth } from "../src/device-auth.mjs";
import { createGateway } from "../src/gateway.mjs";
import { isPrivateLanIPv4 } from "../src/network.mjs";
import { parseTowerAnnouncement } from "../src/tower-process.mjs";

const capability = "privateCapability_123456789";
const target = { schema: "gentle-shell.tower/v1", host: "127.0.0.1", port: 45678,
  url: `http://127.0.0.1:45678/${capability}/` };
const authority = "bridge.vpn:8080";
const origin = "https://bridge.vpn:8080";
function fixture(options = {}) {
  const auth = new DeviceAuth();
  const calls = [];
  const gateway = createGateway({ auth, authority, origins: [origin], getTarget: () => target,
    transport: async (...args) => { calls.push(args); return { statusCode: 200,
      headers: { "content-type": "application/json" }, body: Readable.from(['{"sessions":[]}']) }; }, ...options });
  return { auth, calls, gateway };
}
async function invoke(gateway, options = {}) {
  const { method = "GET", url = "/api/sessions", headers = [], body = "", address = "10.0.0.2", host = authority, onEnd } = options;
  const req = Readable.from(body ? [Buffer.from(body)] : []);
  Object.assign(req, { method, url, rawHeaders: ["Host", host, ...headers],
    socket: { remoteAddress: address } });
  let bytes = 0;
  const res = { headers: {}, body: "", setHeader(k, v) { this.headers[k.toLowerCase()] = v; },
    write(chunk) { this.body += String(chunk); bytes += Buffer.byteLength(String(chunk)); return true; },
    end(value = "") { onEnd?.(); this.body += String(value); bytes += Buffer.byteLength(String(value)); this.finished = true; } };
  await gateway.handler(req, res);
  assert.equal(res.finished, true);
  assert.equal(res.headers["cache-control"], "no-store");
  assert.equal(res.headers["x-content-type-options"], "nosniff");
  return { ...res, bytes };
}
function session(auth) { return auth.exchangePairing(auth.createPairing("device-secret").credential); }
function assertDenied(res, secrets = []) {
  assert.ok(res.statusCode >= 400);
  assert.equal(res.body, '{"error":"Request denied"}');
  for (const secret of [capability, target.url, "device-secret", ...secrets]) assert.ok(!res.body.includes(secret));
}

test("pairing is exact, single-use, private and returns only token/session/expiry", async () => {
  const { auth, gateway, calls } = fixture();
  const { credential } = auth.createPairing("device-secret");
  const request = { method: "POST", url: "/bridge/pair", headers: ["Content-Type", "application/json"],
    body: JSON.stringify({ credential }) };
  const result = await invoke(gateway, request);
  assert.equal(result.statusCode, 200);
  const value = JSON.parse(result.body);
  assert.deepEqual(Object.keys(value).sort(), ["expiresAt", "sessionId", "token"]);
  assert.equal(auth.authenticate(value.token).sessionId, value.sessionId);
  const before = auth.getStatus();
  assertDenied(await invoke(gateway, request), [credential, value.token]);
  assert.deepEqual(auth.getStatus(), before);
  assert.equal(calls.length, 0);
});

test("invalid pairing shape, type, encoding and size preserve live auth", async () => {
  for (const change of [
    { body: "{" }, { body: "null" }, { body: "[]" }, { body: '{"credential":42}' },
    { body: '{"credential":"bad"}' }, { body: '{"credential":"bad","extra":true}' },
    { body: '{"credential":"bad","credential":"bad"}' },
    { body: " ".repeat(1025) }, { headers: [] }, { headers: ["Content-Type", "text/plain"] },
    { headers: ["Content-Type", "application/json; charset=utf-8"] },
    { headers: ["Content-Type", "application/json", "Content-Encoding", "gzip"] },
    { headers: ["Content-Type", "application/json", "Content-Length", "999"] },
  ]) {
    const { auth, gateway, calls } = fixture();
    const { credential } = auth.createPairing("device-secret");
    session(auth);
    const before = auth.getStatus();
    assertDenied(await invoke(gateway, { method: "POST", url: "/bridge/pair",
      body: JSON.stringify({ credential }), headers: ["Content-Type", "application/json"], ...change }), [credential]);
    assert.deepEqual(auth.getStatus(), before);
    assert.equal(calls.length, 0);
  }
  for (const encode of [
    credential => JSON.stringify({ credential, extra: true }),
    credential => `{"credential":"${credential}","credential":"${credential}"}`,
  ]) {
    const { auth, gateway, calls } = fixture();
    const { credential } = auth.createPairing("device-secret");
    const before = auth.getStatus();
    assertDenied(await invoke(gateway, { method: "POST", url: "/bridge/pair",
      headers: ["Content-Type", "application/json"], body: encode(credential) }), [credential]);
    assert.deepEqual(auth.getStatus(), before);
    assert.equal(calls.length, 0);
  }
});

test("one-property JSON accepts escaped string spelling and the 1 KiB boundary", async () => {
  const { auth, gateway, calls } = fixture();
  const { credential } = auth.createPairing("device-secret");
  const escaped = `{"credentia\\u006c":"\\u${credential.charCodeAt(0).toString(16).padStart(4, "0")}${credential.slice(1)}"}`;
  const body = escaped + " ".repeat(1024 - Buffer.byteLength(escaped));
  const result = await invoke(gateway, { method: "POST", url: "/bridge/pair",
    headers: ["Content-Type", "application/json", "Content-Length", "1024"], body });
  assert.equal(result.statusCode, 200);
  assert.ok(auth.authenticate(JSON.parse(result.body).token));
  assert.equal(calls.length, 0);
});

test("pair rate limiter is bounded, expires, and uses socket not forwarding headers", async () => {
  let now = 0;
  const { auth, gateway } = fixture({ now: () => now,
    limits: { pairAttempts: 1, rateAddresses: 1, rateWindowMs: 100 } });
  const credential = auth.createPairing("device-secret").credential;
  const request = { method: "POST", url: "/bridge/pair", headers: ["Content-Type", "application/json"],
    body: '{"credential":"bad"}' };
  assertDenied(await invoke(gateway, request));
  const before = auth.getStatus();
  const valid = { ...request, body: JSON.stringify({ credential }) };
  assertDenied(await invoke(gateway, { ...valid, headers: [...valid.headers, "X-Forwarded-For", "10.0.0.99"] }));
  assertDenied(await invoke(gateway, { ...valid, address: "10.0.0.3" }));
  assert.deepEqual(auth.getStatus(), before);
  now = 100;
  assert.equal((await invoke(gateway, valid)).statusCode, 200);
});

test("admission rejects unsafe targets, methods, identity and framing before auth/upstream", async () => {
  const changes = [
    ...["POST", "PUT", "DELETE", "HEAD", "OPTIONS", "CONNECT", "TRACE"].map(method => ({ method })),
    ...["/", "/assets/a.js", "/api/unknown", "/bridge/pair", "/api/sessions?", "/api/sessions?x=1",
      "http://bridge.vpn/api/sessions", "//api/sessions", "/api/sessions#x", "/api/../api/sessions",
      "/api/%2e%2e/sessions", "/api%2fsessions", "/api%5csessions", "/api/%252e%252e/sessions",
      "/api/%", "/api/%zz", "/api/\\sessions", "/api/\0sessions", "/" + "a".repeat(2048),
      "/%61pi/sessions"].map(url => ({ url })),
    { headers: [] }, { headers: ["Authorization", "bearer TOKEN"] },
    { headers: ["Authorization", "Bearer bad"] },
    { headers: ["Authorization", "Bearer TOKEN", "Authorization", "Bearer TOKEN"] },
    { headers: ["Authorization", "Bearer TOKEN", "Host", authority] },
    { headers: ["Authorization", "Bearer TOKEN", "Origin", "https://evil.invalid"] },
    { headers: ["Authorization", "Bearer TOKEN", "Origin", origin, "Origin", origin] },
    { headers: ["Authorization", "Bearer TOKEN", "Content-Length", "0", "Content-Length", "0"] },
    { headers: ["Authorization", "Bearer TOKEN", "Content-Length", "1"], body: "x" },
    { headers: ["Authorization", "Bearer TOKEN", "Transfer-Encoding", "chunked"] },
    { headers: ["Authorization", "Bearer TOKEN", "Content-Length", "0", "Transfer-Encoding", "chunked"] },
    { headers: ["Authorization", "Bearer TOKEN", "Upgrade", "websocket"] },
    { headers: ["Authorization", "Bearer TOKEN", "Connection", "upgrade"] },
    { headers: ["Authorization", "Bearer TOKEN", "Expect", "100-continue"] },
    { headers: ["Authorization", "Bearer TOKEN", "X-Large", "x".repeat(16384)] },
    { body: "unframed body" },
  ];
  for (const change of changes) {
    const { auth, gateway, calls } = fixture();
    const { token } = session(auth);
    auth.createPairing("pending");
    const before = auth.getStatus();
    const headers = (change.headers ?? ["Authorization", "Bearer TOKEN"]).map(s => s.replaceAll("TOKEN", token));
    const res = await invoke(gateway, { ...change, headers });
    assertDenied(res, [token]);
    assert.equal(calls.length, 0, JSON.stringify(change));
    assert.deepEqual(auth.getStatus(), before);
  }
  for (const host of [undefined, "evil.invalid", "BRIDGE.vpn:8080", "bridge.vpn:8080, evil.invalid"]) {
    const { gateway, calls } = fixture();
    const req = Readable.from([]);
    Object.assign(req, { method: "GET", url: "/api/sessions", rawHeaders: host ? ["Host", host] : [], socket: {} });
    const res = { setHeader() {}, end(body) { this.body = body; } };
    await gateway.handler(req, res);
    assertDenied(res);
    assert.equal(calls.length, 0);
  }
});

test("sessions uses exact private capability destination and request/response allowlists", async () => {
  let call;
  const { auth, gateway } = fixture({ transport: async (...args) => {
    call = args;
    return { statusCode: 200, headers: { "content-type": "application/json", "set-cookie": "secret=x",
      location: "/other", "www-authenticate": "Basic", "access-control-allow-origin": "*",
      connection: "keep-alive", "x-internal": "secret" }, body: Readable.from(['{"sessions":[]}']) };
  } });
  const { token } = session(auth);
  const res = await invoke(gateway, { headers: ["Authorization", `Bearer ${token}`, "Accept", "application/json",
    "Origin", origin, "Cookie", "secret=x", "Referer", "https://private", "Forwarded", "host=evil",
    "X-Forwarded-For", "10.2.3.4", "Connection", "keep-alive"] });
  assert.equal(res.statusCode, 200);
  assert.equal(res.body, '{"sessions":[]}');
  assert.equal(call[0].href, `${target.url}api/sessions`);
  assert.deepEqual(call[1].headers, { accept: "application/json" });
  assert.equal(call[1].method, "GET");
  for (const key of ["set-cookie", "location", "www-authenticate", "access-control-allow-origin", "x-internal"])
    assert.equal(res.headers[key], undefined);
  assert.equal(res.headers.connection, "close"); // bridge-owned, never upstream keep-alive
});

test("proxy buffers and rejects redirects, oversized bodies, failures and capability leaks", async () => {
  for (const upstream of [
    () => ({ statusCode: 302, headers: { location: target.url }, body: Readable.from(["redirect"]) }),
    () => ({ statusCode: 200, headers: { "content-type": "application/json" }, body: Readable.from(["x".repeat(65)]) }),
    () => { throw new Error(`internal ${target.url}`); },
    () => ({ statusCode: 200, headers: { "content-type": "application/json", "x-hidden": target.url }, body: Readable.from(['"safe"']) }),
    () => ({ statusCode: 200, headers: { "content-type": "application/json" }, body: Readable.from(['"prefix', capability.slice(0, 10), capability.slice(10), '"']) }),
    () => ({ statusCode: 200, headers: { "content-type": "application/json" }, body: Readable.from([JSON.stringify(target.url)]) }),
    () => ({ statusCode: 500, headers: {}, body: Readable.from(["internal"]) }),
    () => ({ statusCode: 200, headers: { "content-type": "application/json", "content-encoding": "gzip" }, body: Readable.from(["compressed"]) }),
    () => ({ statusCode: 200, headers: { "content-type": "application/json" }, body: (async function* () { yield "partial"; throw Error(target.url); })() }),
  ]) {
    const { auth, gateway } = fixture({ transport: async () => upstream(), limits: { responseBytes: 64 } });
    const { token } = session(auth);
    const before = auth.getStatus();
    const res = await invoke(gateway, { headers: ["Authorization", `Bearer ${token}`] });
    assertDenied(res, [token]);
    assert.equal(res.bytes, Buffer.byteLength('{"error":"Request denied"}'));
    assert.deepEqual(auth.getStatus(), before);
  }
});

const percentEncode = text => [...text].map(char => `%${char.charCodeAt(0).toString(16)}`).join("");
const unicodeEncode = text => [...text].map(char => `\\u${char.charCodeAt(0).toString(16).padStart(4, "0")}`).join("");
const jsonHeaders = { "content-type": "application/json" };
for (const [name, headers, body] of [
  ["invalid JSON", jsonHeaders, "not JSON"],
  ["truncated JSON", jsonHeaders, '{"sessions":['],
  ["JSON with HTML media type", { "content-type": "text/html" }, '{"sessions":[]}'],
  ["missing media type", {}, '{"sessions":[]}'],
  ["invalid UTF-8", jsonHeaders, Buffer.concat([Buffer.from('{"value":"'), Buffer.from([0xc3, 0x28]), Buffer.from('"}')])],
  ["percent capability with unrelated invalid percent", jsonHeaders, JSON.stringify({ value: percentEncode(capability), note: "100%" })],
  ["malformed JSON with unicode capability", jsonHeaders, `{"value":"${unicodeEncode(capability)}",`],
  ["unicode-decoded JSON key", jsonHeaders, `{"${unicodeEncode(capability)}":true}`],
  ["mixed nested encoding in JSON value", jsonHeaders, JSON.stringify({ nested: [{ value: percentEncode(percentEncode(capability.slice(0, 8))) + capability.slice(8) }], note: "100%" })],
  ["percent-encoded JSON key", jsonHeaders, JSON.stringify({ [percentEncode(capability)]: true, note: "100%" })],
  ["unicode capability in overwritten property", jsonHeaders, `{"value":"${unicodeEncode(capability)}","value":"safe"}`],
  ["encoding beyond normalization bound", jsonHeaders, JSON.stringify({ value: "%252525252541" })],
  ["ambiguous media type", { "content-type": "application/json, text/html" }, '{"sessions":[]}'],
  ["non-UTF-8 charset", { "content-type": "application/json; charset=iso-8859-1" }, '{"sessions":[]}'],
]) {
  test(`response validation denies ${name} before releasing bytes`, async () => {
    let upstreamCalls = 0;
    const { auth, gateway } = fixture({ transport: async () => {
      upstreamCalls++;
      return { statusCode: 200, headers, body: Readable.from([body]) };
    } });
    const { token } = session(auth);
    auth.createPairing("pending");
    const before = auth.getStatus();
    const res = await invoke(gateway, { headers: ["Authorization", `Bearer ${token}`] });
    assert.equal(res.statusCode, 400);
    assertDenied(res, [token]);
    assert.equal(res.bytes, Buffer.byteLength('{"error":"Request denied"}'));
    assert.equal(upstreamCalls, 1);
    assert.deepEqual(auth.getStatus(), before);
  });
}

test("validated UTF-8 JSON media types preserve exact response bytes", async () => {
  const body = '{"sessions":[],"note":"100% café","encoded":"%41"}';
  for (const type of ["application/json", 'Application/JSON; charset="UTF-8"', "application/vnd.tower+json"]) {
    const { auth, gateway } = fixture({ transport: async () => ({ statusCode: 200,
      headers: { "content-type": type }, body: Readable.from([Buffer.from(body)]) }) });
    const { token } = session(auth);
    const before = auth.getStatus();
    const res = await invoke(gateway, { headers: ["Authorization", `Bearer ${token}`] });
    assert.equal(res.statusCode, 200);
    assert.equal(res.body, body);
    assert.equal(res.bytes, Buffer.byteLength(body));
    assert.deepEqual(auth.getStatus(), before);
  }
});

test("invalid Tower targets never reach transport", async () => {
  for (const change of [{ host: "evil.invalid" }, { url: `http://evil.invalid/${capability}/` },
    { url: `${target.url}?x=1` }, { port: 1 }, { url: "http://127.0.0.1:45678/no/" }]) {
    const { auth, gateway, calls } = fixture({ getTarget: () => ({ ...target, ...change }) });
    const { token } = session(auth);
    assertDenied(await invoke(gateway, { headers: ["Authorization", `Bearer ${token}`] }));
    assert.equal(calls.length, 0);
  }
});

test("valid GET framing and absent Origin remain usable; unproven Accept is dropped", async () => {
  const { auth, gateway, calls } = fixture();
  const { token } = session(auth);
  const before = auth.getStatus();
  const res = await invoke(gateway, { headers: ["Authorization", `Bearer ${token}`,
    "Content-Length", "0", "Accept", "text/html"] });
  assert.equal(res.statusCode, 200);
  assert.equal(res.body, '{"sessions":[]}');
  assert.deepEqual(calls[0][1].headers, {});
  assert.deepEqual(auth.getStatus(), before);
});

test("revoked and expired bearer tokens make no upstream calls", async () => {
  let now = 0;
  const auth = new DeviceAuth({ now: () => now, sessionTtlMs: 10 });
  const { gateway, calls } = fixture({ auth });
  const revoked = session(auth);
  auth.revokeSession(revoked.sessionId);
  const expired = session(auth);
  now = 10;
  for (const { token } of [revoked, expired])
    assertDenied(await invoke(gateway, { headers: ["Authorization", `Bearer ${token}`] }), [token]);
  assert.equal(calls.length, 0);
  assert.deepEqual(auth.getStatus(), { pairings: [], sessions: [] });
});

test("upstream establishment and body deadlines fail generically", async () => {
  const { auth, gateway } = fixture({ limits: { timeoutMs: 20 }, transport: () => new Promise(() => {}) });
  const { token } = session(auth);
  assertDenied(await invoke(gateway, { headers: ["Authorization", `Bearer ${token}`] }), [token]);
  const slow = fixture({ limits: { timeoutMs: 20 }, transport: async () => ({ statusCode: 200, headers: { "content-type": "application/json" },
    body: { [Symbol.asyncIterator]: () => ({ next: () => new Promise(() => {}) }) } }) });
  const slowSession = session(slow.auth);
  assertDenied(await invoke(slow.gateway, { headers: ["Authorization", `Bearer ${slowSession.token}`] }));
});

test("listen rejects wildcard and implicit VPN binding", async () => {
  for (const options of [{ bindHost: "0.0.0.0", allowVpnBind: true }, { bindHost: "::", allowVpnBind: true },
    { bindHost: "0:0:0:0:0:0:0:0", allowVpnBind: true }, { bindHost: "::ffff:0.0.0.0", allowVpnBind: true },
    { bindHost: "10.0.0.1" }, { authority: undefined, bindHost: "10.0.0.1", allowVpnBind: true },
    { bindHost: "203.0.113.10", port: 80, authority: "203.0.113.10:80", origins: [], allowVpnBind: true },
    { authority: "evil/path" }, { origins: ["*"] },
    { limits: { pairBytes: 1025 } }, { limits: { responseBytes: 0 } },
    { limits: { streams: 0 } }, { limits: { eventBytes: -1 } },
    { limits: { eventBytes: 1.5 } }, { setTimeout: 42 }, { clearTimeout: 42 }]) {
    assert.throws(() => fixture(options), /Invalid gateway configuration/);
  }
});

test("private LAN classification accepts RFC1918 and rejects public and CGNAT addresses", () => {
  for (const host of ["10.0.0.1", "172.16.0.1", "172.31.255.254", "192.168.1.192"]) {
    assert.equal(isPrivateLanIPv4(host), true);
  }
  for (const host of ["8.8.8.8", "100.64.0.1", "127.0.0.1", "169.254.1.1", "224.0.0.1"]) {
    assert.equal(isPrivateLanIPv4(host), false);
  }
});

test("experimental insecure LAN binding requires a distinct acknowledgement and canonical private IPv4", () => {
  for (const bindHost of [
    "10.0.0.1", "10.255.255.254", "172.16.0.1", "172.31.255.254",
    "192.168.0.1", "192.168.255.254",
  ]) {
    assert.doesNotThrow(() => fixture({
      bindHost, port: 8080, authority: `${bindHost}:8080`, origins: [], allowInsecureLanBind: true,
    }));
  }

  for (const bindHost of [
    "0.0.0.0", "0.1.2.3", "9.255.255.255", "11.0.0.0", "100.64.0.1",
    "127.0.0.1", "169.254.1.1", "172.15.255.255", "172.32.0.0",
    "192.0.2.1", "192.167.255.255", "192.169.0.0", "224.0.0.1",
    "255.255.255.255", "::1", "::ffff:192.168.1.1", "192.168.1.01",
    "192.168.1", "192.168.1.1/24", "lan.example",
  ]) {
    assert.throws(() => fixture({
      bindHost, port: 8080, authority: `${bindHost}:8080`, origins: [], allowInsecureLanBind: true,
    }), /Invalid gateway configuration/);
  }

  for (const options of [
    { bindHost: "192.168.1.20", port: 8080, authority: "192.168.1.20:8080", origins: [] },
    { bindHost: "192.168.1.20", port: 8080, authority: "192.168.1.20:8080", origins: [], allowInsecureLanBind: false },
    { bindHost: "192.168.1.20", port: 8080, authority: "192.168.1.20:8080", origins: [], allowInsecureLanBind: "true" },
    { bindHost: "192.168.1.20", port: 8080, authority: "192.168.1.20:8080", origins: undefined, allowInsecureLanBind: true },
    { bindHost: "192.168.1.20", port: 8080, authority: undefined, origins: [], allowInsecureLanBind: true },
    { bindHost: "192.168.1.20", port: 0, authority: "192.168.1.20:0", origins: [], allowInsecureLanBind: true },
    { bindHost: "192.168.1.20", port: 80, authority: "192.168.1.20:80", origins: [], allowInsecureLanBind: true },
    { bindHost: "192.168.1.20", port: 8080, authority: "192.168.1.21:8080", origins: [], allowInsecureLanBind: true },
    { bindHost: "192.168.1.20", port: 8080, authority: "192.168.1.20:8080", origins: [], allowVpnBind: true, allowInsecureLanBind: true },
  ]) {
    assert.throws(() => fixture(options), /Invalid gateway configuration/);
  }
});

test("experimental LAN option does not change existing loopback or VPN admission", () => {
  assert.doesNotThrow(() => fixture());
  assert.doesNotThrow(() => fixture({ allowInsecureLanBind: false }));
  assert.doesNotThrow(() => fixture({ allowInsecureLanBind: "false" }));
  assert.doesNotThrow(() => fixture({
    bindHost: "203.0.113.10", port: 8080, authority: "203.0.113.10:8080", origins: [], allowVpnBind: true,
  }));
  assert.throws(() => fixture({
    bindHost: "127.0.0.1", port: 8080, authority: "127.0.0.1:8080", origins: [], allowInsecureLanBind: true,
  }), /Invalid gateway configuration/);
});

test("experimental LAN bind uses the exact private interface and retains read-only admission", async () => {
  const bindHost = "192.168.1.20";
  const lanAuthority = `${bindHost}:8080`;
  let listened;
  const server = Object.assign(new EventEmitter(), {
    address: () => ({ address: bindHost, family: "IPv4", port: 8080 }),
    listen(port, host) { listened = { port, host }; queueMicrotask(() => this.emit("listening")); },
    close(callback) { callback(); },
    closeIdleConnections() {},
    closeAllConnections() {},
  });
  const { auth, gateway, calls } = fixture({
    bindHost, port: 8080, authority: lanAuthority, origins: [], allowInsecureLanBind: true,
    serverFactory: () => server,
  });
  assert.deepEqual(await gateway.listen(), { address: bindHost, family: "IPv4", port: 8080 });
  assert.deepEqual(listened, { port: 8080, host: bindHost });
  const { token } = session(auth);
  assert.equal((await invoke(gateway, { host: lanAuthority,
    headers: ["Authorization", `Bearer ${token}`] })).statusCode, 200);
  assertDenied(await invoke(gateway, { host: "192.168.1.21:8080",
    headers: ["Authorization", `Bearer ${token}`] }), [token]);
  assertDenied(await invoke(gateway, { method: "POST", url: "/api/action", host: lanAuthority,
    headers: ["Authorization", `Bearer ${token}`] }), [token]);
  assert.equal(calls.length, 1);
  await gateway.close();
});

function request(port, method, path, headers = {}, body) {
  return new Promise((resolve, reject) => {
    const req = http.request({ hostname: "127.0.0.1", port, method, path,
      headers: { host: authority, ...headers } }, res => {
      let text = "";
      res.on("data", chunk => { text += chunk; });
      res.on("end", () => resolve({ statusCode: res.statusCode, headers: res.headers, body: text }));
    });
    req.on("error", reject);
    req.end(body);
  });
}
test("real loopback port zero: pair then authenticated sessions with built-in transport", async t => {
  let upstreamCalls = 0;
  const upstream = http.createServer((req, res) => {
    upstreamCalls++;
    assert.equal(req.url, `/${capability}/api/sessions`);
    assert.equal(req.headers.authorization, undefined);
    assert.equal(req.headers.cookie, undefined);
    res.setHeader("Content-Type", "application/json");
    res.end('{"sessions":[]}');
  });
  await new Promise(resolve => upstream.listen(0, "127.0.0.1", resolve));
  t.after(() => new Promise(resolve => upstream.close(resolve)));
  const port = upstream.address().port;
  const auth = new DeviceAuth();
  const gateway = createGateway({ auth, authority, origins: [origin],
    getTarget: () => ({ ...target, port, url: `http://127.0.0.1:${port}/${capability}/` }) });
  await gateway.listen();
  t.after(() => new Promise(resolve => gateway.server.close(resolve)));
  assert.equal(gateway.server.address().address, "127.0.0.1");
  const gatewayPort = gateway.server.address().port;
  const { credential } = auth.createPairing("integration-device");
  const paired = await request(gatewayPort, "POST", "/bridge/pair", { "content-type": "application/json" }, JSON.stringify({ credential }));
  assert.equal(paired.statusCode, 200);
  const { token } = JSON.parse(paired.body);
  const sessions = await request(gatewayPort, "GET", "/api/sessions", { authorization: `Bearer ${token}` });
  assert.equal(sessions.statusCode, 200);
  assert.equal(sessions.body, '{"sessions":[]}');
  assert.equal(upstreamCalls, 1);
  assertDenied(await request(gatewayPort, "GET", "/api/events?bad", { authorization: `Bearer ${token}` }));
  assert.equal(upstreamCalls, 1);
});

// Manual scheduler and push source: no sleeps, no worktree scratch.
function clock() {
  let time = 1000, serial = 0;
  const timers = new Map();
  return { now: () => time, timers,
    setTimeout(fn, delay) { const id = ++serial; timers.set(id, { at: time + delay, fn }); return id; },
    clearTimeout(id) { timers.delete(id); },
    advance(ms) { time += ms; for (const [id, timer] of [...timers]) if (timer.at <= time) {
      timers.delete(id); timer.fn();
    } },
  };
}
async function flush() { await new Promise(resolve => setImmediate(resolve)); }
function source() {
  const queue = []; let pending; let ended = false; let error;
  return Object.assign(new EventEmitter(), { reads: 0, destroyed: false,
    push(value) { if (pending) { const p = pending; pending = null; p.resolve({ value, done: false }); }
      else queue.push(value); },
    end(cause) { ended = true; error = cause; if (pending) { const p = pending; pending = null;
      if (error) p.reject(error); else p.resolve({ done: true }); } },
    destroy() { this.destroyed = true; this.end(); },
    [Symbol.asyncIterator]() { return this; },
    next() { this.reads++; if (queue.length) return Promise.resolve({ value: queue.shift(), done: false });
      if (ended) return error ? Promise.reject(error) : Promise.resolve({ done: true });
      return new Promise((resolve, reject) => { pending = { resolve, reject }; }); },
  });
}
function streaming(options = {}) {
  const scheduler = clock();
  const auth = new DeviceAuth({ now: scheduler.now, sessionTtlMs: 500 });
  const body = source();
  let listeners = 0;
  const subscribe = auth.subscribeInvalidation?.bind(auth);
  if (subscribe) auth.subscribeInvalidation = fn => { listeners++; const stop = subscribe(fn);
    return () => { listeners--; stop(); }; };
  const { gateway, calls } = fixture({ auth, ...scheduler, limits: { timeoutMs: 1000, streams: 2 },
    transport: async () => ({ statusCode: 200, headers: { "content-type": "text/event-stream" }, body }), ...options });
  function start(issued = session(auth), extra = {}) {
    const req = Readable.from([]);
    Object.assign(req, { method: "GET", url: "/api/events", rawHeaders: ["Host", authority,
      "Authorization", `Bearer ${issued.token}`], socket: { remoteAddress: "10.0.0.2" }, ...extra });
    const res = new EventEmitter();
    Object.assign(res, { headers: {}, chunks: [], headersSent: false, blocked: false,
      setHeader(key, value) { this.headers[key.toLowerCase()] = value; },
      flushHeaders() { this.headersSent = true; },
      write(value) { this.headersSent = true; this.chunks.push(String(value)); return !this.blocked; },
      end(value = "") { if (value) this.chunks.push(String(value)); this.finished = true; },
      destroy() { this.destroyed = true; this.emit("close"); },
    });
    return { req, res, issued, done: gateway.handler(req, res) };
  }
  return { scheduler, auth, body, gateway, calls, start, listeners: () => listeners };
}
function clean(h, work) {
  assert.equal(h.scheduler.timers.size, 0);
  assert.equal(h.listeners(), 0);
  assert.equal(work.res.listenerCount("close"), 0);
  assert.equal(work.res.listenerCount("drain"), 0);
  assert.equal(work.req.listenerCount("aborted"), 0);
}

test("target acquisition deadline releases capacity and never starts late transport", async () => {
  const scheduler = clock(); let stalled = true; let resolveTarget;
  const { gateway, auth, calls } = fixture({ ...scheduler, limits: { timeoutMs: 10, connections: 1 },
    getTarget: () => stalled ? new Promise(resolve => { resolveTarget = resolve; }) : target });
  const issued = session(auth);
  const pending = invoke(gateway, { headers: ["Authorization", `Bearer ${issued.token}`] });
  await flush(); scheduler.advance(10); await flush();
  // Assert settlement before awaiting: the baseline cannot hang this test.
  let settled = false; pending.then(() => { settled = true; }); await flush();
  assert.equal(settled, true);
  assertDenied(await pending);
  stalled = false;
  assert.equal((await invoke(gateway, { headers: ["Authorization", `Bearer ${issued.token}`] })).statusCode, 200);
  resolveTarget(target); await flush();
  assert.equal(calls.length, 1);
  assert.equal(scheduler.timers.size, 0);
});

test("SSE authenticated incremental success preserves events and security headers", async () => {
  const h = streaming(); const work = h.start(); await flush();
  h.body.push(Buffer.from('event: update\ndata: {"ok":')); await flush();
  assert.deepEqual(work.res.chunks, []);
  h.body.push(Buffer.from('true}\nid: 1\nretry: 100\n: comment\n\n')); await flush();
  h.body.end(); await work.done;
  assert.equal(work.res.statusCode, 200);
  assert.equal(work.res.chunks.join(""), 'event: update\ndata: {"ok":true}\nid: 1\nretry: 100\n: comment\n\n');
  assert.equal(work.res.headers["content-type"], "text/event-stream");
  assert.equal(work.res.headers["cache-control"], "no-store");
  assert.equal(h.body.destroyed, true); clean(h, work);
});

for (const cause of ["expiry", "session", "device", "disconnect", "abort", "deadline", "error", "eof", "gateway-close"]) {
  test(`SSE cancellation cleans everything: ${cause}`, async () => {
    const h = streaming(); const work = h.start(); await flush();
    assert.equal(work.res.statusCode, 200);
    if (cause === "expiry") { h.scheduler.advance(499); await flush(); assert.equal(work.res.destroyed, undefined); h.scheduler.advance(1); }
    if (cause === "session") h.auth.revokeSession(work.issued.sessionId);
    if (cause === "device") h.auth.revokeDevice(work.issued.deviceId);
    if (cause === "disconnect") work.res.emit("close");
    if (cause === "abort") work.req.emit("aborted");
    if (cause === "deadline") h.scheduler.advance(1000);
    if (cause === "error") h.body.end(Error("private internal"));
    if (cause === "eof") h.body.end();
    if (cause === "gateway-close") h.gateway.close();
    await work.done;
    assert.deepEqual(work.res.chunks, []); assert.equal(h.body.destroyed, true); clean(h, work);
  });
}

test("revocation is session-specific and buffered sessions cancel too", async () => {
  const bodies = [source(), source()]; let count = 0;
  const h = streaming({ transport: async () => ({ statusCode: 200,
    headers: { "content-type": "text/event-stream" }, body: bodies[count++] }) });
  const one = h.start(); const two = h.start(h.auth.exchangePairing(h.auth.createPairing("other").credential));
  await flush(); h.auth.revokeSession(one.issued.sessionId); await one.done;
  assert.equal(two.res.destroyed, undefined);
  bodies[1].push(Buffer.from("data: alive\n\n")); bodies[1].end(); await two.done;
  assert.equal(two.res.chunks.join(""), "data: alive\n\n"); clean(h, two);
  const buffered = streaming({ transport: async () => ({ statusCode: 200,
    headers: jsonHeaders, body: source() }) });
  const work = buffered.start(undefined, { url: "/api/sessions" }); await flush();
  buffered.auth.revokeDevice(work.issued.deviceId); await work.done;
  assert.equal(work.res.statusCode, 400); clean(buffered, work);
});

test("SSE backpressure stops reads, drain resumes, cancellation removes drain listener", async () => {
  const h = streaming(); const work = h.start(); work.res.blocked = true; await flush();
  h.body.push(Buffer.from("data: one\n\n")); await flush();
  assert.equal(h.body.reads, 1);
  assert.equal(work.res.listenerCount("drain"), 1);
  work.res.blocked = false; work.res.emit("drain"); await flush();
  assert.equal(h.body.reads, 2);
  work.res.blocked = true; h.body.push(Buffer.from("data: two\n\n")); await flush();
  h.auth.revokeSession(work.issued.sessionId); await work.done; clean(h, work);
});

for (const [name, chunks] of [
  ["UTF-8", [Buffer.from([0xc3, 0x28])]], ["NUL", ["data: a\0b\n\n"]],
  ["unknown field", ["oops: x\n\n"]], ["CR", ["data: a\r\n\r\n"]],
  ["retry", ["retry: -1\n\n"]], ["event", ["event: bad name\n\n"]],
  ["unterminated", ["data: partial"]], ["event size", ["data: " + "x".repeat(128) + "\n\n"]],
  ["chunk capability", ["data: " + capability.slice(0, 10), capability.slice(10) + "\n\n"]],
  ["encoded", ["data: " + percentEncode(capability) + "\n\n"]],
  ["JSON escape", ['data: {"value":"' + unicodeEncode(capability) + '"}\n\n']],
  ["event split", ["data: " + capability.slice(0, 10) + "\n\n", "data: " + capability.slice(10) + "\n\n"]],
  ["JSON event split", ['data: {"value":"' + capability.slice(0, 10) + '"}\n\n',
    'data: {"value":"' + capability.slice(10) + '"}\n\n']],
]) test(`SSE fails closed without releasing violating event: ${name}`, async () => {
  const h = streaming({ limits: { eventBytes: name === "event size" ? 128 : 4096 } });
  const work = h.start(); await flush();
  for (const chunk of chunks) { h.body.push(Buffer.from(chunk)); await flush(); }
  h.body.end(); await work.done;
  assert.equal(work.res.destroyed, true);
  assert.equal(work.res.chunks.length, name.includes("event split") ? 1 : 0);
  assert.ok(!work.res.chunks.join("").includes(capability)); clean(h, work);
});

for (const [name, json] of [
  ["array", '["privateCap","ability_123456789"]'],
  ["object", '{"a":"privateCap","b":"ability_123456789"}'],
  ["nested values", '["privateCap",{"outer":["ability_123456789"]}]'],
  ["nested keys", '{"privateCap":{"ability_123456789":null},"safe":null}'],
]) test(`SSE semantic capability fragments follow JSON order: ${name}`, async () => {
  const h = streaming(); const work = h.start(); await flush();
  const before = h.auth.getStatus();
  h.body.push(Buffer.from(`data: ${json}\n\n`)); h.body.end(); await work.done;
  assert.equal(work.res.statusCode, 200);
  assert.equal(work.res.destroyed, true);
  assert.deepEqual(work.res.chunks, []);
  assert.equal(h.body.destroyed, true);
  assert.deepEqual(h.auth.getStatus(), before);
  clean(h, work);
  for (const event of ["error", "close", "end"]) assert.equal(h.body.listenerCount(event), 0);
});

test("SSE safe JSON ordering preserves exact bytes", async () => {
  for (const json of ['["ability_123456789","privateCap"]',
    '{"a":"ability_123456789","b":"privateCap"}',
    '[{"outer":["ability_123456789"]},"privateCap"]',
    '{"ability_123456789":{"privateCap":null},"safe":null}']) {
    const h = streaming(); const work = h.start(); await flush();
    const event = `data: ${json}\n\n`;
    h.body.push(Buffer.from(event)); h.body.end(); await work.done;
    assert.equal(work.res.statusCode, 200);
    assert.equal(work.res.destroyed, undefined);
    assert.equal(work.res.chunks.join(""), event);
    assert.equal(work.res.finished, true);
    assert.equal(h.body.destroyed, true); clean(h, work);
  }
});

for (const headers of [{}, { "content-type": "text/event-stream; charset=latin1" },
  { "content-type": "text/event-stream", "content-encoding": "identity" },
  ...["set-cookie", "cookie", "location", "www-authenticate", "authentication-info", "access-control-allow-origin", "connection", "transfer-encoding"]
    .map(key => ({ "content-type": "text/event-stream", [key]: "unsafe" }))]) {
  test(`SSE validates upstream headers before release ${JSON.stringify(headers)}`, async () => {
    const h = streaming({ transport: async () => ({ statusCode: 200, headers, body: Readable.from([]) }) });
    const work = h.start(); await work.done;
    assert.equal(work.res.statusCode, 400); assert.equal(work.res.headersSent, false); clean(h, work);
  });
}

for (const event of ["error", "close"]) test(`upstream ${event} cancels during downstream backpressure`, async () => {
  const h = streaming(); const work = h.start(); work.res.blocked = true; await flush();
  h.body.push(Buffer.from("data: first\n\n")); await flush();
  h.body.emit(event, Error("internal")); await flush();
  let settled = false; work.done.then(() => { settled = true; }); await flush();
  assert.equal(settled, true); await work.done; clean(h, work);
  assert.equal(h.body.listenerCount("error"), 0); assert.equal(h.body.listenerCount("close"), 0);
  assert.equal(h.body.listenerCount("end"), 0);
});

for (const outcome of ["drain", "deadline", "revocation"]) test(`normal EOF under backpressure waits for ${outcome}`, async () => {
  const h = streaming({ limits: { timeoutMs: 100 } });
  const work = h.start(); work.res.blocked = true; await flush();
  const event = "data: final\n\n";
  h.body.push(Buffer.from(event)); await flush();
  assert.equal(work.res.listenerCount("drain"), 1);
  h.body.end(); h.body.readableEnded = true; h.body.emit("end"); h.body.emit("close");
  let settled = false; work.done.then(() => { settled = true; }); await flush();
  assert.equal(settled, false);
  assert.equal(work.res.destroyed, undefined);
  assert.equal(work.res.finished, undefined);
  if (outcome === "drain") { work.res.blocked = false; work.res.emit("drain"); }
  if (outcome === "deadline") h.scheduler.advance(100);
  if (outcome === "revocation") h.auth.revokeSession(work.issued.sessionId);
  await work.done;
  assert.equal(work.res.chunks.join(""), event);
  assert.equal(work.res.destroyed, outcome === "drain" ? undefined : true);
  assert.equal(work.res.finished, outcome === "drain" ? true : undefined);
  assert.equal(h.body.destroyed, true); clean(h, work);
  for (const name of ["error", "close", "end"]) assert.equal(h.body.listenerCount(name), 0);
});

test("SSE route retains admission boundary and bounded active streams", async () => {
  const h = streaming({ limits: { streams: 1 } });
  for (const extra of [{ url: "/api/events?token=x" }, { method: "POST" },
    { rawHeaders: ["Host", authority, "Cookie", "token=secret"] },
    { rawHeaders: ["Host", authority, "Authorization", `Bearer ${session(h.auth).token}`, "Last-Event-ID", "1"] }]) {
    const work = h.start(undefined, extra); await work.done; assert.equal(work.res.statusCode, 400);
  }
  const one = h.start(); await flush(); const two = h.start(); await two.done;
  assert.equal(two.res.statusCode, 400); h.body.end(); await one.done; clean(h, one);
});

test("SSE exact event byte boundary accepts split UTF-8 and multiple events in a chunk", async () => {
  const event = "data: café\n\n";
  const bytes = Buffer.from(event);
  const h = streaming({ limits: { eventBytes: bytes.length } });
  const work = h.start(); await flush();
  const split = bytes.indexOf(0xc3) + 1;
  h.body.push(bytes.subarray(0, split)); await flush(); assert.deepEqual(work.res.chunks, []);
  h.body.push(Buffer.concat([bytes.subarray(split), bytes])); h.body.end(); await work.done;
  assert.equal(work.res.chunks.join(""), event + event); clean(h, work);
});

test("all SSE exits release active and stream slots for later requests", async () => {
  for (const reason of ["eof", "revocation", "error", "deadline", "invalid", "disconnect"]) {
    let current;
    const h = streaming({ limits: { streams: 1, connections: 1, timeoutMs: 100 },
      transport: async () => ({ statusCode: 200, headers: { "content-type": "text/event-stream" }, body: current }) });
    current = source(); const one = h.start(); await flush();
    if (reason === "eof") current.end();
    if (reason === "revocation") h.auth.revokeSession(one.issued.sessionId);
    if (reason === "error") current.end(Error("internal"));
    if (reason === "deadline") h.scheduler.advance(100);
    if (reason === "invalid") current.push(Buffer.from("bad: field\n\n"));
    if (reason === "disconnect") one.res.emit("close");
    await one.done; clean(h, one);
    current = source(); const two = h.start(); await flush();
    assert.equal(two.res.statusCode, 200, reason);
    current.push(Buffer.from("data: next\n\n")); current.end(); await two.done;
    assert.equal(two.res.chunks.join(""), "data: next\n\n"); clean(h, two);
  }
});

test("real loopback SSE on port zero with Authorization client and built-in transport", async t => {
  const upstream = http.createServer((req, res) => {
    assert.equal(req.url, `/${capability}/api/events`);
    assert.equal(req.headers.authorization, undefined);
    assert.equal(req.headers.cookie, undefined);
    res.setHeader("Content-Type", "text/event-stream");
    res.write("data: hello\n\n"); res.end("data: bye\n\n");
  });
  await new Promise(resolve => upstream.listen(0, "127.0.0.1", resolve));
  t.after(() => new Promise(resolve => upstream.close(resolve)));
  const port = upstream.address().port;
  const { auth, gateway } = fixture({ transport: undefined,
    getTarget: () => ({ ...target, port, url: `http://127.0.0.1:${port}/${capability}/` }) });
  await gateway.listen(); t.after(() => new Promise(resolve => gateway.server.close(resolve)));
  const result = await request(gateway.server.address().port, "GET", "/api/events", {
    authorization: `Bearer ${session(auth).token}`, cookie: "never-forward=x" });
  assert.equal(result.statusCode, 200); assert.equal(result.body, "data: hello\n\ndata: bye\n\n");
  assert.equal(result.headers["content-type"], "text/event-stream");
});

function rawRequest(port, raw) {
  return new Promise((resolve, reject) => {
    const socket = net.connect({ host: "127.0.0.1", port });
    let response = "";
    socket.setTimeout(2000, () => socket.destroy(new Error("test socket timeout")));
    socket.on("connect", () => socket.write(raw));
    socket.on("data", chunk => { response += chunk; });
    socket.on("end", () => resolve(response));
    socket.on("error", reject);
  });
}

test("real HTTP parser rejects ambiguity, upgrades and oversized headers without upstream calls", async t => {
  const { auth, gateway, calls } = fixture();
  const { token } = session(auth);
  const before = auth.getStatus();
  await gateway.listen();
  t.after(() => new Promise(resolve => gateway.server.close(resolve)));
  const port = gateway.server.address().port;
  const start = `GET /api/sessions HTTP/1.1\r\nHost: ${authority}\r\nAuthorization: Bearer ${token}\r\n`;
  for (const raw of [
    `${start}Authorization: Bearer ${token}\r\n\r\n`,
    `${start}Content-Length: 0\r\nContent-Length: 0\r\n\r\n`,
    `${start}Content-Length: 0\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n`,
    `${start}Upgrade: websocket\r\nConnection: Upgrade\r\n\r\n`,
    `${start}Expect: 100-continue\r\n\r\n`,
    `${start}X-Large: ${"x".repeat(16384)}\r\n\r\n`,
    `${start}Transfer-Encoding: chunked\r\n\r\n0\r\n\r\n`,
  ]) {
    const response = await rawRequest(port, raw);
    assert.match(response, /^HTTP\/1\.1 400 /);
    assert.equal(response.split("\r\n\r\n")[1], '{"error":"Request denied"}');
    assert.ok(!response.includes(token));
    assert.ok(!response.includes(capability));
    assert.equal(calls.length, 0);
    assert.deepEqual(auth.getStatus(), before);
  }
});

test("target invalidation cancels work without disabling listener and permits fresh recovery", async () => {
  let current = target, signal, notify, recover = false;
  const { auth, gateway } = fixture({ getTarget: () => current,
    subscribeTargetInvalidation: listener => { notify = listener; return () => { notify = undefined; }; },
    transport: async (_url, options) => {
      signal = options.signal;
      if (recover) return { statusCode: 200, headers: { "content-type": "application/json" }, body: Readable.from(["[]"]) };
      return new Promise(() => {});
    } });
  const { token } = session(auth);
  const work = invoke(gateway, { headers: ["Authorization", `Bearer ${token}`] });
  while (!signal) await new Promise(resolve => setImmediate(resolve));
  current = undefined;
  notify();
  assert.equal(signal.aborted, true);
  assertDenied(await work);
  assertDenied(await invoke(gateway, { headers: ["Authorization", `Bearer ${token}`] }));
  current = { ...target, url: target.url.replace(capability, "replacementCapability123456789") };
  recover = true;
  assert.equal((await invoke(gateway, { headers: ["Authorization", `Bearer ${token}`] })).statusCode, 200);
  await gateway.close();
  assert.equal(notify, undefined);
});

test("loopback auto-authority and concurrent listen/close are self-bound and bounded", async () => {
  const { gateway, auth } = fixture({ authority: undefined, origins: [] });
  const [a, b] = await Promise.all([gateway.listen(), gateway.listen()]);
  assert.deepEqual(a, b);
  const { token } = session(auth);
  const fetchRoute = host => new Promise((resolve, reject) => {
    http.get({ host: "127.0.0.1", port: a.port, path: "/api/sessions",
      headers: { host, authorization: `Bearer ${token}` } }, res => {
      res.resume(); res.on("end", () => resolve(res.statusCode));
    }).on("error", reject);
  });
  assert.equal(await fetchRoute(`127.0.0.1:${a.port}`), 200);
  assert.equal(await fetchRoute("attacker.invalid"), 400);
  const socket = net.connect(a.port, "127.0.0.1");
  await new Promise(resolve => socket.once("connect", resolve));
  const ended = new Promise(resolve => socket.once("close", resolve));
  await Promise.all([gateway.close(), gateway.close(), ended]);
  await assert.rejects(gateway.listen(), /closed/i);
});

for (const blocked of [false, true]) test(`target invalidation aborts SSE including backpressure: ${blocked}`, async () => {
  let invalidate;
  const h = streaming({ subscribeTargetInvalidation: listener => { invalidate = listener; return () => {}; } });
  const work = h.start(); work.res.blocked = blocked; await flush();
  h.body.push(Buffer.from("data: ready\n\n")); await flush();
  invalidate();
  await work.done;
  assert.equal(work.res.destroyed, true);
  assert.equal(h.body.destroyed, true);
  clean(h, work);
  await h.gateway.close();
});

test("close racing listen never reopens admission and closes idle sockets", async () => {
  const { gateway } = fixture({ authority: undefined });
  const listening = gateway.listen();
  const closing = gateway.close();
  await Promise.all([listening, closing, gateway.close()]);
  assert.equal(gateway.server.listening, false);
  assertDenied(await invoke(gateway));
});

test("close completion is bounded even when an injected server never acknowledges close", async () => {
  const server = Object.assign(new EventEmitter(), { close() {}, closeAllConnections() {}, closeIdleConnections() {} });
  const { gateway } = fixture({ limits: { timeoutMs: 20 }, serverFactory: () => server });
  const closing = gateway.close();
  assert.equal(gateway.close(), closing);
  await assert.rejects(closing, /^Error: Gateway close timeout$/);
  assertDenied(await invoke(gateway));
});

test("socket ownership cannot exceed connection bound and full close destroys owned sockets", async () => {
  const server = Object.assign(new EventEmitter(), { close(callback) { callback(); } });
  const { gateway } = fixture({ limits: { connections: 1 }, serverFactory: () => server });
  const socket = () => Object.assign(new EventEmitter(), {
    destroyed: false, destroy() { this.destroyed = true; this.emit("close"); },
  });
  const first = socket(), extra = socket();
  server.emit("connection", first); server.emit("connection", extra);
  assert.equal(first.destroyed, false); assert.equal(extra.destroyed, true);
  await gateway.close();
  assert.equal(first.destroyed, true);
  const late = socket(); server.emit("connection", late); assert.equal(late.destroyed, true);
});

const lanAuthority = "192.168.1.20:8080";
const lanOrigin = `http://${lanAuthority}`;
const capabilityPath = `/${capability}`;
function uiFixture(options = {}) {
  const calls = [];
  const auth = new DeviceAuth();
  const gateway = createGateway({
    auth, getTarget: () => target,
    bindHost: "192.168.1.20", port: 8080, authority: lanAuthority,
    origins: [], allowInsecureLanBind: true, serveTowerUi: true,
    transport: async (url, init) => {
      calls.push({ url: url.toString(), method: init.method, headers: init.headers, body: init.body });
      return { statusCode: 200, headers: { "content-type": "text/html; charset=utf-8" },
        body: Readable.from(["<html>dashboard</html>"]) };
    }, ...options,
  });
  return { calls, gateway };
}

test("LAN UI flag forwards only the live capability subtree", async () => {
  const { calls, gateway } = uiFixture();

  const page = await invoke(gateway, { host: lanAuthority, url: `${capabilityPath}/` });
  assert.equal(page.statusCode, 200);
  assert.equal(page.body, "<html>dashboard</html>");
  assert.equal(page.headers["content-type"], "text/html; charset=utf-8");
  assert.equal(calls.length, 1);
  assert.equal(calls[0].method, "GET");
  assert.equal(calls[0].url, `http://127.0.0.1:45678${capabilityPath}/`);
  assert.equal(calls[0].headers.origin, undefined);
  assert.equal(calls[0].headers.host, undefined);

  const room = await invoke(gateway, { host: lanAuthority, url: `${capabilityPath}/rooms/live?view=1` });
  assert.equal(room.statusCode, 200);
  assert.equal(calls[1].url, `http://127.0.0.1:45678${capabilityPath}/rooms/live?view=1`);

  for (const url of ["/", "/index.html", "/api/action", "/api/sessions",
    `${capabilityPath}X/`, `/other${capabilityPath}/`, `${capabilityPath}/../secret`]) {
    assertDenied(await invoke(gateway, { host: lanAuthority, url }));
  }
  assert.equal(calls.length, 2);
});

test("LAN UI action POST satisfies Tower's exact loopback Origin rule", async () => {
  const upstreamOrigin = `http://${target.host}:${target.port}`;
  const calls = [];
  const { gateway } = uiFixture({ transport: async (url, init) => {
    calls.push({ url: url.href, method: init.method, headers: init.headers, body: String(init.body) });
    if (init.method === "POST" && init.headers.origin !== upstreamOrigin) {
      return { statusCode: 403, headers: {}, body: Readable.from([]) };
    }
    return { statusCode: 202, headers: { "content-type": "application/json" },
      body: Readable.from(['{"accepted":true}']) };
  } });
  const body = JSON.stringify({ text: "hola" });
  const res = await invoke(gateway, {
    method: "POST", host: lanAuthority, url: `${capabilityPath}/api/action`, body,
    headers: ["Origin", lanOrigin, "Content-Type", "application/json",
      "X-Forwarded-Origin", "https://evil.invalid", "Forwarded", "host=evil.invalid;proto=https"],
  });
  assert.equal(res.statusCode, 202);
  assert.equal(res.body, '{"accepted":true}');
  assert.equal(res.headers["content-type"], "application/json");
  assert.equal(calls[0].headers.origin, new URL(calls[0].url).origin,
    "forwarded Origin must match the transport destination");
  assert.deepEqual(calls, [{ url: `${target.url}api/action`, method: "POST", body,
    headers: { origin: upstreamOrigin, "content-type": "application/json",
      "content-length": String(Buffer.byteLength(body)) } }]);
});

test("LAN UI action POST denies absent, foreign or duplicate Origin before forwarding", async () => {
  const { calls, gateway } = uiFixture({ origins: [origin] });
  for (const [label, originHeaders] of [
    ["foreign API-allowlisted Origin", ["Origin", origin]],
    ["duplicate Origin", ["Origin", lanOrigin, "Origin", lanOrigin]],
    ["absent Origin", []],
  ]) {
    const res = await invoke(gateway, {
      method: "POST", host: lanAuthority, url: `${capabilityPath}/api/action`, body: '{"text":"hola"}',
      headers: [...originHeaders, "Content-Type", "application/json", "X-Forwarded-Origin", lanOrigin],
    });
    assert.equal(res.statusCode, 400, label);
    assert.deepEqual(res.headers, denialHeaders);
    assertDenied(res);
    assert.equal(calls.length, 0, label);
  }
});

// Pinning/tripwire: a root (empty) capability must deny with zero upstream calls.
// parseTowerAnnouncement rejects root announcements first, so this passes even
// without the fail-closed guard after `capability` is computed; it pins the
// observable contract that a root capability can never reach the upstream.
test("LAN UI denies root-shape capability announcements with zero upstream calls", async () => {
  for (const url of ["http://127.0.0.1:45678", "http://127.0.0.1:45678/"]) {
    const { calls, gateway } = uiFixture({
      getTarget: () => ({ schema: "gentle-shell.tower/v1", host: "127.0.0.1", port: 45678, url }),
    });
    for (const path of ["/", `${capabilityPath}/`, "/secret"]) {
      assertDenied(await invoke(gateway, { host: lanAuthority, url: path }));
    }
    assert.equal(calls.length, 0);
  }
});

test("capability subtree stays denied without the UI flag", async () => {
  const { calls, gateway } = uiFixture({ serveTowerUi: false });
  for (const url of [`${capabilityPath}/`, `${capabilityPath}/rooms/live`, "/", "/index.html"]) {
    assertDenied(await invoke(gateway, { host: lanAuthority, url }));
  }
  assert.equal(calls.length, 0);
});

test("LAN UI GET enforces exact Host and strips an accepted Origin", async () => {
  const { calls, gateway } = uiFixture();
  assertDenied(await invoke(gateway, { host: "evil.invalid:8080", url: `${capabilityPath}/` }));
  for (const origin of ["https://evil.invalid", "http://192.168.1.20:8081", "null"]) {
    assertDenied(await invoke(gateway, { host: lanAuthority, url: `${capabilityPath}/`, headers: ["Origin", origin] }));
  }
  const sameOrigin = await invoke(gateway, {
    host: lanAuthority, url: `${capabilityPath}/`, headers: ["Origin", lanOrigin],
  });
  assert.equal(sameOrigin.statusCode, 200);
  assert.equal(calls.length, 1);
  assert.equal(calls[0].headers.origin, undefined);
});

test("LAN UI reports a generic not-running response without capability", async () => {
  const { calls, gateway } = uiFixture({ getTarget: () => undefined });
  const res = await invoke(gateway, { host: lanAuthority, url: `${capabilityPath}/` });
  assert.equal(res.statusCode, 503);
  assert.equal(res.body, '{"error":"Tower not running"}');
  assert.equal(res.body.includes(capability), false);
  assert.equal(calls.length, 0);
});

// When Tower is absent (no live target) only a capability-shaped path may get
// the not-running 503; every other path is denied exactly as with Tower up, so
// unshaped probes cannot use the difference as a liveness oracle. The shaped
// 503 below is pinning (passes before and after; the real dashboard URL must
// keep getting it); the unshaped 400 is the behavior change (before the shape
// gate it returned 503).
test("LAN UI not-running response is limited to capability-shaped paths", async () => {
  const { calls, gateway } = uiFixture({ getTarget: () => null });
  const denied = await invoke(gateway, { host: lanAuthority, url: "/anything" });
  assert.equal(denied.statusCode, 400);
  assert.deepEqual(denied.headers, denialHeaders);
  assert.equal(denied.body, '{"error":"Request denied"}');
  assert.equal(denied.bytes, Buffer.byteLength('{"error":"Request denied"}'));
  const shaped = await invoke(gateway, { host: lanAuthority, url: `${capabilityPath}/` });
  assert.equal(shaped.statusCode, 503);
  assert.equal(shaped.body, '{"error":"Tower not running"}');
  assert.equal(shaped.body.includes(capability), false);
  assert.equal(calls.length, 0);
});

// Advisory pin (native review review-260c0c72c4a43308, R3-001): the
// not-running shape gate must accept every path parseTowerAnnouncement
// accepts — if the capability generator and UI_CAPABILITY_SHAPE ever drift
// (shorter token, extra leading segment, different alphabet), the real
// dashboard URL would get a 400 instead of the documented 503 when Tower is
// down. Both directions of the boundary are pinned below; these cases pass
// as-is (pinning, not RED).
test("LAN UI not-running gate accepts every valid announcement shape and rejects invalid ones", async () => {
  const validTokens = ["abcdefghijklmnopqrst", "abcdefghijklmnopqrstu",
    "Aa0_9-Aa0_9-Aa0_9-Aa0_9-", capability];
  for (const token of validTokens) {
    const announcement = { schema: "gentle-shell.tower/v1", host: "127.0.0.1",
      port: 45678, url: `http://127.0.0.1:45678/${token}/` };
    assert.doesNotThrow(() => parseTowerAnnouncement(JSON.stringify(announcement)), token);
    const { calls, gateway } = uiFixture({ getTarget: () => null });
    for (const path of [`/${token}/`, `/${token}`, `/${token}/sub/page`]) {
      const res = await invoke(gateway, { host: lanAuthority, url: path });
      assert.equal(res.statusCode, 503, path);
      assert.equal(res.body, '{"error":"Tower not running"}');
    }
    assert.equal(calls.length, 0);
  }
  // Shapes TOKEN_PATH rejects are denied, not not-running — the gate and the
  // announcement parser agree at the boundary.
  const invalidPaths = ["/abcdefghijklmnopqrs/", "/x/abcdefghijklmnopqrst/",
    "/bad!seg/abcdefghijklmnopqrst/"];
  for (const path of invalidPaths) {
    const announcement = { schema: "gentle-shell.tower/v1", host: "127.0.0.1",
      port: 45678, url: `http://127.0.0.1:45678${path}` };
    assert.throws(() => parseTowerAnnouncement(JSON.stringify(announcement)), path);
    const { calls, gateway } = uiFixture({ getTarget: () => null });
    const res = await invoke(gateway, { host: lanAuthority, url: path });
    assert.equal(res.statusCode, 400, path);
    assert.equal(calls.length, 0);
  }
});

// Advisory pin (native review review-260c0c72c4a43308, R3-002): the shape
// gate strips the query before testing, so a capability-shaped path carrying
// a query still gets the not-running 503 (never the unshaped 400). Passes
// as-is (pinning, not RED).
test("LAN UI not-running response applies to capability-shaped paths with a query", async () => {
  const { calls, gateway } = uiFixture({ getTarget: () => null });
  for (const url of [`${capabilityPath}/?page=1`,
    `${capabilityPath}/sub?next=http://x`, `${capabilityPath}?raw=`]) {
    const res = await invoke(gateway, { host: lanAuthority, url });
    assert.equal(res.statusCode, 503, url);
    assert.equal(res.body, '{"error":"Tower not running"}');
  }
  assert.equal(calls.length, 0);
});

// Memory-bound regression: a denied POST must not buffer its body (up to
// limits.requestBytes) before the Tower/capability checks deny it. The req is
// built inline so the test can observe that the stream was never consumed.
test("LAN UI deny paths leave the request body unread", async () => {
  const payload = "payload that must not be read";
  for (const [options, url, expect] of [
    [{ getTarget: () => null }, `${capabilityPath}/action`, res => {
      assert.equal(res.statusCode, 503);
      assert.equal(res.body, '{"error":"Tower not running"}');
    }],
    [{}, `/other${capabilityPath}/action`, res => assertDenied(res)],
  ]) {
    const { calls, gateway } = uiFixture(options);
    const req = Readable.from([Buffer.from(payload)]);
    Object.assign(req, { method: "POST", url,
      rawHeaders: ["Host", lanAuthority, "Origin", lanOrigin, "Content-Length", String(Buffer.byteLength(payload))],
      socket: { remoteAddress: "10.0.0.2" } });
    const res = { headers: {}, body: "", setHeader(k, v) { this.headers[k.toLowerCase()] = v; },
      end(value = "") { this.body += String(value); this.finished = true; } };
    await gateway.handler(req, res);
    expect(res);
    assert.equal(req.readableEnded, false, "deny path must not consume the request body");
    assert.equal(calls.length, 0);
  }
});

// RED (behavior change): limits.requestBytes is the dedicated dashboard
// upload bound. Pre-fix, createGateway({ limits: { requestBytes: 64 } }) throws
// "Invalid gateway configuration" (requestBytes is an unknown limit key), so
// this test fails before the fix. After it, a declared Content-Length between
// requestBytes and the default responseBytes is denied at admission with zero
// upstream calls, while a body at the requestBytes boundary still forwards.
test("LAN UI POST bodies are bounded by requestBytes independently of responseBytes", async () => {
  const { calls, gateway } = uiFixture({ limits: { requestBytes: 64 } });
  const over = "x".repeat(100);
  const denied = await invoke(gateway, {
    method: "POST", host: lanAuthority, url: `${capabilityPath}/floors/1/talk`, body: over,
    headers: ["Origin", lanOrigin, "Content-Type", "application/json", "Content-Length", String(Buffer.byteLength(over))],
  });
  assertDenied(denied);
  assert.equal(calls.length, 0);
  const atLimit = "y".repeat(64);
  const forwarded = await invoke(gateway, {
    method: "POST", host: lanAuthority, url: `${capabilityPath}/floors/1/talk`, body: atLimit,
    headers: ["Origin", lanOrigin, "Content-Type", "application/json", "Content-Length", String(Buffer.byteLength(atLimit))],
  });
  assert.equal(forwarded.statusCode, 200);
  assert.equal(calls.length, 1);
  assert.equal(String(calls[0].body), atLimit);
});

// Pinning (passes pre-fix via limits.responseBytes and post-fix via
// limits.requestBytes, both 1 MiB by default): an oversized dashboard upload
// keeps being denied at admission with default limits.
test("LAN UI POST over the default 1 MiB request bound is denied", async () => {
  const { calls, gateway } = uiFixture();
  const over = "x".repeat(1024 * 1024 + 1);
  const denied = await invoke(gateway, {
    method: "POST", host: lanAuthority, url: `${capabilityPath}/floors/1/talk`, body: over,
    headers: ["Origin", lanOrigin, "Content-Type", "application/json", "Content-Length", String(Buffer.byteLength(over))],
  });
  assertDenied(denied);
  assert.equal(calls.length, 0);
});

test("LAN UI streams server-sent events without buffering", async () => {
  const { gateway } = uiFixture({
    transport: async () => ({ statusCode: 200, headers: { "content-type": "text/event-stream" },
      body: Readable.from([Buffer.from("data: one\n\n"), Buffer.from("data: two\n\n")]) }),
  });
  const res = await invoke(gateway, { host: lanAuthority, url: `${capabilityPath}/events` });
  assert.equal(res.statusCode, 200);
  assert.equal(res.headers["content-type"], "text/event-stream");
  assert.equal(res.body, "data: one\n\ndata: two\n\n");
});

test("LAN UI SSE relays honor the streams limit and release slots on completion", async () => {
  const bodies = [];
  const { gateway } = uiFixture({
    limits: { timeoutMs: 1000 },
    transport: async () => {
      const body = source();
      bodies.push(body);
      return { statusCode: 200, headers: { "content-type": "text/event-stream" }, body };
    },
  });
  const start = () => {
    const req = Readable.from([]);
    Object.assign(req, { method: "GET", url: `${capabilityPath}/events`,
      rawHeaders: ["Host", lanAuthority], socket: { remoteAddress: "10.0.0.2" } });
    const res = new EventEmitter();
    Object.assign(res, { headers: {}, chunks: [], headersSent: false,
      setHeader(key, value) { this.headers[key.toLowerCase()] = value; },
      flushHeaders() { this.headersSent = true; },
      write(value) { this.headersSent = true; this.chunks.push(String(value)); this.body = (this.body ?? "") + String(value); return true; },
      end(value = "") { if (value) { this.chunks.push(String(value)); this.body = (this.body ?? "") + String(value); } this.finished = true; },
      destroy() { this.destroyed = true; this.emit("close"); },
    });
    return { res, done: gateway.handler(req, res) };
  };
  const works = Array.from({ length: 17 }, start);
  // Bounded readiness retry replaces two fixed flush() ticks (advisory L39
  // R3-002): wait until every request has reached its outcome — relay
  // (headersSent) or denial (finished) — then assert readiness explicitly
  // instead of racing a fixed number of event-loop turns.
  for (let attempt = 0;
       attempt < 50 && !works.every(work => work.res.headersSent || work.res.finished);
       attempt++) await flush();
  assert.ok(works.every(work => work.res.headersSent || work.res.finished),
    "every request must reach relay or denial");
  assert.equal(bodies.length, 17);
  const relayed = works.filter(work => work.res.headersSent);
  const denied = works.filter(work => !work.res.headersSent);
  assert.equal(relayed.length, 16);
  assert.equal(denied.length, 1);
  await denied[0].done;
  assertDenied(denied[0].res);
  const open = bodies.filter(body => !body.destroyed);
  assert.equal(open.length, 16);
  assert.equal(bodies.filter(body => body.destroyed).length, 1);
  for (const body of open) { body.push(Buffer.from("data: tick\n\n")); body.end(); }
  await Promise.all(relayed.map(work => work.done));
  for (const work of relayed) assert.equal(work.res.chunks.join(""), "data: tick\n\n");
  const next = start();
  for (let attempt = 0; attempt < 50 && !next.res.headersSent; attempt++) await flush();
  assert.equal(next.res.headersSent, true);
  bodies[bodies.length - 1].end();
  await next.done;
  await gateway.close();
});

test("serveTowerUi requires the insecure LAN acknowledgement", () => {
  assert.throws(() => fixture({ serveTowerUi: true }), /Invalid gateway configuration/);
  assert.throws(() => fixture({
    bindHost: "203.0.113.10", port: 8080, authority: "203.0.113.10:8080",
    origins: [], allowVpnBind: true, serveTowerUi: true,
  }), /Invalid gateway configuration/);
});

test("closed gateway denies LAN UI requests", async () => {
  const { calls, gateway } = uiFixture();
  await gateway.close();
  assertDenied(await invoke(gateway, { host: lanAuthority, url: `${capabilityPath}/` }));
  assert.equal(calls.length, 0);
});

test("LAN UI denies percent-encoded dot-segment escapes before upstream", async () => {
  const { calls, gateway } = uiFixture();
  for (const url of [`${capabilityPath}/%2e%2e/secret`, `${capabilityPath}/%2E%2E/secret`,
    `${capabilityPath}/a/%2e%2e/%2e%2e/secret`, `${capabilityPath}/.%2e/secret`,
    `${capabilityPath}/%2e%2e%2fsecret`, `${capabilityPath}/..%2fsecret`,
    `${capabilityPath}/%252e%252e/secret`,
    // Multi-depth encodings (S4): each layer must stay denied after the
    // blanket %25 term is replaced by the bounded controlled decode.
    `${capabilityPath}/x%252e`, `${capabilityPath}/x%25252e`, `${capabilityPath}/x%2500y`,
    `${capabilityPath}/x%250a`, `${capabilityPath}/x%252fy`, `${capabilityPath}/..%252fsecret`,
    `${capabilityPath}/asset%255cname`,
    `${capabilityPath}/asset%5cname`, `${capabilityPath}/asset%5Cname`]) {
    assertDenied(await invoke(gateway, { host: lanAuthority, url }));
  }
  assert.equal(calls.length, 0);
});

// RED (behavior change): encoded control bytes must be denied before the
// upstream. Pre-fix the raw deny regex covers only %2e/%2f/%25/%5c and the
// WHATWG re-check keeps encodings in the pathname, so x%00y, x%0a, x%1f and
// x%7f forward to the upstream (200). Post-fix the bounded controlled decode
// denies them at pass 1 via the control-byte class.
test("LAN UI denies encoded control bytes before upstream", async () => {
  const { calls, gateway } = uiFixture();
  for (const url of [`${capabilityPath}/x%00y`, `${capabilityPath}/x%0a`,
    `${capabilityPath}/x%1f`, `${capabilityPath}/x%7f`]) {
    const denied = await invoke(gateway, { host: lanAuthority, url });
    assert.equal(denied.statusCode, 400);
    assertDenied(denied);
  }
  assert.equal(calls.length, 0);
});

// RED (behavior change): duplicate slashes create empty segments that both
// subtree checks pass and the upstream would receive literally. Pre-fix
// //secret and /foo// forward to the upstream (200); post-fix the raw //
// check denies them, fail-closed like dot segments.
test("LAN UI denies empty path segments before upstream", async () => {
  const { calls, gateway } = uiFixture();
  for (const url of [`${capabilityPath}//secret`, `${capabilityPath}/foo//`]) {
    const denied = await invoke(gateway, { host: lanAuthority, url });
    assert.equal(denied.statusCode, 400);
    assertDenied(denied);
  }
  assert.equal(calls.length, 0);
});

// RED (behavior change): the blanket %25 denial also rejected legitimate
// encoded characters. Pre-fix /sala%2050%25 is denied (400); post-fix the
// bounded controlled decode sees only a decoded space and a literal percent
// (stable output) and the raw path is forwarded unchanged.
test("LAN UI forwards legitimate encoded characters and a raw %25", async () => {
  const { calls, gateway } = uiFixture();
  const sala = await invoke(gateway, { host: lanAuthority, url: `${capabilityPath}/sala%2050%25` });
  assert.equal(sala.statusCode, 200);
  assert.equal(calls[0].url, `http://127.0.0.1:45678${capabilityPath}/sala%2050%25`);
  const png = await invoke(gateway, { host: lanAuthority, url: `${capabilityPath}/100%25.png` });
  assert.equal(png.statusCode, 200);
  assert.equal(calls.length, 2);
});

// Pinning (green pre-fix via the blanket %25 deny, post-fix via the bounded
// controlled decode): a spelling whose encoding layers only become dangerous
// beyond the pass cap is still denied — the cap fails closed as ambiguous.
// Advisory pin (native review review-b9aa7fd781861a8f, R3-001): the second
// payload must be a string whose decode peels exactly one layer per pass and
// never matches dangerousPath — only the exhausted-cap branch can deny it,
// so this test actually exercises `if (!stable) return deny(res)`. The first
// payload instead collapses into a raw %2e at pass 0 (dangerousPath branch).
test("LAN UI denies paths whose encoding depth exceeds the controlled-decode bound", async () => {
  for (const deep of [
    `${capabilityPath}/x${"%25".repeat(16)}2e`,          // collapses to %2e at pass 0
    `${capabilityPath}/%25${"25".repeat(8)}2e`,          // e10: one layer per pass → cap
  ]) {
    const { calls, gateway } = uiFixture();
    const denied = await invoke(gateway, { host: lanAuthority, url: deep });
    assert.equal(denied.statusCode, 400, deep);
    assertDenied(denied);
    assert.equal(calls.length, 0);
  }
});

// Pinning (passes pre-fix and post-fix): the empty-segment denial runs on the
// path only — pathOnly strips the query, so // inside a query string (e.g. an
// absolute http:// URL parameter) is forwarded untouched.
test("LAN UI forwards requests whose query string contains //", async () => {
  const { calls, gateway } = uiFixture();
  const res = await invoke(gateway, { host: lanAuthority, url: `${capabilityPath}/?next=http://x` });
  assert.equal(res.statusCode, 200);
  assert.equal(calls[0].url, `http://127.0.0.1:45678${capabilityPath}/?next=http://x`);
});

test("LAN UI denies non-success upstream responses without leaking them", async () => {
  for (const status of [302, 404, 502]) {
    const upstreamCalls = [];
    const { gateway } = uiFixture({
      transport: async (url, init) => {
        upstreamCalls.push({ url: url.toString(), method: init.method });
        return { statusCode: status,
          headers: { "content-type": "text/plain", location: "http://127.0.0.1:45678/secret" },
          body: Readable.from(["upstream body that must not leak"]) };
      },
    });
    const res = await invoke(gateway, { host: lanAuthority, url: `${capabilityPath}/` });
    assertDenied(res);
    assert.equal(res.body.includes("upstream body"), false);
    assert.equal(res.body.includes("127.0.0.1"), false);
    assert.equal(upstreamCalls.length, 1);
  }
});

test("LAN UI destroys the upstream body before the client receives a non-success denial", async () => {
  const body = Readable.from(["upstream body that must not leak"]);
  const { gateway } = uiFixture({
    transport: async () => ({ statusCode: 502, headers: { "content-type": "text/plain" }, body }),
  });
  let destroyedWhenResponded = null;
  const res = await invoke(gateway, {
    host: lanAuthority, url: `${capabilityPath}/`,
    onEnd: () => { destroyedWhenResponded = body.destroyed; },
  });
  assertDenied(res);
  assert.equal(destroyedWhenResponded, true);
  assert.equal(body.destroyed, true);
});

test("LAN UI bounds request bodies by content-length", async () => {
  const { calls, gateway } = uiFixture();
  const res = await invoke(gateway, {
    method: "POST", host: lanAuthority, url: `${capabilityPath}/upload`,
    headers: ["Origin", lanOrigin, "Content-Type", "application/json", "Content-Length", String(1024 * 1024 + 1)],
    body: "x",
  });
  assertDenied(res);
  assert.equal(calls.length, 0);
});

// Advisory pin (issue #8, R3-4): a POST whose declared Content-Length exceeds
// the delivered bytes must be denied by the content-length mismatch check that
// runs AFTER the body is read (it compares body.length), with zero upstream
// calls. Pinning (passes on current code — the mismatch deny after the UI body
// read existed untested). The req/res are built inline so the test can observe
// that the body WAS read before the deny (the unread-body test above observes
// the opposite for early denies).
test("LAN UI denies a truncated request body after the read with zero upstream calls", async () => {
  const { calls, gateway } = uiFixture();
  const req = Readable.from([Buffer.from("short")]); // 5 bytes delivered, 10 declared
  Object.assign(req, { method: "POST", url: `${capabilityPath}/floors/1/talk`,
    rawHeaders: ["Host", lanAuthority, "Origin", lanOrigin, "Content-Type", "application/json", "Content-Length", "10"],
    socket: { remoteAddress: "10.0.0.2" } });
  const res = { headers: {}, body: "", setHeader(k, v) { this.headers[k.toLowerCase()] = v; },
    end(value = "") { this.body += String(value); this.finished = true; } };
  await gateway.handler(req, res);
  assert.equal(res.statusCode, 400);
  assertDenied(res);
  assert.equal(res.body, '{"error":"Request denied"}');
  assert.equal(req.readableEnded, true, "the mismatch deny runs after the body is read");
  assert.equal(calls.length, 0);
});

test("LAN UI strips proxy-forwarding headers and keeps browser cookies", async () => {
  const { calls, gateway } = uiFixture();
  const res = await invoke(gateway, {
    host: lanAuthority, url: `${capabilityPath}/`,
    headers: ["X-Forwarded-For", "10.0.0.9", "Forwarded", "for=10.0.0.9", "Via", "1.1 proxy",
      "Cookie", "session=abc"],
  });
  assert.equal(res.statusCode, 200);
  assert.equal(calls.length, 1);
  assert.equal(calls[0].headers["x-forwarded-for"], undefined);
  assert.equal(calls[0].headers.forwarded, undefined);
  assert.equal(calls[0].headers.via, undefined);
  assert.equal(calls[0].headers.cookie, "session=abc");
});

test("LAN UI strips client identity and authorization headers while keeping cookies and normal headers", async () => {
  const { calls, gateway } = uiFixture();
  const res = await invoke(gateway, {
    host: lanAuthority, url: `${capabilityPath}/`,
    headers: ["Authorization", "Bearer attacker-token", "X-Real-IP", "9.9.9.9",
      "X-Client-IP", "8.8.8.8", "Client-IP", "7.7.7.7",
      "True-Client-IP", "203.0.113.7", "X-Cluster-Client-IP", "198.51.100.9",
      "Cf-Connecting-Ip", "203.0.113.11", "Fastly-Client-IP", "203.0.113.13",
      "X-Original-Forwarded-For", "203.0.113.12", "X-Remote-Addr", "203.0.113.14",
      "X-Remote-IP", "203.0.113.15", "Wl-Proxy-Client-IP", "203.0.113.17",
      "Cf-Pseudo-IPv4", "203.0.113.18", "Client-IP-Version", "IPv4",
      "Cookie", "session=abc", "X-Test", "keep"],
  });
  assert.equal(res.statusCode, 200);
  assert.equal(calls.length, 1);
  const forwarded = calls[0].headers;
  assert.equal(forwarded.authorization, undefined);
  assert.equal(forwarded["x-real-ip"], undefined);
  assert.equal(forwarded["x-client-ip"], undefined);
  assert.equal(forwarded["client-ip"], undefined);
  assert.equal(forwarded["true-client-ip"], undefined);
  assert.equal(forwarded["x-cluster-client-ip"], undefined);
  assert.equal(forwarded["cf-connecting-ip"], undefined);
  assert.equal(forwarded["fastly-client-ip"], undefined);
  assert.equal(forwarded["x-original-forwarded-for"], undefined);
  assert.equal(forwarded["x-remote-addr"], undefined);
  assert.equal(forwarded["x-remote-ip"], undefined);
  assert.equal(forwarded["wl-proxy-client-ip"], undefined);
  assert.equal(forwarded["cf-pseudo-ipv4"], undefined);
  assert.equal(forwarded["client-ip-version"], undefined);
  assert.equal(forwarded.cookie, "session=abc");
  assert.equal(forwarded["x-test"], "keep");
});

test("LAN UI rejects request bodies on GET and HEAD", async () => {
  const { calls, gateway } = uiFixture();
  for (const method of ["GET", "HEAD"]) {
    const res = await invoke(gateway, {
      method, host: lanAuthority, url: `${capabilityPath}/`,
      headers: ["Content-Length", "5"], body: "hello",
    });
    assertDenied(res);
    assertDenied(await invoke(gateway, {
      method, host: lanAuthority, url: `${capabilityPath}/`, body: "hello",
    }));
  }
  assert.equal(calls.length, 0);
});

test("LAN UI forwards bodyless 204/205 and HEAD without Content-Type but still denies GET 200 without one", async () => {
  for (const [method, status, headers] of [
    ["POST", 204, {}], ["POST", 205, {}], ["HEAD", 200, {}],
    ["HEAD", 200, { "content-type": "text/event-stream" }],
  ]) {
    const { gateway } = uiFixture({
      transport: async () => ({ statusCode: status, headers, body: Readable.from([]) }),
    });
    const res = await invoke(gateway, { method, host: lanAuthority, url: `${capabilityPath}/action`,
      headers: method === "POST" ? ["Origin", lanOrigin] : [] });
    assert.equal(res.statusCode, status);
    assert.equal(res.headers["content-type"], headers["content-type"]);
    assert.equal(res.headers.connection, "close");
    assert.equal(res.body, "");
  }
  const noContentType = uiFixture({
    transport: async () => ({ statusCode: 200, headers: {}, body: Readable.from([]) }),
  });
  assertDenied(await invoke(noContentType.gateway, { host: lanAuthority, url: `${capabilityPath}/action` }));
});

// Pinning test (passes before and after the response-header documentation fix):
// only Content-Type, Content-Security-Policy and X-Frame-Options are copied from
// the upstream response; all other upstream response headers are dropped.
test("LAN UI copies only Content-Type, CSP and X-Frame-Options from upstream responses", async () => {
  const { gateway } = uiFixture({
    transport: async () => ({ statusCode: 200,
      headers: { "content-type": "text/html; charset=utf-8", "content-security-policy": "default-src 'none'",
        "x-frame-options": "SAMEORIGIN", "set-cookie": "a=b", etag: '"x"',
        "content-disposition": "attachment", "last-modified": "Mon, 01 Jan 2024 00:00:00 GMT",
        "content-length": "999" },
      body: Readable.from(["<html>dashboard</html>"]) }),
  });
  const res = await invoke(gateway, { host: lanAuthority, url: `${capabilityPath}/` });
  assert.equal(res.statusCode, 200);
  assert.equal(res.body, "<html>dashboard</html>");
  assert.equal(res.headers["content-type"], "text/html; charset=utf-8");
  assert.equal(res.headers["content-security-policy"], "default-src 'none'");
  assert.equal(res.headers["x-frame-options"], "SAMEORIGIN");
  assert.equal(res.headers["set-cookie"], undefined);
  assert.equal(res.headers.etag, undefined);
  assert.equal(res.headers["content-disposition"], undefined);
  assert.equal(res.headers["last-modified"], undefined);
  assert.equal(res.headers["content-length"], undefined);
});

// RED (behavior change): for the dashboard exception, headerCount/headerBytes
// bound only the upstream headers actually forwarded to the client
// (Content-Type, CSP, X-Frame-Options). Every upstream header is still
// validated, but validated-and-discarded headers no longer consume the
// client-facing bounds. Pre-fix, entries.length counts them all: 100 small
// discarded headers trip headerCount (64) and the response is falsely denied.
// Post-fix: 200 with the body intact and none of the discarded headers copied.
// The gateway's own fixed response headers are constant and not counted; total
// received header bytes remain bounded by the transport's maxHeaderSize
// (limits.headerBytes passed to transport), so discarding these headers from
// the accounting does not unbound the gateway's work.
test("LAN UI headerCount bounds only the upstream headers forwarded to the client", async () => {
  const discarded = Object.fromEntries(Array.from({ length: 100 }, (_, i) => [`x-foo-${i}`, "v"]));
  const upstreamCalls = [];
  const { gateway } = uiFixture({
    transport: async () => { upstreamCalls.push(1); return { statusCode: 200,
      headers: { "content-type": "text/html; charset=utf-8", ...discarded },
      body: Readable.from(["<html>dashboard</html>"]) }; },
  });
  const res = await invoke(gateway, { host: lanAuthority, url: `${capabilityPath}/` });
  assert.equal(res.statusCode, 200);
  assert.equal(res.body, "<html>dashboard</html>");
  assert.deepEqual(Object.keys(res.headers).sort(), ["cache-control", "connection",
    "content-security-policy", "content-type", "referrer-policy",
    "x-content-type-options", "x-frame-options"]);
  for (const key of Object.keys(discarded)) assert.equal(res.headers[key], undefined);
  assert.equal(upstreamCalls.length, 1);
});

// RED (behavior change), same fix, byte bound isolated: 51 total headers stay
// under headerCount, so pre-fix the denial is headerBytes alone (discarded
// headers put the total over limits.headerBytes = 64) while the single
// forwarded header (content-type) fits well within it. Post-fix: 200.
test("LAN UI headerBytes bounds only the forwarded upstream bytes", async () => {
  const discarded = Object.fromEntries(Array.from({ length: 50 }, (_, i) => [`x-foo-${i}`, "v"]));
  const upstreamCalls = [];
  const { gateway } = uiFixture({
    limits: { headerBytes: 64 },
    transport: async () => { upstreamCalls.push(1); return { statusCode: 200,
      headers: { "content-type": "text/html", ...discarded },
      body: Readable.from(["<html>dashboard</html>"]) }; },
  });
  const res = await invoke(gateway, { host: lanAuthority, url: `${capabilityPath}/` });
  assert.equal(res.statusCode, 200);
  assert.equal(res.body, "<html>dashboard</html>");
  assert.equal(res.headers["content-type"], "text/html");
  for (const key of Object.keys(discarded)) assert.equal(res.headers[key], undefined);
  assert.equal(upstreamCalls.length, 1);
});

// Pinning (passes before and after the forwarded-header accounting fix): the
// per-header validation still runs over EVERY upstream header — including
// headers that are never forwarded — so an invalid discarded header name or
// value, a duplicate Content-Type, and non-identity Content-Encoding still
// deny 400. (Missing Content-Type on a non-bodyless response is pinned in the
// bodyless test above.)
test("LAN UI validates every upstream header even when it is not forwarded", async () => {
  for (const headers of [
    { "content-type": "text/html", "x-bad": "\x7f" },
    { "content-type": "text/html", "bad name": "v" },
    { "content-type": "text/html", "Content-Type": "text/html" },
    { "content-type": "text/html", "content-encoding": "gzip" },
  ]) {
    const upstreamCalls = [];
    const { gateway } = uiFixture({
      transport: async () => { upstreamCalls.push(1); return { statusCode: 200, headers,
        body: Readable.from(["<html>dashboard</html>"]) }; },
    });
    assertDenied(await invoke(gateway, { host: lanAuthority, url: `${capabilityPath}/` }));
    assert.equal(upstreamCalls.length, 1);
  }
});

// When the upstream HTML response omits Content-Security-Policy the gateway
// serves the dashboard's own proven policy instead of forwarding a response
// with no CSP. The value (UI_FALLBACK_CSP in src/gateway.mjs) is pinned
// literally here; an upstream CSP is still copied verbatim (pinned above).
test("LAN UI serves the dashboard's proven CSP when the upstream omits it", async () => {
  const dashboardCsp = "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'";
  const { calls, gateway } = uiFixture(); // default upstream: text/html, no CSP header
  const res = await invoke(gateway, { host: lanAuthority, url: `${capabilityPath}/` });
  assert.equal(res.statusCode, 200);
  assert.equal(res.body, "<html>dashboard</html>");
  assert.equal(res.headers["content-security-policy"], dashboardCsp);
  assert.equal(calls.length, 1);
});

// Scope pin: the fallback is applied unconditionally (`?? UI_FALLBACK_CSP`),
// not only to HTML — a non-HTML UI response whose upstream omits CSP gets the
// dashboard policy too. CSP on non-HTML is inert (nosniff + frame-ancestors).
test("LAN UI serves the fallback CSP for non-HTML upstream responses too", async () => {
  const dashboardCsp = "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'";
  const { gateway } = uiFixture({
    transport: async () => ({ statusCode: 200, headers: { "content-type": "application/json" },
      body: Readable.from(['{"ok":true}']) }),
  });
  const res = await invoke(gateway, { host: lanAuthority, url: `${capabilityPath}/` });
  assert.equal(res.statusCode, 200);
  assert.equal(res.headers["content-security-policy"], dashboardCsp);
});

// Advisory pin (issue #8, R3-2 boundary): a buffered UI response of EXACTLY
// limits.responseBytes bytes must succeed and deliver the full body. Pinning
// (passes on current code). The one-byte-over denial is already pinned by the
// `"x".repeat(65)` case (limits.responseBytes = 64) in "proxy buffers and
// rejects redirects, oversized bodies, failures and capability leaks", and the
// far-over denial by "LAN UI buffered body over responseBytes yields only the
// standard denial"; only the at-limit success was untested.
test("LAN UI buffered response of exactly responseBytes bytes is delivered in full", async () => {
  const body = "x".repeat(64);
  const upstreamCalls = [];
  const { gateway } = uiFixture({
    limits: { responseBytes: 64 },
    transport: async () => { upstreamCalls.push(1); return { statusCode: 200,
      headers: { "content-type": "text/html; charset=utf-8" }, body: Readable.from([Buffer.from(body)]) }; },
  });
  const res = await invoke(gateway, { host: lanAuthority, url: `${capabilityPath}/` });
  assert.equal(res.statusCode, 200);
  assert.equal(res.body, body);
  assert.equal(res.bytes, 64);
  assert.equal(upstreamCalls.length, 1);
});

// Advisory pin (issue #8, R3-5/R4-003): a successful proxied UI response is
// deliberately sent with Connection: close (untrusted LAN, socket-registry
// simplicity, deny-safety). Pinning (passes on current code): the 204/205/HEAD
// success paths already assert it; this pins the ordinary 200-with-body proxied
// UI response too.
test("LAN UI proxied 200 response carries Connection: close", async () => {
  const { calls, gateway } = uiFixture();
  const res = await invoke(gateway, { host: lanAuthority, url: `${capabilityPath}/` });
  assert.equal(res.statusCode, 200);
  assert.equal(res.body, "<html>dashboard</html>");
  assert.equal(res.headers.connection, "close");
  assert.equal(calls.length, 1);
});

// Pinning tests for the UI response-phase ordering fix (NOT RED: both pass
// before and after the change). Before it, the UI response phase wrote
// upstream-derived headers and a 2xx statusCode before validating the buffered
// body and reserving the SSE stream slot; deny() -> securityHeaders() overwrote
// every header name it set before res.end(), so the observable denial was
// already the standard one. These pins keep that observable contract while the
// fix moves all fallible validation before the first res.setHeader/res.statusCode.
const denialHeaders = {
  "cache-control": "no-store",
  "content-type": "application/json",
  "x-content-type-options": "nosniff",
  "content-security-policy": "default-src 'none'; frame-ancestors 'none'",
  "referrer-policy": "no-referrer",
  "x-frame-options": "DENY",
  "connection": "close",
};

test("LAN UI buffered body over responseBytes yields only the standard denial", async t => {
  const { gateway } = uiFixture({
    limits: { responseBytes: 64 },
    transport: async () => ({ statusCode: 200,
      headers: { "content-type": "text/html; charset=utf-8" },
      body: Readable.from(["<html>" + "x".repeat(128) + "</html>"]) }),
  });
  const res = await invoke(gateway, { host: lanAuthority, url: `${capabilityPath}/` });
  t.diagnostic(`denial response headers: ${JSON.stringify(res.headers)}`);
  assert.equal(res.statusCode, 400);
  assert.deepEqual(res.headers, denialHeaders);
  assert.equal(res.headers["content-type"], "application/json");
  assert.equal(res.body, '{"error":"Request denied"}');
  assert.equal(res.body.includes("<html>"), false);
});

// Tripwire (advisory L39 R3-001): the final-header pins above cannot catch a
// write-before-validate regression, because deny() overwrites every header
// name before res.end() — the observable denial map is identical either way.
// This records EVERY setHeader call in order on the res for the buffered
// over-limit denial path and asserts that no recorded call ever carries an
// upstream-derived value (the upstream's text/html content-type). Passes on
// current code (all fallible validation runs before the first res.setHeader);
// fails if the response writes move back before the body validation, because
// the upstream content-type would then appear among the recorded calls even
// though deny() later overwrites it.
test("LAN UI over-limit denial never writes an upstream-derived header (order-sensitive)", async () => {
  const upstreamHeaders = { "content-type": "text/html; charset=utf-8" };
  const upstreamValues = new Set(Object.values(upstreamHeaders).map(String));
  const { gateway } = uiFixture({
    limits: { responseBytes: 64 },
    transport: async () => ({ statusCode: 200, headers: upstreamHeaders,
      body: Readable.from(["<html>" + "x".repeat(128) + "</html>"]) }),
  });
  const req = Readable.from([]);
  Object.assign(req, { method: "GET", url: `${capabilityPath}/`,
    rawHeaders: ["Host", lanAuthority], socket: { remoteAddress: "10.0.0.2" } });
  const recorded = [];
  const res = { headers: {}, body: "",
    setHeader(key, value) { recorded.push([key, value]); this.headers[key.toLowerCase()] = value; },
    end(value = "") { this.body += String(value); this.finished = true; } };
  await gateway.handler(req, res);
  assert.equal(res.statusCode, 400);
  assert.deepEqual(res.headers, denialHeaders);
  assert.equal(res.body, '{"error":"Request denied"}');
  assert.ok(recorded.length >= Object.keys(denialHeaders).length,
    "deny() must still write the full denial header set");
  for (const [name, value] of recorded) {
    assert.equal(upstreamValues.has(String(value)), false,
      `denial path wrote an upstream-derived header before deny(): ${name}: ${String(value)}`);
  }
});

test("LAN UI SSE stream-cap denial is the standard 400 while the first relay keeps streaming", async () => {
  const bodies = [];
  const { gateway } = uiFixture({
    limits: { streams: 1, timeoutMs: 1000 },
    transport: async () => {
      const body = source();
      bodies.push(body);
      return { statusCode: 200, headers: { "content-type": "text/event-stream" }, body };
    },
  });
  const start = () => {
    const req = Readable.from([]);
    Object.assign(req, { method: "GET", url: `${capabilityPath}/events`,
      rawHeaders: ["Host", lanAuthority], socket: { remoteAddress: "10.0.0.2" } });
    const res = new EventEmitter();
    Object.assign(res, { headers: {}, chunks: [], headersSent: false,
      setHeader(key, value) { this.headers[key.toLowerCase()] = value; },
      flushHeaders() { this.headersSent = true; },
      write(value) { this.headersSent = true; this.chunks.push(String(value));
        this.body = (this.body ?? "") + String(value); return true; },
      end(value = "") { if (value) { this.chunks.push(String(value));
        this.body = (this.body ?? "") + String(value); } this.finished = true; },
      destroy() { this.destroyed = true; this.emit("close"); },
    });
    return { res, done: gateway.handler(req, res) };
  };
  const first = start();
  // Bounded readiness retry replaces the two fixed flush() ticks (advisory
  // L39 R3-002), same pattern as the SSE-relay test above.
  for (let attempt = 0; attempt < 50 && !first.res.headersSent; attempt++) await flush();
  assert.equal(first.res.headersSent, true);
  const second = start();
  await second.done;
  assert.equal(second.res.statusCode, 400);
  assert.deepEqual(second.res.headers, denialHeaders);
  assert.equal(second.res.body, '{"error":"Request denied"}');
  assert.equal(second.res.headersSent, false);
  assert.equal(bodies[1].destroyed, true);
  assert.equal(first.res.destroyed, undefined);
  assert.equal(first.res.finished, undefined);
  bodies[0].push(Buffer.from("data: tick\n\n"));
  bodies[0].end();
  await first.done;
  assert.equal(first.res.chunks.join(""), "data: tick\n\n");
  assert.equal(first.res.finished, true);
  await gateway.close();
});
