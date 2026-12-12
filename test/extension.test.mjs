import assert from "node:assert/strict";
import test from "node:test";

import { registerTowerBridge } from "../src/extension.mjs";
import { DeviceAuth } from "../src/device-auth.mjs";

function createHarness(options = {}) {
  const commands = new Map();
  const hooks = new Map();
  const notifications = [];
  const towerCalls = [];
  let target;
  const tower = {
    getTarget() {
      return target;
    },
    async start() {
      towerCalls.push("start");
      target = {
        schema: "gentle-shell.tower/v1",
        host: "127.0.0.1",
        port: 4123,
        url: "http://127.0.0.1:4123/upstream-secret-token/",
      };
      return target;
    },
    async stop() {
      towerCalls.push("stop");
      const stopped = target !== undefined;
      target = undefined;
      return stopped;
    },
  };

  registerTowerBridge(
    {
      on(event, handler) {
        hooks.set(event, handler);
      },
      registerCommand(name, command) {
        commands.set(name, command);
      },
    },
    { tower, gatewayFactory: () => ({ listen: async () => ({ address: "127.0.0.1", port: 8080 }), close: async () => {} }), ...options },
  );

  const ctx = {
    ui: {
      notify(message, level) {
        notifications.push([message, level]);
      },
    },
  };

  return { commands, ctx, hooks, notifications, towerCalls };
}

test("registers lifecycle-safe Tower Bridge commands", async () => {
  const harness = createHarness();
  const command = harness.commands.get("tower-bridge");

  assert.ok(command);
  assert.deepEqual([...harness.hooks.keys()], ["session_shutdown"]);

  await command.handler("status", harness.ctx);
  assert.deepEqual(harness.notifications.pop(), ["Tower Bridge is stopped.", "info"]);

  await command.handler("start", harness.ctx);
  assert.deepEqual(harness.notifications.pop(), [
    "Tower Bridge started on 127.0.0.1:4123. Gateway on 127.0.0.1:8080.",
    "info",
  ]);
  assert.equal(
    harness.notifications.flat().some((value) => String(value).includes("upstream-secret-token")),
    false,
  );

  await command.handler("status", harness.ctx);
  assert.deepEqual(harness.notifications.pop(), [
    "Tower Bridge is running on 127.0.0.1:4123. Gateway on 127.0.0.1:8080.",
    "info",
  ]);

  await command.handler("stop", harness.ctx);
  assert.deepEqual(harness.notifications.pop(), ["Tower Bridge stopped.", "info"]);

  await command.handler("unexpected", harness.ctx);
  assert.deepEqual(harness.notifications.pop(), [
    "Usage: /tower-bridge [start|stop|status|dashboard|pair <device-id>|devices|revoke <device-id>]",
    "error",
  ]);

  await harness.hooks.get("session_shutdown")();
  assert.deepEqual(harness.towerCalls, ["start", "stop", "stop"]);
});

test("experimental insecure LAN start and status emit the fixed interception warning", async () => {
  const warning = "EXPERIMENTAL INSECURE LAN HTTP: pairing credentials, bearer tokens, sessions, and events can be intercepted on the local network. No TLS. Never expose through router port-forwarding or to the public Internet.";
  const seen = [];
  const gatewayOptions = {
    bindHost: "192.168.1.20", port: 8080, authority: "192.168.1.20:8080",
    origins: [], allowInsecureLanBind: true,
  };
  const harness = createHarness({
    gatewayOptions,
    gatewayFactory(options) {
      seen.push(options);
      return { listen: async () => ({ address: "192.168.1.20", port: 8080 }), close: async () => {} };
    },
  });
  const command = harness.commands.get("tower-bridge");

  await command.handler("start", harness.ctx);
  assert.equal(seen.length, 1);
  assert.deepEqual({
    bindHost: seen[0].bindHost, port: seen[0].port, authority: seen[0].authority,
    origins: seen[0].origins, allowInsecureLanBind: seen[0].allowInsecureLanBind,
  }, gatewayOptions);
  assert.deepEqual(harness.notifications.slice(-2), [
    ["Tower Bridge started on 127.0.0.1:4123. Gateway on 192.168.1.20:8080.", "info"],
    [warning, "warning"],
  ]);

  await command.handler("status", harness.ctx);
  assert.deepEqual(harness.notifications.slice(-2), [
    ["Tower Bridge is running on 127.0.0.1:4123. Gateway on 192.168.1.20:8080.", "info"],
    [warning, "warning"],
  ]);
  assert.equal(JSON.stringify(harness.notifications).includes("upstream-secret-token"), false);
});

test("insecure LAN warning repeats on start failure and on every command while the listener is active", async () => {
  const warning = "EXPERIMENTAL INSECURE LAN HTTP: pairing credentials, bearer tokens, sessions, and events can be intercepted on the local network. No TLS. Never expose through router port-forwarding or to the public Internet.";
  const usage = "Usage: /tower-bridge [start|stop|status|dashboard|pair <device-id>|devices|revoke <device-id>]";
  const gatewayOptions = {
    bindHost: "192.168.1.20", port: 8080, authority: "192.168.1.20:8080",
    origins: [], allowInsecureLanBind: true,
  };
  const devicesMessage = 'Tower Bridge devices: {"pairings":[],"sessions":[]}';

  const failing = createHarness({
    gatewayOptions,
    gatewayFactory: () => ({
      listen: async () => { throw new Error("bind failed"); },
      close: async () => {},
    }),
  });
  await failing.commands.get("tower-bridge").handler("start", failing.ctx);
  assert.deepEqual(failing.notifications, [
    ["Tower Bridge could not start.", "error"],
    [warning, "warning"],
  ]);

  const live = createHarness({
    gatewayOptions,
    gatewayFactory: () => ({
      listen: async () => ({ address: "192.168.1.20", port: 8080 }),
      close: async () => {},
    }),
  });
  const command = live.commands.get("tower-bridge");
  await command.handler("start", live.ctx);
  const run = async input => {
    live.notifications.length = 0;
    await command.handler(input, live.ctx);
    return live.notifications;
  };

  assert.deepEqual(await run("devices"), [[devicesMessage, "info"], [warning, "warning"]]);
  assert.deepEqual(await run("revoke nobody"), [
    ["Tower Bridge device has no active credentials.", "info"],
    [warning, "warning"],
  ]);
  assert.deepEqual(await run("pair pilot-1"), [
    ["Tower Bridge pairing could not be created.", "error"],
    [warning, "warning"],
  ]);
  assert.deepEqual(await run("pair"), [[usage, "error"], [warning, "warning"]]);
  assert.deepEqual(await run("unexpected"), [[usage, "error"], [warning, "warning"]]);
  assert.deepEqual(await run("stop"), [["Tower Bridge stopped.", "info"], [warning, "warning"]]);

  assert.equal(JSON.stringify(live.notifications).includes("upstream-secret-token"), false);
});

test("commands do not warn before the LAN listener is actually bound", async () => {
  const warning = "EXPERIMENTAL INSECURE LAN HTTP: pairing credentials, bearer tokens, sessions, and events can be intercepted on the local network. No TLS. Never expose through router port-forwarding or to the public Internet.";
  const devicesMessage = 'Tower Bridge devices: {"pairings":[],"sessions":[]}';
  let release;
  const bound = new Promise(resolve => { release = resolve; });
  const harness = createHarness({
    gatewayOptions: {
      bindHost: "192.168.1.20", port: 8080, authority: "192.168.1.20:8080",
      origins: [], allowInsecureLanBind: true,
    },
    gatewayFactory: () => ({
      listen: async () => { await bound; return { address: "192.168.1.20", port: 8080 }; },
      close: async () => {},
    }),
  });
  const command = harness.commands.get("tower-bridge");
  const starting = command.handler("start", harness.ctx);
  await new Promise(resolve => setImmediate(resolve));

  harness.notifications.length = 0;
  await command.handler("devices", harness.ctx);
  assert.deepEqual(harness.notifications, [[devicesMessage, "info"]]);

  release();
  await starting;
  harness.notifications.length = 0;
  await command.handler("devices", harness.ctx);
  assert.deepEqual(harness.notifications, [[devicesMessage, "info"], [warning, "warning"]]);
  await command.handler("stop", harness.ctx);
});

test("loopback commands never emit the insecure LAN warning", async () => {
  const warning = "EXPERIMENTAL INSECURE LAN HTTP: pairing credentials, bearer tokens, sessions, and events can be intercepted on the local network. No TLS. Never expose through router port-forwarding or to the public Internet.";
  const failing = createHarness({
    gatewayFactory: () => ({
      listen: async () => { throw new Error("bind failed"); },
      close: async () => {},
    }),
  });
  await failing.commands.get("tower-bridge").handler("start", failing.ctx);
  assert.deepEqual(failing.notifications, [["Tower Bridge could not start.", "error"]]);

  const harness = createHarness();
  const command = harness.commands.get("tower-bridge");
  await command.handler("start", harness.ctx);
  const seen = [];
  for (const input of ["devices", "revoke nobody", "pair pilot-1", "pair", "unexpected", "status", "stop"]) {
    harness.notifications.length = 0;
    await command.handler(input, harness.ctx);
    seen.push(...harness.notifications);
  }
  assert.equal(seen.some(([message]) => message === warning), false);
});

test("dashboard delivers the live managed link only through the interactive editor", async () => {
  const warning = "EXPERIMENTAL INSECURE LAN HTTP: pairing credentials, bearer tokens, sessions, and events can be intercepted on the local network. No TLS. Never expose through router port-forwarding or to the public Internet.";
  const harness = createHarness({
    gatewayOptions: { allowInsecureLanBind: true, serveTowerUi: true, authority: "192.168.1.20:4124" },
    gatewayFactory: () => ({ listen: async () => ({ address: "192.168.1.20", port: 4124 }), close: async () => {} }),
  });
  const { handler } = harness.commands.get("tower-bridge");
  const delivered = [];
  harness.ctx.hasUI = true;
  harness.ctx.ui.editor = async (title, value) => { delivered.push([title, value]); };

  await handler("dashboard", harness.ctx);
  assert.deepEqual(harness.notifications.pop(), ["Tower Bridge dashboard is not running.", "error"]);
  assert.deepEqual(delivered, []);
  assert.deepEqual(harness.towerCalls, []);

  await handler("start", harness.ctx);
  harness.notifications.length = 0;
  await handler("dashboard", harness.ctx);
  assert.deepEqual(delivered, [[
    "Tower Bridge dashboard (insecure HTTP); copy privately and close",
    "http://192.168.1.20:4124/upstream-secret-token/",
  ]]);
  // warnIfExposedAtEntry fires exactly once on the successful dashboard path too.
  assert.deepEqual(harness.notifications, [[warning, "warning"]]);
  await handler("stop", harness.ctx);
  await handler("dashboard", harness.ctx);
  assert.deepEqual(harness.notifications.at(-1), ["Tower Bridge dashboard is not running.", "error"]);
  assert.equal(delivered.length, 1);
  assert.deepEqual(harness.towerCalls, ["start", "stop"]);
  assert.doesNotMatch(JSON.stringify(harness.notifications), /upstream-secret-token/);
});

test("dashboard denies link delivery when disabled, headless, invalidly bound or the editor fails", async () => {
  const warning = "EXPERIMENTAL INSECURE LAN HTTP: pairing credentials, bearer tokens, sessions, and events can be intercepted on the local network. No TLS. Never expose through router port-forwarding or to the public Internet.";
  const enabled = { allowInsecureLanBind: true, serveTowerUi: true, authority: "192.168.1.20:4124" };
  // Each local cause notifies its own distinct message; warnIfExposedAtEntry must
  // fire exactly once and no cause may double-notify (full-list deepEqual below).
  const cases = [
    // [gatewayOptions, hasUI, bound address, editor mode, expected message, expected editor calls]
    [{ ...enabled, serveTowerUi: false }, true, "192.168.1.20", "throw", "Tower Bridge dashboard mode is disabled.", 0],
    [enabled, false, "192.168.1.20", "throw", "Tower Bridge dashboard requires an interactive session.", 0],
    [enabled, true, "192.168.1.21", "throw", "Tower Bridge dashboard authority does not match this session.", 0],
    [enabled, true, "192.168.1.20", "absent", "Tower Bridge dashboard editor is unavailable.", 0],
    // Pinning (d): the editor itself throwing keeps the single generic message.
    [enabled, true, "192.168.1.20", "throw", "Tower Bridge dashboard link could not be displayed.", 1],
  ];
  for (const [gatewayOptions, hasUI, address, editorMode, message, expectedEditorCalls] of cases) {
    const harness = createHarness({ gatewayOptions,
      gatewayFactory: () => ({ listen: async () => ({ address, port: 4124 }), close: async () => {} }) });
    const { handler } = harness.commands.get("tower-bridge");
    let editorCalls = 0;
    harness.ctx.hasUI = hasUI;
    if (editorMode === "throw") {
      harness.ctx.ui.editor = async (_title, value) => { editorCalls++; throw new Error(value); };
    }
    await handler("start", harness.ctx);
    harness.notifications.length = 0;
    await handler("dashboard", harness.ctx);
    assert.deepEqual(harness.notifications, [[warning, "warning"], [message, "error"]]);
    assert.doesNotMatch(JSON.stringify(harness.notifications), /upstream-secret-token/);
    assert.equal(editorCalls, expectedEditorCalls);
    assert.deepEqual(harness.towerCalls, ["start"]);
  }
});

test("local pairing, status and revocation never notify credentials or bearer tokens", async () => {
  const auth = new DeviceAuth();
  const harness = createHarness({ auth });
  const command = harness.commands.get("tower-bridge");
  const delivered = [];
  harness.ctx.ui.editor = async (title, value) => { delivered.push([title, value]); };
  await command.handler("pair laptop", harness.ctx);
  assert.equal(delivered.length, 1);
  const credential = delivered[0][1];
  const session = auth.exchangePairing(credential);
  assert.ok(session);
  await command.handler("devices", harness.ctx);
  assert.deepEqual(harness.notifications.at(-1), [
    `Tower Bridge devices: ${JSON.stringify(auth.getStatus())}`, "info",
  ]);
  await command.handler("revoke laptop", harness.ctx);
  assert.deepEqual(harness.notifications.at(-1), ["Tower Bridge device revoked.", "info"]);
  assert.equal(auth.authenticate(session.token), null);
  for (const secret of [credential, session.token, "upstream-secret-token"]) {
    assert.equal(JSON.stringify(harness.notifications).includes(secret), false);
  }
  for (const input of ["pair", "revoke", "pair laptop extra", "start extra", "revoke laptop extra"]) {
    await command.handler(input, harness.ctx);
    assert.equal(harness.notifications.at(-1)[1], "error");
  }
  assert.deepEqual(harness.towerCalls, []);
});

test("pairing requires a private delivery UI and errors never echo input or secret errors", async () => {
  const auth = new DeviceAuth();
  const harness = createHarness({ auth });
  const command = harness.commands.get("tower-bridge");
  await command.handler("pair laptop", harness.ctx);
  assert.deepEqual(auth.getStatus(), { pairings: [], sessions: [] });
  assert.deepEqual(harness.notifications.at(-1), ["Tower Bridge pairing could not be created.", "error"]);
  harness.ctx.ui.editor = async () => { throw new Error("secret-ui-error"); };
  await command.handler("pair laptop", harness.ctx);
  assert.equal(JSON.stringify(harness.notifications).includes("secret-ui-error"), false);
  assert.deepEqual(auth.getStatus(), { pairings: [], sessions: [] });
});

test("integration shares starts, rolls back bind failure, orders stop and awaits shutdown", async () => {
  const order = [];
  let resolveListen, resolveClose, factories = 0;
  const harness = createHarness({ gatewayFactory: () => {
    factories++;
    return { listen: () => new Promise(resolve => { resolveListen = resolve; }),
      close: () => { order.push("gateway-close"); return new Promise(resolve => { resolveClose = resolve; }); } };
  } });
  const command = harness.commands.get("tower-bridge");
  const a = command.handler("start", harness.ctx);
  const b = command.handler("start", harness.ctx);
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(factories, 1);
  resolveListen({ address: "127.0.0.1", port: 8080 });
  await Promise.all([a, b]);
  assert.deepEqual(harness.towerCalls, ["start"]);
  const shutdown = harness.hooks.get("session_shutdown")();
  const stop = command.handler("stop", harness.ctx);
  const repeated = command.handler("stop", harness.ctx);
  await new Promise(resolve => setImmediate(resolve));
  assert.deepEqual(order, ["gateway-close"]);
  assert.deepEqual(harness.towerCalls, ["start"]);
  resolveClose();
  await Promise.all([shutdown, stop, repeated]);
  assert.deepEqual(harness.towerCalls, ["start", "stop"]);

  const broken = createHarness({ gatewayFactory: () => ({
    listen: async () => { throw Error("SECRET INTERNAL"); }, close: async () => {} }) });
  await broken.commands.get("tower-bridge").handler("start", broken.ctx);
  assert.deepEqual(broken.towerCalls, ["start", "stop"]);
  assert.deepEqual(broken.notifications.at(-1), ["Tower Bridge could not start.", "error"]);
  const failedCreation = createHarness({ gatewayFactory: () => { throw Error("SECRET FACTORY"); } });
  await failedCreation.commands.get("tower-bridge").handler("start", failedCreation.ctx);
  assert.deepEqual(failedCreation.towerCalls, ["start", "stop"]);
  assert.deepEqual(failedCreation.notifications.at(-1), ["Tower Bridge could not start.", "error"]);
});

test("synthetic real Tower and gateway through extension: pair, reads, loss, restart, stop, shutdown", { timeout: 10000 }, async t => {
  const { spawn } = await import("node:child_process");
  const http = await import("node:http");
  const { TowerProcess } = await import("../src/tower-process.mjs");
  const { createGateway } = await import("../src/gateway.mjs");
  const script = `
    const http = require("node:http");
    const prefix = "/syntheticCapability123456789/";
    const server = http.createServer((req, res) => {
      if (req.url === prefix + "api/sessions") {
        res.writeHead(200, { "content-type": "application/json" }); res.end('{"sessions":[]}');
      } else if (req.url === prefix + "api/events") {
        res.writeHead(200, { "content-type": "text/event-stream" }); res.write('data: ready\\n\\n');
      } else { res.writeHead(404); res.end(); }
    });
    server.listen(0, "127.0.0.1", () => {
      const port = server.address().port;
      console.log(JSON.stringify({ schema: "gentle-shell.tower/v1", host: "127.0.0.1", port,
        url: "http://127.0.0.1:" + port + prefix }));
    });
    process.on("SIGTERM", () => { server.closeAllConnections(); server.close(); });
  `;
  const tower = new TowerProcess({ spawnProcess: () => spawn(process.execPath, ["-e", script],
    { stdio: ["ignore", "pipe", "ignore"] }), stopTimeoutMs: 100, startupTimeoutMs: 2000 });
  let gateway, bound;
  const harness = createHarness({ tower, gatewayFactory: options => {
    gateway = createGateway(options);
    const listen = gateway.listen;
    gateway.listen = async () => { bound = await listen(); return bound; };
    return gateway;
  } });
  const command = input => harness.commands.get("tower-bridge").handler(input, harness.ctx);
  t.after(async () => { await harness.hooks.get("session_shutdown")(); });
  await Promise.all([command("start"), command("start")]);
  assert.ok(tower.getTarget());
  let credential;
  harness.ctx.ui.editor = async (_title, text) => { credential = text; };
  await command("pair synthetic");
  const request = (path, token, body) => new Promise((resolve, reject) => {
    const req = http.request({ host: "127.0.0.1", port: bound.port, path,
      method: body ? "POST" : "GET", headers: body ? { "content-type": "application/json",
        "content-length": Buffer.byteLength(body) } : { authorization: `Bearer ${token}` } }, res => {
      let text = ""; res.on("data", value => { text += value; });
      res.on("end", () => resolve({ status: res.statusCode, text }));
    });
    req.on("error", reject); req.end(body);
  });
  const exchange = await request("/bridge/pair", undefined, JSON.stringify({ credential }));
  assert.equal(exchange.status, 200);
  let { token } = JSON.parse(exchange.text);
  const denied = { status: 400, text: '{"error":"Request denied"}' };
  for (const route of ["/api/sessions", "/api/events"]) {
    assert.deepEqual(await request(route), denied);
  }
  assert.deepEqual(await request("/bridge/pair", undefined, JSON.stringify({ credential })), denied);
  for (const route of ["/api/action", "/", "/index.html"]) {
    assert.deepEqual(await request(route, token), denied);
  }
  assert.deepEqual(await request("/api/sessions", token), { status: 200, text: '{"sessions":[]}' });
  // Do not assimilate the close promise while waiting for the initial event.
  const openStream = () => new Promise((resolve, reject) => {
    const req = http.get({ host: "127.0.0.1", port: bound.port, path: "/api/events",
      headers: { authorization: `Bearer ${token}` } }, res => {
      const closed = new Promise(done => res.once("close", done));
      res.once("data", chunk => {
        assert.equal(chunk.toString(), "data: ready\n\n"); resolve({ closed });
      });
    });
    req.on("error", reject);
  });
  const revoked = await openStream();
  const oldToken = token;
  await command("revoke synthetic");
  await revoked.closed;
  for (const route of ["/api/sessions", "/api/events"]) {
    assert.deepEqual(await request(route, oldToken), denied);
  }
  await command("pair synthetic");
  const fresh = await request("/bridge/pair", undefined, JSON.stringify({ credential }));
  assert.equal(fresh.status, 200);
  token = JSON.parse(fresh.text).token;
  assert.equal(token !== oldToken, true);
  assert.deepEqual(await request("/api/sessions", token), { status: 200, text: '{"sessions":[]}' });
  for (const route of ["/api/sessions", "/api/events"]) {
    assert.deepEqual(await request(route, oldToken), denied);
  }
  const oldGateway = gateway;
  const first = await openStream();
  let unsubscribeInvalidation;
  const invalidated = new Promise(resolve => {
    unsubscribeInvalidation = tower.subscribeInvalidation(() => {
      unsubscribeInvalidation();
      resolve();
    });
  });
  tower.child.kill("SIGKILL");
  await Promise.all([first.closed, invalidated]);
  assert.equal(tower.getTarget(), undefined);
  assert.equal((await request("/api/sessions", token)).status, 400);
  await command("start");
  assert.equal(gateway, oldGateway);
  assert.equal((await request("/api/sessions", token)).status, 200);
  const second = await openStream();
  await Promise.all([command("stop"), second.closed]);
  assert.equal(tower.getTarget(), undefined);
  assert.equal(gateway.server.listening, false);
  await assert.rejects(request("/api/sessions", token), { code: "ECONNREFUSED" });
  await command("stop");
  await command("start");
  const third = await openStream();
  await Promise.all([harness.hooks.get("session_shutdown")(), third.closed]);
  assert.equal(tower.getTarget(), undefined);
  assert.equal(gateway.server.listening, false);
  await assert.rejects(request("/api/sessions", token), { code: "ECONNREFUSED" });
  for (const secret of [credential, token, oldToken, "syntheticCapability123456789"]) {
    assert.equal(JSON.stringify(harness.notifications).includes(secret), false);
  }
});

function deferred() {
  let resolve;
  const promise = new Promise(done => { resolve = done; });
  return { promise, resolve };
}

async function silentStartupHarness() {
  const { EventEmitter } = await import("node:events");
  const { PassThrough } = await import("node:stream");
  const { TowerProcess } = await import("../src/tower-process.mjs");
  const children = [], order = [];
  const announcement = { schema: "gentle-shell.tower/v1", host: "127.0.0.1", port: 4123,
    url: "http://127.0.0.1:4123/secretCapability123456789/" };
  const tower = new TowerProcess({ startupTimeoutMs: 1000, stopTimeoutMs: 10,
    spawnProcess() {
      const child = Object.assign(new EventEmitter(), { stdout: new PassThrough(), exitCode: null,
        kill(signal) {
          order.push(signal);
          queueMicrotask(() => { child.exitCode = 0; child.emit("exit", 0, signal); });
        } });
      children.push(child);
      return child;
    } });
  let listens = 0;
  const harness = createHarness({ tower, gatewayFactory: () => ({
    listen: async () => { listens++; return { address: "127.0.0.1", port: 8080 }; },
    close: async () => { order.push("gateway-close"); },
  }) });
  const command = input => harness.commands.get("tower-bridge").handler(input, harness.ctx);
  return { ...harness, command, tower, children, order, listens: () => listens,
    ready: child => child.stdout.write(JSON.stringify(announcement) + "\n") };
}

for (const shutdown of [false, true]) {
  test(`silent Tower startup is cancelled promptly by ${shutdown ? "shutdown" : "stop"}`, async t => {
    const h = await silentStartupHarness();
    t.after(() => h.hooks.get("session_shutdown")());
    const start = h.command("start");
    await new Promise(resolve => setImmediate(resolve));
    assert.equal(h.children.length, 1);
    const stop = shutdown ? h.hooks.get("session_shutdown")() : h.command("stop");
    // Cancellation must be invoked before yielding, not after readiness/timeout.
    assert.deepEqual(h.order, ["SIGTERM"]);
    h.ready(h.children[0]); // Late readiness must never authorize a listener.
    await Promise.all([start, stop]);
    assert.equal(h.tower.child, undefined);
    assert.equal(h.tower.getTarget(), undefined);
    assert.equal(h.listens(), 0);
    assert.equal(JSON.stringify(h.notifications).includes("secretCapability"), false);
    assert.ok(h.notifications.some(([text]) => text === "Tower Bridge could not start."));
  });
}

test("stop during deferred gateway listen closes promptly before Tower and ignores late completion", async () => {
  const listen = deferred(), closing = deferred(), order = [];
  let admission = false, closed = false;
  const h = createHarness({ gatewayFactory: () => ({
    listen: async () => { await listen.promise; if (!closed) admission = true; return { address: "127.0.0.1", port: 8080 }; },
    close: () => { order.push("gateway-close"); closed = true; admission = false; return closing.promise; },
  }) });
  const command = input => h.commands.get("tower-bridge").handler(input, h.ctx);
  const start = command("start");
  await new Promise(resolve => setImmediate(resolve));
  const stop = command("stop");
  assert.deepEqual(order, ["gateway-close"]);
  assert.deepEqual(h.towerCalls, ["start"]);
  closing.resolve();
  await stop; // Listen is deliberately still unresolved.
  assert.deepEqual(h.towerCalls, ["start", "stop"]);
  listen.resolve();
  await start;
  assert.equal(admission, false);
  assert.equal(h.notifications.some(([text]) => text.startsWith("Tower Bridge started")), false);
  assert.equal(JSON.stringify(h.notifications).includes("upstream-secret-token"), false);
});

test("start immediately after stop waits for cleanup then shares exactly one fresh generation", async t => {
  const h = await silentStartupHarness();
  t.after(() => h.hooks.get("session_shutdown")());
  const old = h.command("start");
  await new Promise(resolve => setImmediate(resolve));
  const stop = h.command("stop");
  const fresh = h.command("start"), concurrent = h.command("start");
  await stop;
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(h.children.length, 2);
  assert.equal(h.listens(), 0);
  h.ready(h.children[0]);
  assert.equal(h.listens(), 0);
  h.ready(h.children[1]);
  await Promise.all([old, fresh, concurrent]);
  assert.equal(h.children.length, 2);
  assert.equal(h.tower.child, h.children[1]);
  assert.equal(h.listens(), 1);
  assert.equal(h.notifications.filter(([text]) => text.startsWith("Tower Bridge started")).length, 2);
  assert.equal(JSON.stringify(h.notifications).includes("secretCapability"), false);
});
