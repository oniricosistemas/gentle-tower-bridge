import { spawn } from "node:child_process";
import { mkdtemp, mkdir, rm, stat, access } from "node:fs/promises";
import { constants } from "node:fs";
import http from "node:http";
import net from "node:net";
import { tmpdir } from "node:os";
import path from "node:path";
import { pathToFileURL } from "node:url";
import { TowerProcess } from "../src/tower-process.mjs";
import { DeviceAuth } from "../src/device-auth.mjs";
import { createGateway } from "../src/gateway.mjs";

function validBin(bin) {
  return typeof bin === "string" && path.isAbsolute(bin) && path.normalize(bin) === bin &&
    !/[\s\x00-\x1f\x7f]/.test(bin) && !bin.startsWith("//") && !bin.endsWith(path.sep);
}

// Tests may supply trusted spawn/metadata observers. No capability or response data
// crosses this seam. The CLI never accepts injection or deadline overrides.
export async function checkInstalled({ bin, timeoutMs = 5000, totalMs = 20000,
  spawnProcess = spawn, onResource = () => {}, signal } = {}) {
  let stage = "configuration", failure, root, tower, gateway, child, port;
  const auth = new DeviceAuth();
  const controller = new AbortController();
  const interrupt = () => controller.abort();
  const timer = setTimeout(interrupt, totalMs);
  signal?.addEventListener("abort", interrupt, { once: true });
  if (signal?.aborted) interrupt();
  const check = () => { if (controller.signal.aborted) throw Error(); };
  // Operation deadlines include headers AND body; all requests are owned here.
  const requests = new Set();
  function request(route, token, body, events = false) {
    return new Promise((resolve, reject) => {
      let bytes = 0, text = "", settled = false;
      const finish = (error, value) => {
        if (settled) return;
        settled = true;
        clearTimeout(deadline);
        controller.signal.removeEventListener("abort", cancel);
        requests.delete(req);
        req.destroy();
        if (error) reject(Error()); else resolve(value);
      };
      const cancel = () => finish(true);
      const deadline = setTimeout(cancel, timeoutMs);
      const headers = body === undefined ? { authorization: `Bearer ${token}` } : {
        "content-type": "application/json", "content-length": Buffer.byteLength(body),
      };
      const req = http.request({ host: "127.0.0.1", port, path: route,
        method: body === undefined ? "GET" : "POST", headers, agent: false }, res => {
        if (res.statusCode !== 200 || (events
          ? res.headers["content-type"] !== "text/event-stream"
          : res.headers["content-type"] !== "application/json")) return finish(true);
        res.on("error", cancel);
        res.on("data", chunk => {
          bytes += chunk.length;
          if (bytes > (events ? 65536 : 1048576)) return finish(true);
          text += chunk.toString("utf8");
          if (events && text.includes("\n\n")) {
            const event = text.slice(0, text.indexOf("\n\n"));
            // Gateway has already enforced fatal UTF-8 and its SSE grammar.
            if (!event.split("\n").some(line => /^data(?::|$)/.test(line))) return finish(true);
            finish(false, true);
          }
        });
        res.on("end", () => {
          if (events) return finish(true);
          try { finish(false, JSON.parse(text)); } catch { finish(true); }
        });
        res.on("close", () => { if (!settled) finish(true); });
      });
      requests.add(req);
      req.on("error", cancel);
      controller.signal.addEventListener("abort", cancel, { once: true });
      if (controller.signal.aborted) cancel();
      else req.end(body);
    });
  }
  const cancelStartup = () => {
    // Cleanup already owns stop; do not re-enter it if abort arrives in kill().
    if (stage !== "cleanup") void tower?.stop().catch(() => {});
  };
  controller.signal.addEventListener("abort", cancelStartup);
  try {
    if (!validBin(bin) || !Number.isSafeInteger(timeoutMs) || timeoutMs < 1 ||
        !Number.isSafeInteger(totalMs) || totalMs < 1) throw Error();
    if (!(await stat(bin)).isFile()) throw Error();
    await access(bin, constants.X_OK);
    check();
    stage = "isolation";
    root = await mkdtemp(path.join(tmpdir(), "tower-installed-check-"));
    onResource({ root });
    await Promise.all(["pi", "tower", "config"].map(name => mkdir(path.join(root, name), { mode: 0o700 })));
    const env = {
      HOME: root, PI_CODING_AGENT_DIR: path.join(root, "pi"),
      GENTLE_TOWER_HOME: path.join(root, "tower"), GENTLE_SHELL_CONFIG: path.join(root, "config"),
      PATH: [...new Set([path.dirname(process.execPath), "/usr/bin", "/bin"])].join(path.delimiter),
      NO_UPDATE_NOTIFIER: "1", DO_NOT_TRACK: "1", CI: "1",
      PI_OFFLINE: "1", PI_SKIP_VERSION_CHECK: "1", PI_TELEMETRY: "0",
    };
    check();
    stage = "startup";
    tower = new TowerProcess({ command: bin, startupTimeoutMs: timeoutMs, stopTimeoutMs: 500,
      spawnProcess(command, args, options) {
        child = spawnProcess(command, args, { ...options, env, cwd: root });
        // Discard subsequent stdout as well as startup output. Never log it.
        child.stdout?.resume();
        return child;
      },
    });
    await tower.start();
    check();
    stage = "gateway";
    gateway = createGateway({ auth, getTarget: () => tower.getTarget(),
      subscribeTargetInvalidation: listener => tower.subscribeInvalidation(listener),
      limits: { timeoutMs } });
    port = (await gateway.listen()).port;
    onResource({ port });
    check();
    stage = "pairing";
    const { credential } = auth.createPairing("installed-check");
    const session = await request("/bridge/pair", undefined, JSON.stringify({ credential }));
    if (!session || !/^[A-Za-z0-9_-]{43}$/.test(session.token) ||
        !/^[a-f0-9]{64}$/.test(session.sessionId) || !Number.isSafeInteger(session.expiresAt) ||
        Object.keys(session).sort().join() !== "expiresAt,sessionId,token") throw Error();
    check();
    stage = "sessions";
    const sessions = await request("/api/sessions", session.token);
    if (!sessions || typeof sessions !== "object" || !Array.isArray(sessions.sessions)) throw Error();
    check();
    stage = "events";
    await request("/api/events", session.token, undefined, true);
    check();
  } catch {
    failure = stage;
  } finally {
    // Each cleanup action is attempted even if the preceding action failed.
    stage = "cleanup";
    auth.revokeDevice("installed-check");
    for (const req of requests) req.destroy();
    try { await gateway?.close(); } catch { failure = stage; }
    try { await tower?.stop(); } catch { failure = stage; }
    if (gateway?.server.listening || (child?.pid && child.exitCode === null && child.signalCode === null) ||
        (typeof child?.exitCode === "number" && child.exitCode !== 0)) failure = stage;
    // Prove the listener is no longer reachable, not just that admission stopped.
    if (port) {
      try {
        await new Promise((resolve, reject) => {
          const socket = net.connect(port, "127.0.0.1");
          socket.setTimeout(500, () => { socket.destroy(); reject(Error()); });
          socket.once("connect", () => { socket.destroy(); reject(Error()); });
          socket.once("error", error => { socket.destroy(); error.code === "ECONNREFUSED" ? resolve() : reject(Error()); });
        });
      } catch { failure = stage; }
    }
    try { if (root) await rm(root, { recursive: true, force: true, maxRetries: 1 }); } catch { failure = stage; }
    clearTimeout(timer);
    controller.signal.removeEventListener("abort", cancelStartup);
    signal?.removeEventListener("abort", interrupt);
  }
  // Cancellation remains authoritative through every awaited cleanup operation.
  if (controller.signal.aborted) failure = "cleanup";
  return failure ? { ok: false, stage: failure } : { ok: true, stage: "pass" };
}

async function main() {
  const args = process.argv.slice(2);
  const controller = new AbortController();
  const stop = () => controller.abort();
  process.on("SIGINT", stop);
  process.on("SIGTERM", stop);
  let result;
  try {
    const bin = args.length === 0 ? process.env.GENTLE_SHELL_BIN
      : args.length === 2 && args[0] === "--bin" ? args[1] : undefined;
    result = await checkInstalled({ bin, signal: controller.signal });
  } catch {
    result = { ok: false, stage: "cleanup" };
  } finally {
    // OS signals sent just after root removal may not reach JS in one immediate.
    // Keep handlers across a minimal 10 ms timers/poll settlement window, then
    // finish that turn before deciding output. This CLI-only grace is bounded.
    await new Promise(resolve => setTimeout(resolve, 10));
    await new Promise(resolve => setImmediate(resolve));
    if (controller.signal.aborted) result = { ok: false, stage: "cleanup" };
    process.off("SIGINT", stop);
    process.off("SIGTERM", stop);
  }
  if (result.ok) process.stdout.write("installed-check: pass\n");
  else process.stderr.write(`installed-check: fail ${result.stage}\n`);
  process.exitCode = result.ok ? 0 : 1;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) await main();
