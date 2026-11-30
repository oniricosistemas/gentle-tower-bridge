import assert from "node:assert/strict";
import test from "node:test";
import { mkdtemp, writeFile, chmod, rm, access, readFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { spawn } from "node:child_process";
import net from "node:net";

const script = new URL("../scripts/check-installed.mjs", import.meta.url);
const forbidden = "DO_NOT_PRINT_PRIVATE_BODY";

async function fixture(t, mode) {
  const dir = await mkdtemp(path.join(tmpdir(), "bridge-fixture-"));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const bin = path.join(dir, "launcher");
  await writeFile(bin, `#!${process.execPath}
import http from 'node:http';
import { writeFileSync } from 'node:fs';
const mode = ${JSON.stringify(mode)};
if (mode === 'child') { console.error('${forbidden}'); process.exit(7); }
if (mode === 'malformed') { console.log('${forbidden}'); setInterval(() => {}, 1000); }
else if (mode === 'startup') { setInterval(() => {}, 1000); }
else {
  const prefix = '/privateCapability123456789/';
  const server = http.createServer((req, res) => {
    if (req.url === prefix + 'api/sessions') {
      res.writeHead(200, {'content-type':'application/json'});
      res.end(JSON.stringify({sessions:[], private:'${forbidden}'}));
    } else if (req.url === prefix + 'api/events') {
      res.writeHead(200, {'content-type':'text/event-stream'});
      res.flushHeaders();
      if (mode !== 'sse') res.write('data: ${forbidden}\\n\\n');
    } else { res.writeHead(404); res.end(); }
  });
  server.listen(0, '127.0.0.1', () => {
    const port = server.address().port;
    console.log(JSON.stringify({schema:'gentle-shell.tower/v1',host:'127.0.0.1',port,
      url:'http://127.0.0.1:' + port + prefix}));
  });
  process.on('SIGTERM', () => {
    if (mode.startsWith('cleanup-')) {
      writeFileSync(${JSON.stringify(path.join(dir, "cleanup.json"))}, JSON.stringify({
        root: process.cwd(), pid: process.pid, port: server.address().port
      }));
      if (mode === 'cleanup-SIGINT' || mode === 'cleanup-SIGTERM') process.kill(process.ppid, mode.slice(8));
      if (mode === 'cleanup-deadline') process.kill(process.ppid, 'SIGUSR2');
      if (mode === 'cleanup-kill') return;
      setTimeout(() => {
        server.closeAllConnections(); server.close();
        process.exitCode = mode === 'cleanup-nonzero' ? 9 : 0;
      }, 200);
    } else { server.closeAllConnections(); server.close(); }
  });
}
`);
  await chmod(bin, 0o700);
  return bin;
}

async function closed(port) {
  await new Promise((resolve, reject) => {
    const socket = net.connect(port, "127.0.0.1");
    socket.once("connect", () => { socket.destroy(); reject(Error("listener remains")); });
    socket.once("error", () => resolve());
  });
}

for (const [mode, stage] of [["ok", "pass"], ["malformed", "startup"], ["startup", "startup"],
  ["sse", "events"], ["child", "cleanup"]]) {
  test(`installed probe synthetic ${mode}: isolated, bounded and cleaned`, { timeout: 6000 }, async t => {
    const { checkInstalled } = await import(script);
    const bin = await fixture(t, mode);
    let root, port, child;
    const started = Date.now();
    const result = await checkInstalled({ bin, timeoutMs: mode === "ok" ? 1500 : 300, totalMs: 2500,
      onResource(resource) { root ??= resource.root; port ??= resource.port; },
      spawnProcess(command, args, options) {
        assert.equal(command, bin);
        assert.deepEqual(args, ["tower", "--no-open", "--json"]);
        assert.equal(options.shell, false);
        assert.equal(options.cwd, root);
        assert.equal(options.env.HOME, root);
        assert.equal(options.env.PI_CODING_AGENT_DIR, path.join(root, "pi"));
        assert.equal(options.env.GENTLE_TOWER_HOME, path.join(root, "tower"));
        assert.equal(options.env.GENTLE_SHELL_CONFIG, path.join(root, "config"));
        assert.deepEqual(Object.keys(options.env).sort(), ["HOME", "PI_CODING_AGENT_DIR", "GENTLE_TOWER_HOME",
          "GENTLE_SHELL_CONFIG", "PATH", "NO_UPDATE_NOTIFIER", "DO_NOT_TRACK", "CI",
          "PI_OFFLINE", "PI_SKIP_VERSION_CHECK", "PI_TELEMETRY"].sort());
        assert.equal(options.env.PI_OFFLINE, "1");
        assert.equal(options.env.PI_SKIP_VERSION_CHECK, "1");
        assert.equal(options.env.PI_TELEMETRY, "0");
        child = spawn(command, args, options);
        return child;
      },
    });
    assert.deepEqual(result, { ok: mode === "ok", stage });
    assert.ok(Date.now() - started < 4000);
    assert.ok(child.exitCode !== null || child.signalCode !== null);
    await assert.rejects(access(root));
    if (port) await closed(port);
    assert.equal(JSON.stringify(result).includes(forbidden), false);
  });
}

for (const cancellation of ["total", "signal"]) {
  test(`${cancellation} cancellation owns process, listener and temporary cleanup`, { timeout: 5000 }, async t => {
    const { checkInstalled } = await import(script);
    const bin = await fixture(t, cancellation === "total" ? "startup" : "ok");
    const controller = new AbortController();
    let root, port, child;
    const start = Date.now();
    const result = await checkInstalled({ bin, timeoutMs: 1500,
      totalMs: cancellation === "total" ? 200 : 3000, signal: controller.signal,
      onResource(resource) {
        root ??= resource.root;
        port ??= resource.port;
        if (port && cancellation === "signal") controller.abort();
      },
      spawnProcess(...args) { child = spawn(...args); return child; },
    });
    assert.deepEqual(result, { ok: false, stage: "cleanup" });
    assert.ok(Date.now() - start < 4000);
    assert.ok(child.exitCode !== null || child.signalCode !== null);
    await assert.rejects(access(root));
    if (port) await closed(port);
  });
}

async function cli(args, env = {}, nodeArgs = []) {
  return new Promise(resolve => {
    const child = spawn(process.execPath, [...nodeArgs, script.pathname, ...args], {
      env: { PATH: path.dirname(process.execPath), ...env }, stdio: ["ignore", "pipe", "pipe"],
    });
    let stdout = "", stderr = "";
    child.stdout.on("data", b => { stdout += b; });
    child.stderr.on("data", b => { stderr += b; });
    child.on("close", code => resolve({ code, stdout, stderr }));
  });
}

function assertCliResult(actual, expected) {
  assert.equal(actual.code, expected.code);
  // Never let assertion diagnostics reproduce a leaked child/body/token string.
  assert.equal(actual.stdout === expected.stdout, true, "stdout must match fixed label");
  assert.equal(actual.stderr === expected.stderr, true, "stderr must match fixed label");
}

// Accelerate only the CLI's total timer after the launcher reports termination.
// Startup/HTTP/TERM/KILL timers retain their real production durations.
const deadlineClock = `
  const original = globalThis.setTimeout;
  globalThis.setTimeout = (callback, ms, ...args) => {
    const timer = original(callback, ms, ...args);
    if (ms === 20000) process.once('SIGUSR2', () => {
      clearTimeout(timer); original(callback, 20, ...args);
    });
    return timer;
  };
`;

for (const mode of ["abort", "deadline", "nonzero", "normal", "kill"]) {
  test(`API cleanup ${mode} reports fixed result and closes resources`, { timeout: 6000 }, async t => {
    const { checkInstalled } = await import(script);
    const bin = await fixture(t, mode === "nonzero" ? "cleanup-nonzero" : mode === "kill" ? "cleanup-kill" : "cleanup-normal");
    const controller = new AbortController();
    let root, port, child;
    if (mode === "deadline") t.mock.timers.enable({ apis: ["setTimeout"] });
    const started = Date.now();
    const result = await checkInstalled({ bin, signal: controller.signal, timeoutMs: 1500,
      totalMs: mode === "deadline" ? 100 : 4000,
      onResource(resource) { root ??= resource.root; port ??= resource.port; },
      spawnProcess(...args) {
        child = spawn(...args);
        const kill = child.kill.bind(child);
        child.kill = signal => {
          if (signal === "SIGTERM") {
            if (mode === "abort") controller.abort();
            // Advance the total deadline during the real child's delayed shutdown,
            // without also reaching the later 500 ms escalation timer.
            if (mode === "deadline") queueMicrotask(() => t.mock.timers.tick(100));
          }
          return kill(signal);
        };
        return child;
      },
    });
    assert.deepEqual(result, mode === "normal" || mode === "kill"
      ? { ok: true, stage: "pass" } : { ok: false, stage: "cleanup" });
    assert.ok(Date.now() - started < 5500);
    assert.ok(child.exitCode !== null || child.signalCode !== null);
    if (mode === "nonzero") assert.equal(child.exitCode, 9);
    if (mode === "kill") assert.equal(child.signalCode, "SIGKILL");
    await assert.rejects(access(root));
    await closed(port);
  });
}

for (const mode of ["SIGINT", "SIGTERM", "deadline", "nonzero", "normal", "kill"]) {
  test(`CLI cleanup ${mode}: fixed safe output and cleanup`, { timeout: 6000 }, async t => {
    const bin = await fixture(t, `cleanup-${mode}`);
    const started = Date.now();
    const nodeArgs = mode === "deadline"
      ? ["--import", `data:text/javascript,${encodeURIComponent(deadlineClock)}`] : [];
    const result = await cli(["--bin", bin], {}, nodeArgs);
    assertCliResult(result, mode === "normal" || mode === "kill"
      ? { code: 0, stdout: "installed-check: pass\n", stderr: "" }
      : { code: 1, stdout: "", stderr: "installed-check: fail cleanup\n" });
    assert.ok(Date.now() - started < 5500);
    const audit = JSON.parse(await readFile(path.join(path.dirname(bin), "cleanup.json"), "utf8"));
    await assert.rejects(access(audit.root));
    assert.throws(() => process.kill(audit.pid, 0), { code: "ESRCH" });
    await closed(audit.port);
  });
}

for (const signal of ["SIGINT", "SIGTERM"]) {
  test(`CLI ${signal} immediately after root removal fails cleanup`, { timeout: 6000 }, async t => {
    const bin = await fixture(t, "cleanup-normal");
    const auditPath = path.join(path.dirname(bin), "post-removal.json");
    const preload = `
      import promises from 'node:fs/promises';
      import { writeFileSync } from 'node:fs';
      import { syncBuiltinESMExports } from 'node:module';
      import { Server } from 'node:http';
      let port;
      const listen = Server.prototype.listen;
      Server.prototype.listen = function (...args) {
        this.once('listening', () => { port = this.address().port; });
        return listen.apply(this, args);
      };
      const remove = promises.rm;
      promises.rm = async function (root, ...args) {
        writeFileSync(${JSON.stringify(auditPath)}, JSON.stringify({ root, port }));
        const result = await remove.call(this, root, ...args);
        process.kill(process.pid, ${JSON.stringify(signal)});
        return result;
      };
      syncBuiltinESMExports();
    `;
    const started = Date.now();
    const result = await cli(["--bin", bin], {},
      ["--import", `data:text/javascript,${encodeURIComponent(preload)}`]);
    assertCliResult(result, { code: 1, stdout: "", stderr: "installed-check: fail cleanup\n" });
    assert.ok(Date.now() - started < 5500);
    const removed = JSON.parse(await readFile(auditPath, "utf8"));
    const child = JSON.parse(await readFile(path.join(path.dirname(bin), "cleanup.json"), "utf8"));
    assert.equal(removed.root === child.root, true);
    await assert.rejects(access(removed.root));
    assert.throws(() => process.kill(child.pid, 0), { code: "ESRCH" });
    await closed(removed.port);
    await closed(child.port);
  });
}

test("CLI rejects absent, relative and ambiguous launcher arguments without leakage", async () => {
  for (const args of [[], ["--bin", "relative"], ["--bin", "/tmp/../private"],
    ["--bin", "/tmp/x", "--bin", "/tmp/y"], ["--unknown", forbidden]]) {
    assertCliResult(await cli(args), { code: 1, stdout: "", stderr: "installed-check: fail configuration\n" });
  }
});

test("CLI emits only fixed safe labels for success, child errors and malformed output", async t => {
  for (const mode of ["ok", "child", "malformed", "startup", "sse"]) {
    const bin = await fixture(t, mode);
    const result = await cli(["--bin", bin]);
    assertCliResult(result, mode === "ok"
      ? { code: 0, stdout: "installed-check: pass\n", stderr: "" }
      : { code: 1, stdout: "", stderr: `installed-check: fail ${mode === "sse" ? "events" : mode === "child" ? "cleanup" : "startup"}\n` });
  }
});
