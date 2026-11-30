import assert from "node:assert/strict";
import { EventEmitter } from "node:events";
import { PassThrough } from "node:stream";
import test from "node:test";

import {
  TowerProcess,
  parseTowerAnnouncement,
} from "../src/tower-process.mjs";

const ANNOUNCEMENT = {
  schema: "gentle-shell.tower/v1",
  url: "http://127.0.0.1:4123/abcdefghijklmnopqrstuvwxyz012345/",
  host: "127.0.0.1",
  port: 4123,
};

function createChild({ ignoreSigterm = false } = {}) {
  const child = new EventEmitter();
  child.stdout = new PassThrough();
  child.stderr = new PassThrough();
  child.exitCode = null;
  child.kills = [];
  child.kill = (signal = "SIGTERM") => {
    child.kills.push(signal);
    if (signal === "SIGTERM" && ignoreSigterm) return true;
    queueMicrotask(() => {
      child.exitCode = signal === "SIGKILL" ? 137 : 0;
      child.emit("exit", child.exitCode, signal);
    });
    return true;
  };
  return child;
}

test("accepts only the structured loopback Tower announcement", () => {
  assert.deepEqual(parseTowerAnnouncement(JSON.stringify(ANNOUNCEMENT)), ANNOUNCEMENT);

  for (const invalid of [
    { ...ANNOUNCEMENT, schema: "other" },
    { ...ANNOUNCEMENT, host: "0.0.0.0" },
    { ...ANNOUNCEMENT, port: 0 },
    { ...ANNOUNCEMENT, url: "http://192.168.1.10:4123/token/" },
    { ...ANNOUNCEMENT, url: "http://127.0.0.1:9999/token/" },
    { ...ANNOUNCEMENT, url: "http://127.0.0.1:4123/short/" },
  ]) {
    assert.throws(
      () => parseTowerAnnouncement(JSON.stringify(invalid)),
      /Invalid Gentle Tower announcement/,
    );
  }
});

test("starts Tower through the structured CLI contract and stops it", async () => {
  const child = createChild();
  const calls = [];
  const tower = new TowerProcess({
    command: "/trusted/gentle-shell",
    spawnProcess(command, args, options) {
      calls.push({ command, args, options });
      return child;
    },
    startupTimeoutMs: 100,
    stopTimeoutMs: 100,
  });

  const starting = tower.start();
  child.stdout.write(`${JSON.stringify(ANNOUNCEMENT)}\n`);

  assert.deepEqual(await starting, ANNOUNCEMENT);
  assert.deepEqual(tower.getTarget(), ANNOUNCEMENT);
  assert.equal(calls.length, 1);
  assert.equal(calls[0].command, "/trusted/gentle-shell");
  assert.deepEqual(calls[0].args, ["tower", "--no-open", "--json"]);
  assert.equal(calls[0].options.shell, false);
  assert.deepEqual(calls[0].options.stdio, ["ignore", "pipe", "ignore"]);

  assert.equal(await tower.stop(), true);
  assert.deepEqual(child.kills, ["SIGTERM"]);
  assert.equal(tower.getTarget(), undefined);
  assert.equal(await tower.stop(), false);
});

test("fails closed and terminates a process with an invalid announcement", async () => {
  const child = createChild();
  const tower = new TowerProcess({
    spawnProcess() {
      return child;
    },
    startupTimeoutMs: 100,
    stopTimeoutMs: 100,
  });

  const starting = tower.start();
  child.stdout.write('{"schema":"wrong"}\n');

  await assert.rejects(starting, /Invalid Gentle Tower announcement/);
  assert.deepEqual(child.kills, ["SIGTERM"]);
  assert.equal(tower.getTarget(), undefined);
});

test("shares one startup attempt across concurrent callers", async () => {
  const child = createChild();
  let spawns = 0;
  const tower = new TowerProcess({
    spawnProcess() {
      spawns += 1;
      return child;
    },
    startupTimeoutMs: 100,
    stopTimeoutMs: 100,
  });

  const first = tower.start();
  const second = tower.start();
  child.stdout.write(`${JSON.stringify(ANNOUNCEMENT)}\n`);

  assert.deepEqual(await Promise.all([first, second]), [ANNOUNCEMENT, ANNOUNCEMENT]);
  assert.equal(spawns, 1);
  await tower.stop();
});

test("times out a silent startup and terminates the child", async () => {
  const child = createChild();
  const tower = new TowerProcess({
    spawnProcess() {
      return child;
    },
    startupTimeoutMs: 5,
    stopTimeoutMs: 100,
  });

  await assert.rejects(tower.start(), /did not announce readiness/);
  assert.deepEqual(child.kills, ["SIGTERM"]);
  assert.equal(tower.getTarget(), undefined);
});

test("escalates to SIGKILL when Tower ignores graceful shutdown", async () => {
  const child = createChild({ ignoreSigterm: true });
  const tower = new TowerProcess({
    spawnProcess() {
      return child;
    },
    startupTimeoutMs: 100,
    stopTimeoutMs: 5,
  });

  const starting = tower.start();
  child.stdout.write(`${JSON.stringify(ANNOUNCEMENT)}\n`);
  await starting;

  assert.equal(await tower.stop(), true);
  assert.deepEqual(child.kills, ["SIGTERM", "SIGKILL"]);
  assert.equal(tower.getTarget(), undefined);
});

test("failed spawn error plus close clears ownership promptly and permits restart", async () => {
  const bad = createChild({ ignoreSigterm: true });
  bad.kill = () => { throw Error("no process"); };
  const good = createChild();
  let count = 0;
  const tower = new TowerProcess({ spawnProcess: () => count++ ? good : bad, stopTimeoutMs: 500 });
  const events = [];
  tower.subscribeInvalidation(event => events.push(event));
  const starting = tower.start();
  bad.emit("error", Error("spawn ENOENT"));
  bad.emit("close", -2);
  assert.equal(tower.child, undefined);
  await Promise.race([assert.rejects(starting, /process error/),
    new Promise((_, reject) => setTimeout(() => reject(Error("cleanup waited")), 100))]);
  assert.deepEqual(events, [Object.freeze({})]);
  const next = tower.start();
  good.stdout.write(JSON.stringify(ANNOUNCEMENT) + "\n");
  await next;
  await tower.stop();
});

test("target invalidation is synchronous, bounded, isolated and secret-free", async () => {
  const child = createChild();
  const tower = new TowerProcess({ spawnProcess: () => child, maxListeners: 2 });
  assert.throws(() => tower.subscribeInvalidation(null));
  const off = tower.subscribeInvalidation(() => { throw Error("listener"); });
  const events = [];
  const unsubscribe = tower.subscribeInvalidation(event => events.push(event));
  assert.throws(() => tower.subscribeInvalidation(() => {}), /limit/i);
  const start = tower.start();
  child.stdout.write(JSON.stringify(ANNOUNCEMENT) + "\n");
  await start;
  const stop = tower.stop();
  assert.equal(tower.getTarget(), undefined);
  assert.deepEqual(events, [{}]);
  assert.equal(Object.isFrozen(events[0]), true);
  await stop;
  off(); off(); unsubscribe(); unsubscribe();
  const release = tower.subscribeInvalidation(() => {});
  release();
});

test("unexpected exit invalidates once, stale close cannot invalidate a restarted target", async () => {
  const first = createChild(), second = createChild();
  let spawns = 0, events = 0;
  const tower = new TowerProcess({ spawnProcess: () => spawns++ ? second : first });
  tower.subscribeInvalidation(() => events++);
  const start = tower.start(); first.stdout.write(JSON.stringify(ANNOUNCEMENT) + "\n"); await start;
  first.emit("exit", 1);
  assert.equal(events, 1); assert.equal(tower.getTarget(), undefined);
  const restart = tower.start(); second.stdout.write(JSON.stringify(ANNOUNCEMENT) + "\n"); await restart;
  first.emit("close", 1);
  assert.equal(events, 1); assert.deepEqual(tower.getTarget(), ANNOUNCEMENT);
  await Promise.all([tower.stop(), tower.stop()]);
  assert.deepEqual(second.kills, ["SIGTERM"]);
  assert.equal(events, 2);
});
