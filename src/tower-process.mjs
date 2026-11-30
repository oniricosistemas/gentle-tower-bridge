import { spawn } from "node:child_process";

const TOWER_SCHEMA = "gentle-shell.tower/v1";
const ANNOUNCEMENT_MAX_BYTES = 8 * 1024;
const TOKEN_PATH = /^\/[A-Za-z0-9_-]{20,}\/$/;

function invalidAnnouncement() {
  return new Error("Invalid Gentle Tower announcement.");
}

export function parseTowerAnnouncement(line) {
  let value;
  try {
    value = JSON.parse(line);
  } catch {
    throw invalidAnnouncement();
  }

  if (
    value === null ||
    typeof value !== "object" ||
    value.schema !== TOWER_SCHEMA ||
    value.host !== "127.0.0.1" ||
    !Number.isInteger(value.port) ||
    value.port < 1 ||
    value.port > 65535 ||
    typeof value.url !== "string"
  ) {
    throw invalidAnnouncement();
  }

  let url;
  try {
    url = new URL(value.url);
  } catch {
    throw invalidAnnouncement();
  }

  if (
    url.protocol !== "http:" ||
    url.hostname !== "127.0.0.1" ||
    Number(url.port) !== value.port ||
    url.username !== "" ||
    url.password !== "" ||
    url.search !== "" ||
    url.hash !== "" ||
    !TOKEN_PATH.test(url.pathname)
  ) {
    throw invalidAnnouncement();
  }

  return {
    schema: TOWER_SCHEMA,
    url: value.url,
    host: value.host,
    port: value.port,
  };
}

function delay(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

export class TowerProcess {
  constructor(options = {}) {
    this.command = options.command ?? process.env.GENTLE_SHELL_BIN ?? "gentle-shell";
    this.spawnProcess = options.spawnProcess ?? spawn;
    this.startupTimeoutMs = options.startupTimeoutMs ?? 10_000;
    this.stopTimeoutMs = options.stopTimeoutMs ?? 2_000;
    this.child = undefined;
    this.target = undefined;
    this.startPromise = undefined;
    this.stopPromise = undefined;
    this.children = new WeakMap();
    this.listeners = new Set();
    this.maxListeners = options.maxListeners ?? 1000;
    if (!Number.isSafeInteger(this.maxListeners) || this.maxListeners < 1) throw new Error("Invalid listener limit");
  }

  subscribeInvalidation(listener) {
    if (typeof listener !== "function") throw new Error("Invalid listener");
    if (this.listeners.size >= this.maxListeners) throw new Error("Tower listener limit reached");
    // Wrap to give even repeated callback registrations independent ownership.
    const entry = event => listener(event);
    this.listeners.add(entry);
    return () => this.listeners.delete(entry);
  }

  invalidate(child) {
    const state = this.children.get(child);
    if (!state || state.invalidated) return;
    state.invalidated = true;
    if (this.child === child) this.target = undefined;
    const event = Object.freeze({});
    for (const listener of [...this.listeners]) {
      try { listener(event); } catch { /* Observers cannot break cleanup. */ }
    }
  }

  getTarget() {
    return this.target;
  }

  async start() {
    if (this.stopPromise) await this.stopPromise;
    if (this.target) return this.target;
    if (this.startPromise) return this.startPromise;

    const pending = this.startChild();
    this.startPromise = pending;
    try {
      return await pending;
    } finally {
      if (this.startPromise === pending) this.startPromise = undefined;
    }
  }

  async startChild() {
    let child;
    try {
      child = this.spawnProcess(
        this.command,
        ["tower", "--no-open", "--json"],
        {
          env: process.env,
          shell: false,
          stdio: ["ignore", "pipe", "ignore"],
          windowsHide: true,
        },
      );
    } catch (error) {
      throw new Error(`Gentle Tower could not be launched: ${error instanceof Error ? error.message : String(error)}`);
    }

    if (!child?.stdout || typeof child.kill !== "function") {
      throw new Error("Gentle Tower could not be launched: invalid child process.");
    }

    this.child = child;
    let failStart;

    const state = { invalidated: false, done: false, cancel: error => failStart?.(error) };
    this.children.set(child, state);
    const exited = new Promise((resolve) => {
      const finished = (code, signal) => {
        if (state.done) return;
        state.done = true;
        this.invalidate(child);
        if (this.child === child) this.child = undefined;
        failStart?.(new Error(`Gentle Tower exited before announcing readiness (${signal ?? code ?? "unknown"}).`));
        resolve();
      };
      child.once("exit", finished);
      child.once("close", finished);
      child.on("error", (error) => {
        failStart?.(new Error(`Gentle Tower process error: ${error.message}`));
        // A failed spawn has no process to terminate; Node need not emit exit.
        if (!child.pid) finished();
        else this.invalidate(child);
      });
    });
    state.exited = exited;

    try {
      const target = await new Promise((resolve, reject) => {
        let settled = false;
        let bytes = 0;
        let stdout = "";

        const cleanup = () => {
          clearTimeout(timer);
          child.stdout.off("data", onData);
          failStart = undefined;
        };

        const finish = (result, error) => {
          if (settled) return;
          settled = true;
          cleanup();
          if (error) reject(error);
          else resolve(result);
        };

        const onData = (chunk) => {
          bytes += chunk.length;
          if (bytes > ANNOUNCEMENT_MAX_BYTES) {
            finish(undefined, invalidAnnouncement());
            return;
          }
          stdout += chunk.toString("utf8");
          const newline = stdout.indexOf("\n");
          if (newline === -1) return;
          try {
            finish(parseTowerAnnouncement(stdout.slice(0, newline).trim()));
          } catch (error) {
            finish(undefined, error);
          }
        };

        const timer = setTimeout(
          () => finish(undefined, new Error("Gentle Tower did not announce readiness before the timeout.")),
          this.startupTimeoutMs,
        );
        failStart = (error) => finish(undefined, error);
        child.stdout.on("data", onData);
      });

      if (state.invalidated || this.child !== child) throw new Error("Gentle Tower startup cancelled.");
      this.target = target;
      return target;
    } catch (error) {
      await this.terminate(child, exited);
      throw error;
    }
  }

  terminate(child, exited) {
    const state = this.children.get(child);
    if (state?.termination) return state.termination;
    const pending = this.terminateChild(child, exited);
    if (state) state.termination = pending;
    return pending;
  }

  async terminateChild(child, exited) {
    if (this.children.get(child)?.done) return;

    try {
      child.kill("SIGTERM");
    } catch {
      // The exit listener remains the authority for cleanup.
    }

    const stopped = await Promise.race([
      exited.then(() => true),
      delay(this.stopTimeoutMs).then(() => false),
    ]);
    if (stopped) return;

    try {
      child.kill("SIGKILL");
    } catch {
      return;
    }
    await Promise.race([exited, delay(this.stopTimeoutMs)]);
  }

  stop() {
    if (this.stopPromise) return this.stopPromise;
    const child = this.child;
    if (!child) return Promise.resolve(false);
    const state = this.children.get(child);
    this.invalidate(child);
    state.cancel(new Error("Gentle Tower startup cancelled."));
    const pending = (async () => {
      await this.terminate(child, state.exited);
      if (this.child === child) this.child = undefined;
      await this.startPromise?.catch(() => {});
      return true;
    })();
    this.stopPromise = pending;
    pending.finally(() => { if (this.stopPromise === pending) this.stopPromise = undefined; });
    return pending;
  }
}
