import { TowerProcess } from "./tower-process.mjs";
import { DeviceAuth } from "./device-auth.mjs";
import { createGateway } from "./gateway.mjs";

const USAGE = "Usage: /tower-bridge [start|stop|status|pair <device-id>|devices|revoke <device-id>]";
const INSECURE_LAN_WARNING = "EXPERIMENTAL INSECURE LAN HTTP: pairing credentials, bearer tokens, sessions, and events can be intercepted on the local network. No TLS. Never expose through router port-forwarding or to the public Internet.";

function location(target) {
  return `${target.host}:${target.port}`;
}

export function registerTowerBridge(pi, options = {}) {
  const tower = options.tower ?? new TowerProcess(options.towerOptions);
  const auth = options.auth ?? new DeviceAuth(options.authOptions);
  const gatewayFactory = options.gatewayFactory ?? createGateway;
  const insecureLan = options.gatewayOptions?.allowInsecureLanBind === true;
  let gateway, address, starting, stopping;
  let generation = 0;
  const gatewayLocation = () => address ? ` Gateway on ${address.address.includes(":") ? `[${address.address}]` : address.address}:${address.port}.` : "";

  function start() {
    if (starting) return starting.promise;
    const intent = generation;
    const cleanup = stopping;
    const ensureCurrent = () => {
      if (intent !== generation) throw new Error("Tower Bridge start cancelled.");
    };
    const attempt = {};
    const pending = (async () => {
      try {
        // Capture this cleanup, never a later stop or a cancelled start attempt.
        await cleanup;
        ensureCurrent();
        const target = await tower.start();
        ensureCurrent();
        gateway ??= gatewayFactory({ ...options.gatewayOptions, auth,
          getTarget: () => tower.getTarget(),
          subscribeTargetInvalidation: tower.subscribeInvalidation?.bind(tower) });
        ensureCurrent();
        const bound = await gateway.listen();
        ensureCurrent();
        address = bound;
        return { target, generation: intent };
      } catch {
        // stop owns resources from cancelled generations. A late completion must
        // never clear or stop the resources belonging to a fresh generation.
        if (intent === generation) await stop();
        throw new Error("Tower Bridge could not start.");
      }
    })();
    attempt.promise = pending;
    starting = attempt;
    pending.then(() => { if (starting === attempt) starting = undefined; },
      () => { if (starting === attempt) starting = undefined; });
    return pending;
  }

  function stop() {
    // Invalidate synchronously, including any start queued behind this cleanup.
    generation++;
    starting = undefined;
    if (stopping) return stopping;
    const ownedGateway = gateway;
    gateway = undefined; address = undefined;
    const pending = (async () => {
      if (ownedGateway) {
        try { await ownedGateway.close(); } finally { await tower.stop(); }
      } else {
        // No readiness wait: TowerProcess.stop cancels its pending announcement.
        await tower.stop();
      }
    })();
    stopping = pending;
    pending.then(() => { if (stopping === pending) stopping = undefined; },
      () => { if (stopping === pending) stopping = undefined; });
    return pending;
  }

  pi.registerCommand("tower-bridge", {
    description: "Start, stop, inspect, pair, or revoke local Tower Bridge devices",
    async handler(args, ctx) {
      const [action = "status", ...parameters] = args.trim().split(/\s+/).filter(Boolean);
      const takesDevice = action === "pair" || action === "revoke";
      if (takesDevice ? parameters.length !== 1 || !/^[A-Za-z0-9_-]{1,64}$/.test(parameters[0]) : parameters.length !== 0) {
        ctx.ui.notify(USAGE, "error");
        return;
      }
      // Snapshot exposure at command entry: every command issued while the
      // insecure-LAN listener is active repeats the interception warning.
      const listenerActive = Boolean(gateway || tower.getTarget() || starting);
      const warnWhenExposed = () => {
        if (insecureLan && listenerActive) ctx.ui.notify(INSECURE_LAN_WARNING, "warning");
      };

      if (action === "pair") {
        let pairing;
        try {
          if (typeof ctx.ui.editor !== "function") throw new Error("Pairing UI unavailable");
          pairing = auth.createPairing(parameters[0]);
          await ctx.ui.editor(`Tower Bridge single-use pairing (expires ${new Date(pairing.expiresAt).toISOString()}); copy securely`, pairing.credential);
          ctx.ui.notify("Tower Bridge pairing created. Share only with the intended device.", "info");
        } catch {
          if (pairing) auth.revokePairing(pairing.credential);
          ctx.ui.notify("Tower Bridge pairing could not be created.", "error");
        }
        warnWhenExposed();
        return;
      }

      if (action === "devices") {
        ctx.ui.notify(`Tower Bridge devices: ${JSON.stringify(auth.getStatus())}`, "info");
        warnWhenExposed();
        return;
      }

      if (action === "revoke") {
        const revoked = auth.revokeDevice(parameters[0]);
        ctx.ui.notify(revoked ? "Tower Bridge device revoked." : "Tower Bridge device has no active credentials.", "info");
        warnWhenExposed();
        return;
      }

      if (action === "status") {
        const target = tower.getTarget();
        ctx.ui.notify(
          target
            ? `Tower Bridge is running on ${location(target)}.${gatewayLocation()}`
            : "Tower Bridge is stopped.",
          "info",
        );
        if (insecureLan) ctx.ui.notify(INSECURE_LAN_WARNING, "warning");
        return;
      }

      if (action === "start") {
        try {
          const result = await start();
          if (result.generation !== generation) throw new Error("Tower Bridge start cancelled.");
          ctx.ui.notify(`Tower Bridge started on ${location(result.target)}.${gatewayLocation()}`, "info");
          if (insecureLan) ctx.ui.notify(INSECURE_LAN_WARNING, "warning");
        } catch {
          ctx.ui.notify(
            "Tower Bridge could not start.",
            "error",
          );
          // A failed start in LAN mode still attempted an exposed bind: keep the
          // interception warning visible on the failure path too.
          if (insecureLan) ctx.ui.notify(INSECURE_LAN_WARNING, "warning");
        }
        return;
      }

      if (action === "stop") {
        const wasRunning = Boolean(gateway || tower.getTarget() || starting);
        try {
          await stop();
          ctx.ui.notify(wasRunning ? "Tower Bridge stopped." : "Tower Bridge is already stopped.", "info");
        } catch {
          ctx.ui.notify("Tower Bridge cleanup failed.", "error");
        }
        warnWhenExposed();
        return;
      }

      ctx.ui.notify(USAGE, "error");
    },
  });

  pi.on("session_shutdown", async () => {
    await stop();
  });
}
