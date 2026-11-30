import assert from "node:assert/strict";
import test from "node:test";

import { bridgeOptionsFromEnv } from "../src/config.mjs";
import towerBridge from "../src/index.ts";

const exact = {
  GENTLE_TOWER_BRIDGE_INSECURE_LAN: "1",
  GENTLE_TOWER_BRIDGE_BIND_HOST: "192.168.1.192",
  GENTLE_TOWER_BRIDGE_PORT: "4124",
  GENTLE_TOWER_BRIDGE_AUTHORITY: "192.168.1.192:4124",
  GENTLE_TOWER_BRIDGE_ORIGINS: "",
};

test("environment configuration is absent by default and ignores unrelated variables", () => {
  assert.deepEqual(bridgeOptionsFromEnv({}), {});
  assert.deepEqual(bridgeOptionsFromEnv({ PATH: "/usr/bin", GENTLE_SHELL_CONFIG: "/tmp/config" }), {});
});

test("exact insecure LAN environment maps to explicit gateway options", () => {
  assert.deepEqual(bridgeOptionsFromEnv(exact), {
    gatewayOptions: {
      bindHost: "192.168.1.192",
      port: 4124,
      authority: "192.168.1.192:4124",
      origins: [],
      allowInsecureLanBind: true,
    },
  });
  assert.deepEqual(bridgeOptionsFromEnv({
    ...exact,
    GENTLE_TOWER_BRIDGE_ORIGINS: "http://192.168.1.10:3000,https://tower.example.test",
  }).gatewayOptions.origins, ["http://192.168.1.10:3000", "https://tower.example.test"]);
});

test("extension entrypoint applies the environment configuration and warning", async () => {
  const saved = Object.fromEntries(Object.keys(exact).map(name => [name, process.env[name]]));
  const commands = new Map();
  try {
    Object.assign(process.env, exact);
    towerBridge({
      on() {},
      registerCommand(name, command) { commands.set(name, command); },
    });
    const notifications = [];
    await commands.get("tower-bridge").handler("status", {
      ui: { notify(message, level) { notifications.push([message, level]); } },
    });
    assert.deepEqual(notifications, [
      ["Tower Bridge is stopped.", "info"],
      ["EXPERIMENTAL INSECURE LAN HTTP: pairing credentials, bearer tokens, sessions, and events can be intercepted on the local network. No TLS. Never expose through router port-forwarding or to the public Internet.", "warning"],
    ]);
  } finally {
    for (const [name, value] of Object.entries(saved)) {
      if (value === undefined) delete process.env[name];
      else process.env[name] = value;
    }
  }
});

test("insecure LAN environment is all-or-nothing, canonical and secret-free on failure", () => {
  const invalid = [
    { ...exact, GENTLE_TOWER_BRIDGE_INSECURE_LAN: "0" },
    { ...exact, GENTLE_TOWER_BRIDGE_INSECURE_LAN: "true" },
    { ...exact, GENTLE_TOWER_BRIDGE_BIND_HOST: "" },
    { ...exact, GENTLE_TOWER_BRIDGE_PORT: "0" },
    { ...exact, GENTLE_TOWER_BRIDGE_PORT: "04124" },
    { ...exact, GENTLE_TOWER_BRIDGE_PORT: "65536" },
    { ...exact, GENTLE_TOWER_BRIDGE_AUTHORITY: "192.168.1.192:8080" },
    { ...exact, GENTLE_TOWER_BRIDGE_ORIGINS: " http://192.168.1.10:3000" },
    { ...exact, GENTLE_TOWER_BRIDGE_ORIGINS: "*" },
    ...Object.keys(exact).map(key => Object.fromEntries(Object.entries(exact).filter(([name]) => name !== key))),
  ];
  for (const env of invalid) {
    assert.throws(() => bridgeOptionsFromEnv(env), error => {
      assert.equal(error.message, "Invalid Tower Bridge environment configuration");
      assert.equal(error.message.includes("192.168.1.192"), false);
      return true;
    });
  }
});
