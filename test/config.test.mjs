import assert from "node:assert/strict";
import test from "node:test";

import { bridgeOptionsFromEnv } from "../src/config.mjs";
import { registerTowerBridgeFromEnv } from "../src/entrypoint.mjs";
import { DeviceAuth } from "../src/device-auth.mjs";
import { createGateway } from "../src/gateway.mjs";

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

test("importable entrypoint wiring applies environment configuration and warning", async () => {
  const commands = new Map();
  registerTowerBridgeFromEnv({
    on() {},
    registerCommand(name, command) { commands.set(name, command); },
  }, exact);
  const notifications = [];
  await commands.get("tower-bridge").handler("status", {
    ui: { notify(message, level) { notifications.push([message, level]); } },
  });
  assert.deepEqual(notifications, [
    ["Tower Bridge is stopped.", "info"],
    ["EXPERIMENTAL INSECURE LAN HTTP: pairing credentials, bearer tokens, sessions, and events can be intercepted on the local network. No TLS. Never expose through router port-forwarding or to the public Internet.", "warning"],
  ]);
});

test("insecure LAN environment rejects default HTTP port 80 before gateway startup", () => {
  assert.throws(() => bridgeOptionsFromEnv({
    ...exact,
    GENTLE_TOWER_BRIDGE_PORT: "80",
    GENTLE_TOWER_BRIDGE_AUTHORITY: "192.168.1.192:80",
  }), { message: "Invalid Tower Bridge environment configuration" });
});

test("unexpected internal reader failures are not reported as configuration errors", () => {
  const env = { ...exact };
  Object.defineProperty(env, "GENTLE_TOWER_BRIDGE_PORT", {
    enumerable: true,
    configurable: true,
    get() { throw new Error("internal configuration reader bug"); },
  });
  assert.throws(() => bridgeOptionsFromEnv(env), {
    message: "internal configuration reader bug",
  });
});

test("malformed origin values keep the exact fixed configuration error", () => {
  assert.throws(() => bridgeOptionsFromEnv({
    ...exact,
    GENTLE_TOWER_BRIDGE_ORIGINS: "://not-a-url",
  }), { message: "Invalid Tower Bridge environment configuration" });
});

test("UI flag maps to an explicit gateway option without changing the API-only default", () => {
  assert.equal(bridgeOptionsFromEnv(exact).gatewayOptions.serveTowerUi, undefined);
  assert.equal(
    bridgeOptionsFromEnv({ ...exact, GENTLE_TOWER_BRIDGE_UI: "1" }).gatewayOptions.serveTowerUi,
    true,
  );
});

test("UI flag is rejected alone or with a value other than 1", () => {
  for (const env of [
    { GENTLE_TOWER_BRIDGE_UI: "1" },
    { ...exact, GENTLE_TOWER_BRIDGE_UI: "0" },
    { ...exact, GENTLE_TOWER_BRIDGE_UI: "true" },
  ]) {
    assert.throws(() => bridgeOptionsFromEnv(env), {
      message: "Invalid Tower Bridge environment configuration",
    });
  }
});

// Mirror of the gateway's limit-validation contract (gateway.test.mjs covers
// the same class inline in its invalid-configuration cases): every named
// limit, requestBytes included, must be a positive safe integer. These
// rejections run at the createGateway level, independently of bridgeOptionsFromEnv.
test("gateway limit validation rejects invalid requestBytes values", () => {
  for (const requestBytes of [0, -1, 1.5, "1048576"]) {
    assert.throws(() => createGateway({ auth: new DeviceAuth(), getTarget: () => null,
      limits: { requestBytes } }), /Invalid gateway configuration/);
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
