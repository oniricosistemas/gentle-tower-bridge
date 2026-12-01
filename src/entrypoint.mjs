import { bridgeOptionsFromEnv } from "./config.mjs";
import { registerTowerBridge } from "./extension.mjs";

export function registerTowerBridgeFromEnv(pi, env = process.env) {
  registerTowerBridge(pi, bridgeOptionsFromEnv(env));
}
