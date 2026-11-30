import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";

import { bridgeOptionsFromEnv } from "./config.mjs";
import { registerTowerBridge } from "./extension.mjs";

export default function towerBridge(pi: ExtensionAPI) {
  registerTowerBridge(pi, bridgeOptionsFromEnv(process.env));
}
