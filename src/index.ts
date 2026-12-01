import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";

import { registerTowerBridgeFromEnv } from "./entrypoint.mjs";

export default function towerBridge(pi: ExtensionAPI) {
  registerTowerBridgeFromEnv(pi);
}
