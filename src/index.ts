import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";

import { registerTowerBridge } from "./extension.mjs";

export default function towerBridge(pi: ExtensionAPI) {
  registerTowerBridge(pi);
}
