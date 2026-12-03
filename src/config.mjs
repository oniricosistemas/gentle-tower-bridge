import { isPrivateLanIPv4 } from "./network.mjs";

const NAMES = Object.freeze({
  enabled: "GENTLE_TOWER_BRIDGE_INSECURE_LAN",
  host: "GENTLE_TOWER_BRIDGE_BIND_HOST",
  port: "GENTLE_TOWER_BRIDGE_PORT",
  authority: "GENTLE_TOWER_BRIDGE_AUTHORITY",
  origins: "GENTLE_TOWER_BRIDGE_ORIGINS",
});
const REQUIRED = Object.freeze(Object.values(NAMES));
const hasOwn = (value, key) => Object.prototype.hasOwnProperty.call(value, key);

function invalid() {
  throw new Error("Invalid Tower Bridge environment configuration");
}

export function bridgeOptionsFromEnv(env = process.env) {
  const present = REQUIRED.filter(name => hasOwn(env, name));
  if (present.length === 0) return {};
  if (present.length !== REQUIRED.length || env[NAMES.enabled] !== "1") invalid();

  const bindHost = env[NAMES.host];
  const portText = env[NAMES.port];
  const authority = env[NAMES.authority];
  const originsText = env[NAMES.origins];
  if (!isPrivateLanIPv4(bindHost) || !/^[1-9][0-9]{0,4}$/.test(portText) ||
      typeof authority !== "string" || typeof originsText !== "string") invalid();
  const port = Number(portText);
  if (!Number.isSafeInteger(port) || port === 80 || port > 65535 || authority !== `${bindHost}:${port}`) invalid();

  const origins = originsText === "" ? [] : originsText.split(",");
  let validOrigins;
  try {
    validOrigins = origins.every(origin => {
      const parsed = new URL(origin);
      return ["http:", "https:"].includes(parsed.protocol) && parsed.origin === origin;
    });
  } catch (error) {
    // Only URL parsing failures are configuration errors. Unexpected internal
    // failures surface as themselves instead of being relabeled by invalid().
    if (error instanceof TypeError) invalid();
    throw error;
  }
  if (!validOrigins) invalid();

  return { gatewayOptions: { bindHost, port, authority, origins, allowInsecureLanBind: true } };
}
