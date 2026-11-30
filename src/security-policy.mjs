const ENCODED_SEPARATOR = /%(?:2f|5c|00)/i;

function deny(reason) {
  return { allowed: false, reason };
}

function decodeSafePath(pathname) {
  if (
    typeof pathname !== "string" ||
    !pathname.startsWith("/") ||
    pathname.includes("\\") ||
    pathname.includes("\0") ||
    ENCODED_SEPARATOR.test(pathname)
  ) {
    return undefined;
  }

  let decoded;
  try {
    decoded = decodeURIComponent(pathname);
  } catch {
    return undefined;
  }

  if (
    decoded.includes("\\") ||
    decoded.includes("\0") ||
    decoded.split("/").some((segment) => segment === "." || segment === "..")
  ) {
    return undefined;
  }

  return decoded;
}

export function authorizeTowerRequest(method, pathname) {
  if (method !== "GET") return deny("method_not_allowed");

  const decoded = decodeSafePath(pathname);
  if (decoded === undefined) return deny("unsafe_path");

  if (decoded === "/api/sessions") return { allowed: true, kind: "sessions" };
  if (decoded === "/api/events") return { allowed: true, kind: "events" };
  if (decoded === "/api" || decoded.startsWith("/api/")) {
    return deny("route_not_allowed");
  }

  return { allowed: true, kind: "static" };
}
