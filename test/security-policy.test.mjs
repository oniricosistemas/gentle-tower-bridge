import assert from "node:assert/strict";
import test from "node:test";

import { authorizeTowerRequest } from "../src/security-policy.mjs";

test("allows only the initial read-only Tower surface", () => {
  assert.deepEqual(authorizeTowerRequest("GET", "/"), {
    allowed: true,
    kind: "static",
  });
  assert.deepEqual(authorizeTowerRequest("GET", "/assets/tower.js"), {
    allowed: true,
    kind: "static",
  });
  assert.deepEqual(authorizeTowerRequest("GET", "/api/sessions"), {
    allowed: true,
    kind: "sessions",
  });
  assert.deepEqual(authorizeTowerRequest("GET", "/api/events"), {
    allowed: true,
    kind: "events",
  });
});

test("denies Tower actions, memory, artifacts, and unknown APIs", () => {
  for (const [method, pathname] of [
    ["POST", "/api/action"],
    ["GET", "/api/action"],
    ["GET", "/api/memory/search"],
    ["GET", "/api/memory/review"],
    ["GET", "/api/artifact"],
    ["GET", "/api/unknown"],
  ]) {
    assert.equal(
      authorizeTowerRequest(method, pathname).allowed,
      false,
      `${method} ${pathname} must fail closed`,
    );
  }
});

test("denies unsafe paths and every non-GET method", () => {
  assert.deepEqual(authorizeTowerRequest("POST", "/api/sessions"), {
    allowed: false,
    reason: "method_not_allowed",
  });
  assert.deepEqual(authorizeTowerRequest("GET", "/%2e%2e/secret"), {
    allowed: false,
    reason: "unsafe_path",
  });
  assert.deepEqual(authorizeTowerRequest("GET", "/assets%2ftower.js"), {
    allowed: false,
    reason: "unsafe_path",
  });
  assert.deepEqual(authorizeTowerRequest("GET", "/assets\\tower.js"), {
    allowed: false,
    reason: "unsafe_path",
  });
});
