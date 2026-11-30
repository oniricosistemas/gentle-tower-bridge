import assert from "node:assert/strict";
import test from "node:test";
import { DeviceAuth } from "../src/device-auth.mjs";

function harness(options = {}) {
  let now = 1000;
  let counter = 0;
  const auth = new DeviceAuth({
    now: () => now,
    randomBytes: (size) => Buffer.alloc(size, ++counter),
    pairingTtlMs: 100,
    sessionTtlMs: 500,
    ...options,
  });
  return { auth, advance: (ms) => { now += ms; } };
}

test("pairing exchanges once, binds a stable device, and never exposes stored secrets", () => {
  const { auth } = harness();
  const pairing = auth.createPairing("laptop");
  assert.equal(pairing.expiresAt, 1100);
  const before = auth.getStatus();
  assert.equal(auth.exchangePairing("invalid"), null);
  assert.deepEqual(auth.getStatus(), before);
  const session = auth.exchangePairing(pairing.credential);
  assert.equal(session.deviceId, "laptop");
  assert.equal(session.expiresAt, 1500);
  assert.deepEqual(auth.authenticate(session.token), {
    deviceId: "laptop", sessionId: session.sessionId, expiresAt: 1500,
  });
  const status = auth.getStatus();
  assert.equal(auth.exchangePairing(pairing.credential), null);
  for (const invalid of [`${session.token}x`, session.sessionId, pairing.credential, null, {}, ""]) {
    assert.equal(auth.authenticate(invalid), null);
    assert.equal(auth.exchangePairing(invalid), null);
  }
  assert.deepEqual(auth.getStatus(), status);
  const snapshot = auth.getStatus();
  snapshot.sessions[0].deviceId = "tampered";
  assert.equal(auth.authenticate(session.token).deviceId, "laptop");
  for (const secret of [pairing.credential, session.token]) {
    assert.equal(JSON.stringify(status).includes(secret), false);
    assert.equal(JSON.stringify(auth).includes(secret), false);
  }
});

test("pairing and sessions expire at the exact boundary and public operations clean them", () => {
  const { auth, advance } = harness();
  const pairing = auth.createPairing("phone");
  advance(100);
  assert.equal(auth.exchangePairing(pairing.credential), null);
  assert.deepEqual(auth.getStatus(), { pairings: [], sessions: [] });
  const session = auth.exchangePairing(auth.createPairing("phone").credential);
  advance(499);
  assert.equal(auth.authenticate(session.token).deviceId, "phone");
  advance(1);
  assert.equal(auth.authenticate(session.token), null);
  assert.deepEqual(auth.getStatus(), { pairings: [], sessions: [] });
});

test("rejected credentials preserve live records while reclaiming expired state", () => {
  let now = 1000;
  const auth = new DeviceAuth({
    now: () => now,
    randomBytes: (size) => Buffer.alloc(size, now === 1000 ? 1 : 2),
    pairingTtlMs: 10,
    sessionTtlMs: 100,
  });
  const expired = auth.createPairing("expired");
  now = 1001;
  const live = auth.createPairing("live");
  const before = auth.getStatus();

  now = 1010;
  assert.equal(auth.exchangePairing("malformed"), null);
  assert.deepEqual(auth.getStatus(), {
    pairings: before.pairings.filter((record) => record.deviceId === "live"),
    sessions: [],
  });
  assert.equal(auth.exchangePairing(expired.credential), null);
  assert.equal(auth.exchangePairing(live.credential).deviceId, "live");
});

test("device revocation immediately kills all sessions and pending pairing, not other devices", () => {
  const { auth } = harness();
  const first = auth.exchangePairing(auth.createPairing("phone").credential);
  const second = auth.exchangePairing(auth.createPairing("phone").credential);
  const pending = auth.createPairing("phone");
  const other = auth.exchangePairing(auth.createPairing("laptop").credential);
  assert.equal(auth.revokeDevice("phone"), true);
  assert.equal(auth.authenticate(first.token), null);
  assert.equal(auth.authenticate(second.token), null);
  assert.equal(auth.exchangePairing(pending.credential), null);
  assert.equal(auth.authenticate(other.token).deviceId, "laptop");
  assert.equal(auth.revokeDevice("phone"), false);
  assert.equal(auth.revokeSession(other.sessionId), true);
  assert.equal(auth.authenticate(other.token), null);
  assert.equal(auth.revokeSession(other.sessionId), false);
});

test("retained state is capped without eviction and expired capacity is reclaimed", () => {
  const { auth, advance } = harness({ maxRecords: 2 });
  const pairing = auth.createPairing("phone");
  auth.createPairing("laptop");
  const before = auth.getStatus();
  assert.throws(() => auth.createPairing("third"), /Authentication capacity reached/);
  assert.deepEqual(auth.getStatus(), before);
  const session = auth.exchangePairing(pairing.credential);
  assert.ok(auth.authenticate(session.token));
  advance(100);
  auth.createPairing("third");
  assert.equal(auth.getStatus().pairings.length + auth.getStatus().sessions.length, 2);
  advance(500);
  auth.createPairing("fourth");
  assert.equal(auth.getStatus().pairings.length, 1);
  assert.equal(auth.getStatus().sessions.length, 0);
});

test("invalid ids, configuration, and random collisions fail closed", () => {
  const { auth } = harness();
  for (const id of ["", "a b", "x\nsecret", "x".repeat(65)]) {
    assert.throws(() => auth.createPairing(id), /Invalid device id/);
  }
  assert.deepEqual(auth.getStatus(), { pairings: [], sessions: [] });
  for (const option of ["maxRecords", "pairingTtlMs", "sessionTtlMs", "maxListeners"]) {
    assert.throws(() => harness({ [option]: 0 }), /Invalid authentication options/);
  }
  const collision = new DeviceAuth({ randomBytes: (size) => Buffer.alloc(size, 1) });
  collision.createPairing("one");
  const before = collision.getStatus();
  assert.throws(() => collision.createPairing("two"), /Random credential collision/);
  assert.deepEqual(collision.getStatus(), before);
});

test("invalidation subscriptions are synchronous, isolated, secret-free and removable", () => {
  const { auth } = harness();
  const pairing = auth.createPairing("phone");
  const first = auth.exchangePairing(pairing.credential);
  const second = auth.exchangePairing(auth.createPairing("phone").credential);
  const other = auth.exchangePairing(auth.createPairing("other").credential);
  const events = [];
  const stopBad = auth.subscribeInvalidation(() => { throw Error("listener failed"); });
  const stop = auth.subscribeInvalidation(event => events.push(event));
  assert.equal(auth.revokeSession(first.sessionId), true);
  assert.deepEqual(events, [{ sessionId: first.sessionId }]);
  assert.ok(auth.authenticate(other.token));
  assert.equal(auth.revokeDevice("phone"), true);
  assert.deepEqual(events, [{ sessionId: first.sessionId }, { sessionId: second.sessionId }]);
  for (const secret of [pairing.credential, first.token, second.token, other.token])
    assert.equal(JSON.stringify(events).includes(secret), false);
  stop(); stop(); stopBad();
  auth.revokeSession(other.sessionId);
  assert.equal(events.length, 2);
});

test("invalidation listeners are bounded and housekeeping still expires records", () => {
  const { auth, advance } = harness({ maxListeners: 1 });
  const stop = auth.subscribeInvalidation(() => {});
  assert.throws(() => auth.subscribeInvalidation(() => {}), /Authentication listener capacity reached/);
  stop();
  const events = [];
  auth.subscribeInvalidation(event => events.push(event));
  const issued = auth.exchangePairing(auth.createPairing("phone").credential);
  advance(500);
  assert.equal(auth.authenticate(issued.token), null);
  assert.deepEqual(auth.getStatus(), { pairings: [], sessions: [] });
  assert.throws(() => auth.subscribeInvalidation(null), /Invalid authentication listener/);
});

test("issuance failures consume pairing and cancellation only removes its own credential", () => {
  let calls = 0;
  const auth = new DeviceAuth({ randomBytes: (size) => {
    calls += 1;
    if (calls === 4) throw new Error("Random source unavailable");
    return Buffer.alloc(size, calls);
  } });
  const pairing = auth.createPairing("phone");
  const other = auth.createPairing("phone");
  assert.throws(() => auth.exchangePairing(pairing.credential), /Random source unavailable/);
  assert.equal(auth.exchangePairing(pairing.credential), null);
  assert.equal(auth.getStatus().sessions.length, 0);
  assert.equal(auth.getStatus().pairings.length, 1);
  assert.equal(auth.revokePairing(other.credential), true);
  assert.equal(auth.revokePairing(other.credential), false);
  assert.deepEqual(auth.getStatus(), { pairings: [], sessions: [] });
});
