import { createHmac, randomBytes } from "node:crypto";

// Process-local only: private maps contain keyed digests, never issued credentials.
export class DeviceAuth {
  #pairings = new Map();
  #sessions = new Map();
  #key;
  #random;
  #now;
  #pairingTtl;
  #sessionTtl;
  #limit;
  #listeners = new Set();
  #listenerLimit;

  constructor(options = {}) {
    const { now = Date.now, randomBytes: random = randomBytes,
      pairingTtlMs = 300_000, sessionTtlMs = 28_800_000, maxRecords = 1000, maxListeners = 1000 } = options;
    if (typeof now !== "function" || typeof random !== "function" ||
        ![pairingTtlMs, sessionTtlMs, maxRecords, maxListeners].every((n) => Number.isSafeInteger(n) && n > 0)) {
      throw new Error("Invalid authentication options");
    }
    this.#now = now;
    this.#random = random;
    this.#pairingTtl = pairingTtlMs;
    this.#sessionTtl = sessionTtlMs;
    this.#limit = maxRecords;
    this.#listenerLimit = maxListeners;
    this.#key = this.#bytes();
  }

  #bytes() {
    const bytes = this.#random(32);
    if (!Buffer.isBuffer(bytes) || bytes.length !== 32) throw new Error("Invalid random source");
    return Buffer.from(bytes);
  }

  #digest(kind, credential) {
    if (typeof credential !== "string" || !/^[A-Za-z0-9_-]{43}$/.test(credential)) return null;
    return createHmac("sha256", this.#key).update(`${kind}:${credential}`).digest("hex");
  }

  #clean() {
    const now = this.#now();
    if (!Number.isSafeInteger(now) || now < 0) throw new Error("Invalid authentication clock");
    for (const records of [this.#pairings, this.#sessions]) {
      for (const [key, record] of records) if (record.expiresAt <= now) records.delete(key);
    }
    return now;
  }

  #expires(now, ttl) {
    const expiresAt = now + ttl;
    if (!Number.isSafeInteger(expiresAt)) throw new Error("Invalid authentication clock");
    return expiresAt;
  }

  createPairing(deviceId) {
    const now = this.#clean();
    if (typeof deviceId !== "string" || !/^[A-Za-z0-9_-]{1,64}$/.test(deviceId)) {
      throw new Error("Invalid device id");
    }
    if (this.#pairings.size + this.#sessions.size >= this.#limit) {
      throw new Error("Authentication capacity reached");
    }
    const credential = this.#bytes().toString("base64url");
    const digest = this.#digest("pairing", credential);
    if (this.#pairings.has(digest)) throw new Error("Random credential collision");
    const record = { deviceId, expiresAt: this.#expires(now, this.#pairingTtl) };
    this.#pairings.set(digest, record);
    return { ...record, credential };
  }

  exchangePairing(credential) {
    const now = this.#clean();
    const digest = this.#digest("pairing", credential);
    const pairing = this.#pairings.get(digest);
    if (!pairing) return null;
    // Consume before issuance; even a random-source failure cannot replay this pairing.
    this.#pairings.delete(digest);
    const token = this.#bytes().toString("base64url");
    const sessionDigest = this.#digest("session", token);
    if (this.#sessions.has(sessionDigest)) throw new Error("Random credential collision");
    // A separate domain makes the public session id useless as a bearer credential.
    const sessionId = this.#digest("session-id", token);
    const record = { deviceId: pairing.deviceId, sessionId, expiresAt: this.#expires(now, this.#sessionTtl) };
    this.#sessions.set(sessionDigest, record);
    return { ...record, token };
  }

  authenticate(token) {
    this.#clean();
    // Keyed digest lookup is the bearer comparison; plaintext is never retained.
    const record = this.#sessions.get(this.#digest("session", token));
    return record ? { ...record } : null;
  }

  revokePairing(credential) {
    this.#clean();
    return this.#pairings.delete(this.#digest("pairing", credential));
  }

  // Narrow, process-local invalidation only; listeners never receive credentials.
  subscribeInvalidation(listener) {
    this.#clean();
    if (typeof listener !== "function") throw new Error("Invalid authentication listener");
    if (this.#listeners.size >= this.#listenerLimit) throw new Error("Authentication listener capacity reached");
    // A registration owns its unsubscribe even if the same callback is registered twice.
    const entry = { listener };
    this.#listeners.add(entry);
    return () => { this.#listeners.delete(entry); };
  }

  #invalidate(record) {
    const event = Object.freeze({ sessionId: record.sessionId });
    for (const entry of [...this.#listeners]) {
      try { entry.listener(event); } catch { /* One observer cannot prevent revocation. */ }
    }
  }

  revokeSession(sessionId) {
    this.#clean();
    for (const [digest, record] of this.#sessions) {
      if (record.sessionId === sessionId) {
        this.#sessions.delete(digest);
        this.#invalidate(record);
        return true;
      }
    }
    return false;
  }

  revokeDevice(deviceId) {
    this.#clean();
    let revoked = false;
    for (const records of [this.#pairings, this.#sessions]) {
      for (const [digest, record] of records) {
        if (record.deviceId === deviceId) {
          records.delete(digest); revoked = true;
          if (records === this.#sessions) this.#invalidate(record);
        }
      }
    }
    return revoked;
  }

  getStatus() {
    this.#clean();
    return {
      pairings: [...this.#pairings.values()].map((record) => ({ ...record })),
      sessions: [...this.#sessions.values()].map((record) => ({ ...record })),
    };
  }
}
