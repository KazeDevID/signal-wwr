/**
 * Classifies libsignal / WhatsApp E2EE decryption & encryption errors and
 * drives automatic session healing when consecutive recoverable failures occur.
 */
export class DecryptStabilizer {
  constructor(options = {}) {
    this.autoRepairThreshold = options.autoRepairThreshold ?? 2;
    this.failureWindowMs = options.failureWindowMs ?? 120_000;
    this._failures = new Map();
    this._stats = {
      decryptSuccess: 0,
      decryptFailure: 0,
      encryptSuccess: 0,
      encryptFailure: 0,
      groupDecryptSuccess: 0,
      groupDecryptFailure: 0,
      groupEncryptSuccess: 0,
      groupEncryptFailure: 0,
      sessionsRepaired: 0,
      senderKeysRepaired: 0,
      sessionsMigrated: 0
    };
  }

  classifyError(error) {
    const msg = String(error?.message || error || "").toLowerCase();
    const name = String(error?.name || "").toLowerCase();

    if (msg.includes("bad mac")) return "bad_mac";
    if (msg.includes("messagecountererror") || name.includes("messagecounter") || msg.includes("counter")) {
      return "counter_desync";
    }
    if (msg.includes("no matching sessions") || msg.includes("no open session") || msg.includes("no session")) {
      return "no_session";
    }
    if (msg.includes("invalid prekey") || msg.includes("prekey")) return "invalid_prekey";
    if (msg.includes("untrusted") || msg.includes("identity")) return "identity_mismatch";
    if (msg.includes("sender key") || msg.includes("senderkey")) return "sender_key_missing";
    if (name.includes("sessionerror") || msg.includes("session")) return "session_error";
    return "unknown";
  }

  isRecoverableCategory(category) {
    return (
      category === "bad_mac" ||
      category === "counter_desync" ||
      category === "no_session" ||
      category === "session_error" ||
      category === "identity_mismatch"
    );
  }

  recordEncryptSuccess() {
    this._stats.encryptSuccess += 1;
  }

  recordEncryptFailure() {
    this._stats.encryptFailure += 1;
  }

  recordGroupEncryptSuccess() {
    this._stats.groupEncryptSuccess += 1;
  }

  recordGroupEncryptFailure() {
    this._stats.groupEncryptFailure += 1;
  }

  recordGroupDecryptSuccess(key) {
    this._stats.groupDecryptSuccess += 1;
    if (key) this._failures.delete(`group:${key}`);
  }

  recordGroupDecryptFailure(key, error) {
    this._stats.groupDecryptFailure += 1;
    const category = this.classifyError(error);
    const trackingKey = `group:${key}`;
    const count = this._bumpFailure(trackingKey, category);
    return {
      category,
      count,
      shouldRepair: count >= this.autoRepairThreshold && (category === "bad_mac" || category === "sender_key_missing" || category === "unknown")
    };
  }

  recordDecryptSuccess(jid) {
    this._stats.decryptSuccess += 1;
    if (jid) this._failures.delete(String(jid));
  }

  recordDecryptFailure(jid, error) {
    this._stats.decryptFailure += 1;
    const category = this.classifyError(error);
    const count = this._bumpFailure(String(jid), category);
    const immediateRepair = category === "bad_mac" || category === "identity_mismatch";
    const shouldRepair =
      this.isRecoverableCategory(category) &&
      (immediateRepair || count >= this.autoRepairThreshold);

    return { category, count, shouldRepair };
  }

  markSessionRepaired(jid) {
    this._stats.sessionsRepaired += 1;
    if (jid) this._failures.delete(String(jid));
  }

  markSenderKeyRepaired(key) {
    this._stats.senderKeysRepaired += 1;
    if (key) this._failures.delete(`group:${key}`);
  }

  markSessionMigrated(count = 1) {
    this._stats.sessionsMigrated += count;
  }

  _bumpFailure(key, category) {
    const now = Date.now();
    const existing = this._failures.get(key);
    if (!existing || now - existing.lastAt > this.failureWindowMs) {
      this._failures.set(key, { count: 1, lastAt: now, category });
      return 1;
    }
    existing.count += 1;
    existing.lastAt = now;
    existing.category = category;
    return existing.count;
  }

  getStats() {
    return {
      ...this._stats,
      trackedFailures: this._failures.size
    };
  }
}
