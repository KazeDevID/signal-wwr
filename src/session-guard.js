import { SessionRecord } from "libsignal";

/**
 * Validates, sanitizes, and prunes Signal SessionRecord and SenderKeyRecord
 * payloads to prevent auth-store corruption and bloated session JSON files.
 */
export class SessionIntegrityGuard {
  constructor(options = {}) {
    this.maxPreviousStates = options.maxPreviousStates ?? 15;
    this.stats = {
      sessionsValidated: 0,
      corruptedSessionsBlocked: 0,
      previousStatesPruned: 0,
      corruptedSenderKeysBlocked: 0
    };
  }

  isValidSessionPayload(payload) {
    if (!payload) return false;
    this.stats.sessionsValidated += 1;
    try {
      const normalized = this._coerceSessionInput(payload);
      if (!normalized) {
        this.stats.corruptedSessionsBlocked += 1;
        return false;
      }
      const record = SessionRecord.deserialize(normalized);
      if (!record || typeof record.haveOpenSession !== "function") {
        this.stats.corruptedSessionsBlocked += 1;
        return false;
      }
      return true;
    } catch {
      this.stats.corruptedSessionsBlocked += 1;
      return false;
    }
  }

  safeDeserializeSession(payload) {
    if (!payload) return null;
    try {
      const normalized = this._coerceSessionInput(payload);
      if (!normalized) return null;
      return SessionRecord.deserialize(normalized);
    } catch {
      this.stats.corruptedSessionsBlocked += 1;
      return null;
    }
  }

  sanitizeSessionForStore(payload) {
    if (payload === null || payload === undefined) return null;
    try {
      const normalized = this._coerceSessionInput(payload);
      if (!normalized) return null;
      const record = SessionRecord.deserialize(normalized);
      if (!record) return null;

      if (record.sessions && typeof record.sessions === "object") {
        const keys = Object.keys(record.sessions);
        if (keys.length > this.maxPreviousStates) {
          const openEntries = [];
          const closedEntries = [];
          for (const k of keys) {
            const s = record.sessions[k];
            if (s?.indexInfo?.closed === -1) {
              openEntries.push([k, s]);
            } else {
              closedEntries.push([k, s]);
            }
          }
          closedEntries.sort((a, b) => (b[1]?.indexInfo?.closed || 0) - (a[1]?.indexInfo?.closed || 0));
          const keepClosedCount = Math.max(0, this.maxPreviousStates - openEntries.length);
          const kept = [...openEntries, ...closedEntries.slice(0, keepClosedCount)];
          const prunedCount = keys.length - kept.length;
          if (prunedCount > 0) {
            record.sessions = Object.fromEntries(kept);
            this.stats.previousStatesPruned += prunedCount;
            return record.serialize();
          }
        }
      }
      return payload;
    } catch {
      this.stats.corruptedSessionsBlocked += 1;
      return null;
    }
  }

  isValidSenderKeyPayload(payload) {
    if (!payload) return false;
    try {
      const raw = Buffer.isBuffer(payload) || payload instanceof Uint8Array
        ? Buffer.from(payload).toString("utf-8")
        : typeof payload === "string"
          ? payload
          : JSON.stringify(payload);
      const parsed = JSON.parse(raw);
      if (!Array.isArray(parsed)) {
        this.stats.corruptedSenderKeysBlocked += 1;
        return false;
      }
      return true;
    } catch {
      this.stats.corruptedSenderKeysBlocked += 1;
      return false;
    }
  }

  _coerceSessionInput(payload) {
    if (Buffer.isBuffer(payload) || payload instanceof Uint8Array) {
      if (payload.length === 0) return null;
      return JSON.parse(Buffer.from(payload).toString("utf-8"));
    }
    if (typeof payload === "string") {
      if (!payload.trim()) return null;
      return JSON.parse(payload);
    }
    if (typeof payload === "object") {
      return payload;
    }
    return null;
  }

  getStats() {
    return { ...this.stats };
  }
}
