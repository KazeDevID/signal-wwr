import { Mutex } from "async-mutex";

/**
 * Per-identity canonical mutex manager.
 * Ensures concurrent Signal operations across PN and LID aliases for the
 * same contact/device serialize through one mutex to prevent Bad MAC and
 * ratchet counter races.
 */
export class IdentityLockManager {
  constructor() {
    this._locks = new Map();
    this._aliases = new Map();
    this._stats = {
      acquired: 0,
      released: 0,
      aliasHits: 0
    };
  }

  normalizeKey(rawKey) {
    if (!rawKey) return "global";
    const str = String(rawKey).trim();
    if (!str) return "global";
    if (str.includes("@")) {
      const [userPart, domain] = str.split("@", 2);
      const [user, device] = userPart.split(":", 2);
      const dev = device && device !== "0" ? `:${device}` : "";
      const normDomain = domain === "c.us" ? "s.whatsapp.net" : domain;
      return `${user}${dev}@${normDomain}`;
    }
    return str;
  }

  registerAlias(primaryKey, aliasKey) {
    const a = this.normalizeKey(primaryKey);
    const b = this.normalizeKey(aliasKey);
    if (!a || !b || a === b) return;
    const canonical = this._resolveRoot(a);
    this._aliases.set(b, canonical);
    if (this._aliases.size > 10000) {
      const oldest = this._aliases.keys().next().value;
      if (oldest) this._aliases.delete(oldest);
    }
  }

  resolveCanonical(key) {
    const norm = this.normalizeKey(key);
    const root = this._resolveRoot(norm);
    if (root !== norm) this._stats.aliasHits += 1;
    return root;
  }

  _resolveRoot(key) {
    let curr = key;
    const seen = new Set();
    while (this._aliases.has(curr) && !seen.has(curr)) {
      seen.add(curr);
      curr = this._aliases.get(curr);
    }
    return curr;
  }

  async runLocked(key, fn) {
    const canonical = this.resolveCanonical(key);
    let entry = this._locks.get(canonical);
    if (!entry) {
      entry = { mutex: new Mutex(), refs: 0 };
      this._locks.set(canonical, entry);
    }
    entry.refs += 1;
    this._stats.acquired += 1;
    try {
      return await entry.mutex.runExclusive(fn);
    } finally {
      entry.refs -= 1;
      this._stats.released += 1;
      if (entry.refs <= 0) {
        this._locks.delete(canonical);
      }
    }
  }

  get activeCount() {
    return this._locks.size;
  }

  getStats() {
    return {
      ...this._stats,
      activeLocks: this._locks.size,
      registeredAliases: this._aliases.size
    };
  }

  clear() {
    this._aliases.clear();
  }
}
