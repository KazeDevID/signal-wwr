import { Mutex } from "async-mutex";
import { LRUCache } from "lru-cache";
import { SessionIntegrityGuard } from "./session-guard.js";

/**
 * Resilient, bounded-LRU SignalKeyStore wrapper.
 * Prevents concurrent read/write races, filters corrupted session & sender-key
 * records, prunes bloated session history, and exposes cache/store diagnostics.
 */
export function createResilientKeyStore(store, options = {}) {
  if (!store || typeof store.get !== "function" || typeof store.set !== "function") {
    throw new TypeError("createResilientKeyStore requires a SignalKeyStore with get() and set()");
  }

  const logger = options.logger;
  const guard = options.guard || new SessionIntegrityGuard({
    maxPreviousStates: options.maxPreviousStates ?? 15
  });
  const cache = new LRUCache({
    max: options.maxCacheEntries ?? 5000,
    ttl: options.ttlMs ?? 5 * 60 * 1000
  });
  const mutex = new Mutex();

  const stats = {
    hits: 0,
    misses: 0,
    writes: 0,
    deletes: 0,
    corruptedFiltered: 0
  };

  function cacheKey(type, id) {
    return `${type}:${id}`;
  }

  function validateReadValue(type, id, value) {
    if (value === undefined || value === null) return undefined;
    if (type === "session" && !guard.isValidSessionPayload(value)) {
      stats.corruptedFiltered += 1;
      logger?.warn?.({ id }, "[signal-wwr] Filtered corrupted session payload on read");
      return undefined;
    }
    if (type === "sender-key" && !guard.isValidSenderKeyPayload(value)) {
      stats.corruptedFiltered += 1;
      logger?.warn?.({ id }, "[signal-wwr] Filtered corrupted sender-key payload on read");
      return undefined;
    }
    return value;
  }

  function sanitizeWriteValue(type, value) {
    if (value === null || value === undefined) return null;
    if (type === "session") {
      const sanitized = guard.sanitizeSessionForStore(value);
      if (sanitized === null) {
        stats.corruptedFiltered += 1;
        return undefined;
      }
      return sanitized;
    }
    if (type === "sender-key" && !guard.isValidSenderKeyPayload(value)) {
      stats.corruptedFiltered += 1;
      return undefined;
    }
    return value;
  }

  const wrapped = {
    async get(type, ids) {
      return mutex.runExclusive(async () => {
        const result = {};
        const missing = [];

        for (const id of ids) {
          const cached = cache.get(cacheKey(type, id));
          if (cached !== undefined) {
            stats.hits += 1;
            result[id] = cached;
          } else {
            missing.push(id);
          }
        }

        if (missing.length > 0) {
          stats.misses += missing.length;
          const fetched = (await store.get(type, missing)) || {};
          for (const id of missing) {
            const valid = validateReadValue(type, id, fetched[id]);
            if (valid !== undefined) {
              result[id] = valid;
              cache.set(cacheKey(type, id), valid);
            }
          }
        }

        return result;
      });
    },

    async set(data) {
      return mutex.runExclusive(async () => {
        const sanitizedPayload = {};
        let hasChanges = false;

        for (const [type, entries] of Object.entries(data || {})) {
          if (!entries || typeof entries !== "object") continue;
          const bucket = {};

          for (const [id, rawVal] of Object.entries(entries)) {
            if (rawVal === null || rawVal === undefined) {
              cache.delete(cacheKey(type, id));
              bucket[id] = null;
              stats.deletes += 1;
              hasChanges = true;
            } else {
              const sanitized = sanitizeWriteValue(type, rawVal);
              if (sanitized !== undefined) {
                cache.set(cacheKey(type, id), sanitized);
                bucket[id] = sanitized;
                stats.writes += 1;
                hasChanges = true;
              }
            }
          }

          if (Object.keys(bucket).length > 0) {
            sanitizedPayload[type] = bucket;
          }
        }

        if (hasChanges) {
          await store.set(sanitizedPayload);
        }
      });
    },

    async clear() {
      return mutex.runExclusive(async () => {
        cache.clear();
        if (typeof store.clear === "function") {
          await store.clear();
        }
      });
    },

    getStats() {
      return {
        ...stats,
        cacheSize: cache.size,
        guard: guard.getStats()
      };
    }
  };

  if (typeof store.isInTransaction === "function") {
    wrapped.isInTransaction = (...args) => store.isInTransaction(...args);
  }
  if (typeof store.transaction === "function") {
    wrapped.transaction = (...args) => store.transaction(...args);
  }

  return wrapped;
}
