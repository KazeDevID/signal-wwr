import { ProtocolAddress, SessionBuilder, SessionCipher, SessionRecord } from "libsignal";
import { IdentityLockManager } from "./lock-manager.js";
import { createResilientKeyStore } from "./key-store.js";
import { SessionIntegrityGuard } from "./session-guard.js";
import { DecryptStabilizer } from "./stabilizer.js";

function parseJid(jid) {
  const str = String(jid || "");
  if (!str.includes("@")) {
    return { user: str, device: 0, server: "s.whatsapp.net", isLid: false, isPn: true };
  }
  const [userPart, server] = str.split("@", 2);
  const [user, devStr] = userPart.split(":", 2);
  const device = devStr ? Number.parseInt(devStr, 10) || 0 : 0;
  const isLid = server === "lid" || server === "hosted.lid";
  const isPn = server === "s.whatsapp.net" || server === "hosted" || server === "c.us";
  return { user, device, server, isLid, isPn };
}

function toSignalAddress(jid) {
  const { user, device, server } = parseJid(jid);
  if (!user) throw new Error(`Invalid JID for Signal ProtocolAddress: ${jid}`);
  let signalUser = user;
  if (server === "lid") signalUser = `${user}_1`;
  else if (server === "hosted") signalUser = `${user}_2`;
  else if (server === "hosted.lid") signalUser = `${user}_3`;
  return new ProtocolAddress(signalUser, device);
}

/**
 * Built-in standalone libsignal repository used when no external Baileys
 * repository factory is supplied.
 */
function createStandaloneRepository(auth, logger) {
  const { creds, keys } = auth;
  const localMappings = new Map();

  const storage = {
    async loadSession(id) {
      const { [id]: raw } = await keys.get("session", [id]);
      if (!raw) return null;
      try {
        const parsed = typeof raw === "string" ? JSON.parse(raw) : raw;
        return SessionRecord.deserialize(parsed);
      } catch {
        return null;
      }
    },
    async storeSession(id, session) {
      await keys.set({ session: { [id]: session.serialize() } });
    },
    isTrustedIdentity: () => true,
    async loadIdentityKey(id) {
      const { [id]: key } = await keys.get("identity-key", [id]);
      return key || undefined;
    },
    async saveIdentity(id, identityKey) {
      const { [id]: existing } = await keys.get("identity-key", [id]);
      const changed = existing && (existing.length !== identityKey.length || existing.some((b, i) => b !== identityKey[i]));
      if (changed) {
        await keys.set({ session: { [id]: null }, "identity-key": { [id]: identityKey } });
        return true;
      }
      if (!existing) {
        await keys.set({ "identity-key": { [id]: identityKey } });
        return true;
      }
      return false;
    },
    async loadPreKey(id) {
      const { [String(id)]: key } = await keys.get("pre-key", [String(id)]);
      if (!key) return undefined;
      return { privKey: Buffer.from(key.private), pubKey: Buffer.from(key.public) };
    },
    removePreKey: (id) => keys.set({ "pre-key": { [String(id)]: null } }),
    loadSignedPreKey: () => ({
      privKey: Buffer.from(creds.signedPreKey.keyPair.private),
      pubKey: Buffer.from(creds.signedPreKey.keyPair.public)
    }),
    getOurRegistrationId: () => creds.registrationId,
    getOurIdentity: () => ({
      privKey: Buffer.from(creds.signedIdentityKey.private),
      pubKey: Buffer.from(creds.signedIdentityKey.public)
    })
  };

  const lidMapping = {
    async storeLIDPNMappings(pairs) {
      for (const p of pairs || []) {
        if (p?.pn && p?.lid) {
          localMappings.set(p.pn, p.lid);
          localMappings.set(p.lid, p.pn);
        }
      }
    },
    async getLIDForPN(pn) {
      return localMappings.get(pn) || null;
    },
    async getLIDsForPNs(pns) {
      return (pns || []).map((pn) => (localMappings.has(pn) ? { pn, lid: localMappings.get(pn) } : null)).filter(Boolean);
    },
    async getPNForLID(lid) {
      return localMappings.get(lid) || null;
    },
    async getPNsForLIDs(lids) {
      return (lids || []).map((lid) => (localMappings.has(lid) ? { lid, pn: localMappings.get(lid) } : null)).filter(Boolean);
    },
    close() {
      localMappings.clear();
    }
  };

  return {
    lidMapping,
    jidToSignalProtocolAddress: (jid) => toSignalAddress(jid).toString(),
    async decryptMessage({ jid, type, ciphertext }) {
      const addr = toSignalAddress(jid);
      const cipher = new SessionCipher(storage, addr);
      if (type === "pkmsg") return cipher.decryptPreKeyWhisperMessage(ciphertext);
      return cipher.decryptWhisperMessage(ciphertext);
    },
    async encryptMessage({ jid, data }) {
      const addr = toSignalAddress(jid);
      const cipher = new SessionCipher(storage, addr);
      const { type: sigType, body } = await cipher.encrypt(data);
      return { type: sigType === 3 ? "pkmsg" : "msg", ciphertext: Buffer.from(body, "binary") };
    },
    async injectE2ESession({ jid, session }) {
      const builder = new SessionBuilder(storage, toSignalAddress(jid));
      await builder.initOutgoing(session);
    },
    async validateSession(jid) {
      try {
        const session = await storage.loadSession(toSignalAddress(jid).toString());
        if (!session) return { exists: false, reason: "no session" };
        if (!session.haveOpenSession()) return { exists: false, reason: "no open session" };
        return { exists: true };
      } catch {
        return { exists: false, reason: "validation error" };
      }
    },
    async deleteSession(jids) {
      const updates = {};
      for (const jid of jids || []) {
        updates[toSignalAddress(jid).toString()] = null;
      }
      if (Object.keys(updates).length > 0) {
        await keys.set({ session: updates });
      }
    },
    async getSessionInfo(jid) {
      const session = await storage.loadSession(toSignalAddress(jid).toString());
      const open = session?.getOpenSession?.();
      if (!open?.indexInfo?.baseKey || typeof open.registrationId !== "number") return null;
      return { baseKey: new Uint8Array(open.indexInfo.baseKey), registrationId: open.registrationId };
    },
    async migrateSession() {
      return { migrated: 0, skipped: 0, total: 0 };
    },
    decryptGroupMessage() {
      throw new Error("Group sender-key requires Baileys GroupCipher integration");
    },
    async processSenderKeyDistributionMessage() {
      throw new Error("Group sender-key requires Baileys GroupSessionBuilder integration");
    },
    async encryptGroupMessage() {
      throw new Error("Group sender-key requires Baileys GroupCipher integration");
    },
    async getSenderKeyDistributionMessage() {
      throw new Error("Group sender-key requires Baileys GroupSessionBuilder integration");
    },
    async hasSenderKey() {
      return false;
    },
    close() {
      lidMapping.close();
      logger?.debug?.("[signal-wwr] standalone repository closed");
    }
  };
}

/**
 * Creates a stabilized SignalRepository factory compatible with Baileys / baileys-rec
 * `makeWASocket({ makeSignalRepository })` as well as standalone usage.
 */
export function makeSignalWWRRepository(options = {}) {
  const {
    baseMakeSignalRepository = null,
    baseRepository = null,
    autoRepairThreshold = 2,
    failureWindowMs = 120_000,
    maxPreviousStates = 15,
    maxCacheEntries = 5000,
    ttlMs = 5 * 60 * 1000,
    enableKeyStoreGuard = true,
    onSessionRepair = null
  } = options;

  return function signalWWRFactory(auth, logger, pnToLIDFunc) {
    const guard = new SessionIntegrityGuard({ maxPreviousStates });
    const lockManager = new IdentityLockManager();
    const stabilizer = new DecryptStabilizer({ autoRepairThreshold, failureWindowMs });

    const resilientKeys = enableKeyStoreGuard
      ? createResilientKeyStore(auth.keys, { logger, guard, maxCacheEntries, ttlMs, maxPreviousStates })
      : auth.keys;

    const guardedAuth = { ...auth, keys: resilientKeys };

    const baseRepo = baseRepository
      ? baseRepository
      : typeof baseMakeSignalRepository === "function"
        ? baseMakeSignalRepository(guardedAuth, logger, pnToLIDFunc)
        : createStandaloneRepository(guardedAuth, logger);

    const resolveAlternateJid = async (jid) => {
      try {
        const parsed = parseJid(jid);
        if (parsed.isLid && typeof baseRepo.lidMapping?.getPNForLID === "function") {
          const pn = await baseRepo.lidMapping.getPNForLID(jid);
          if (pn) {
            lockManager.registerAlias(pn, jid);
            return pn;
          }
        } else if (parsed.isPn && typeof baseRepo.lidMapping?.getLIDForPN === "function") {
          const lid = await baseRepo.lidMapping.getLIDForPN(jid);
          if (lid) {
            lockManager.registerAlias(jid, lid);
            return lid;
          }
        }
      } catch {
        // Ignore lookup error
      }
      return null;
    };

    const rawLidMapping = baseRepo.lidMapping;
    const wrappedLidMapping = rawLidMapping
      ? {
          storeLIDPNMappings: async (pairs) => {
            for (const pair of pairs || []) {
              if (pair?.pn && pair?.lid) {
                lockManager.registerAlias(pair.pn, pair.lid);
              }
            }
            return rawLidMapping.storeLIDPNMappings(pairs);
          },
          getLIDForPN: async (pn) => {
            const lid = await rawLidMapping.getLIDForPN(pn);
            if (lid) lockManager.registerAlias(pn, lid);
            return lid;
          },
          getLIDsForPNs: async (pns) => {
            const pairs = await rawLidMapping.getLIDsForPNs(pns);
            for (const pair of pairs || []) {
              if (pair?.pn && pair?.lid) lockManager.registerAlias(pair.pn, pair.lid);
            }
            return pairs;
          },
          getPNForLID: async (lid) => {
            const pn = await rawLidMapping.getPNForLID(lid);
            if (pn) lockManager.registerAlias(pn, lid);
            return pn;
          },
          getPNsForLIDs: async (lids) => {
            const pairs = await rawLidMapping.getPNsForLIDs(lids);
            for (const pair of pairs || []) {
              if (pair?.pn && pair?.lid) lockManager.registerAlias(pair.pn, pair.lid);
            }
            return pairs;
          },
          close: () => rawLidMapping.close?.()
        }
      : undefined;

    const repo = {
      lidMapping: wrappedLidMapping,

      jidToSignalProtocolAddress(jid) {
        return baseRepo.jidToSignalProtocolAddress(jid);
      },

      async decryptMessage({ jid, type, ciphertext }) {
        const altJid = await resolveAlternateJid(jid);
        const lockKey = altJid && parseJid(jid).isLid ? altJid : jid;

        return lockManager.runLocked(lockKey, async () => {
          try {
            const plain = await baseRepo.decryptMessage({ jid, type, ciphertext });
            stabilizer.recordDecryptSuccess(jid);
            return plain;
          } catch (err) {
            if (altJid) {
              try {
                const altValid = await baseRepo.validateSession(altJid);
                if (altValid?.exists) {
                  const plainAlt = await baseRepo.decryptMessage({ jid: altJid, type, ciphertext });
                  stabilizer.recordDecryptSuccess(jid);
                  return plainAlt;
                }
              } catch {
                // Fall through to failure diagnostics
              }
            }

            const diag = stabilizer.recordDecryptFailure(jid, err);
            if (diag.shouldRepair) {
              const targets = [jid, altJid].filter(Boolean);
              try {
                await baseRepo.deleteSession(targets);
                stabilizer.markSessionRepaired(jid);
                logger?.warn?.(
                  { jid, category: diag.category, failureCount: diag.count },
                  "[signal-wwr] Auto-repaired broken Signal session"
                );
                onSessionRepair?.({
                  jid,
                  category: diag.category,
                  failureCount: diag.count,
                  error: err?.message || String(err)
                });
              } catch (repairErr) {
                logger?.error?.({ jid, err: repairErr }, "[signal-wwr] Failed auto-repairing session");
              }
            }
            throw err;
          }
        });
      },

      async encryptMessage({ jid, data }) {
        const altJid = await resolveAlternateJid(jid);
        const lockKey = altJid && parseJid(jid).isLid ? altJid : jid;

        return lockManager.runLocked(lockKey, async () => {
          try {
            const encrypted = await baseRepo.encryptMessage({ jid, data });
            stabilizer.recordEncryptSuccess();
            return encrypted;
          } catch (err) {
            const category = stabilizer.classifyError(err);
            if (altJid && (category === "no_session" || category === "session_error")) {
              try {
                const altValid = await baseRepo.validateSession(altJid);
                if (altValid?.exists) {
                  if (parseJid(altJid).isPn && parseJid(jid).isLid) {
                    await baseRepo.migrateSession(altJid, jid);
                    stabilizer.markSessionMigrated(1);
                    const retried = await baseRepo.encryptMessage({ jid, data });
                    stabilizer.recordEncryptSuccess();
                    return retried;
                  }
                  const retriedAlt = await baseRepo.encryptMessage({ jid: altJid, data });
                  stabilizer.recordEncryptSuccess();
                  return retriedAlt;
                }
              } catch {
                // Fall through to error
              }
            }
            stabilizer.recordEncryptFailure();
            throw err;
          }
        });
      },

      async decryptGroupMessage({ group, authorJid, msg }) {
        const groupKey = `${group}:${authorJid}`;
        return lockManager.runLocked(`group:${groupKey}`, async () => {
          try {
            const plain = await baseRepo.decryptGroupMessage({ group, authorJid, msg });
            stabilizer.recordGroupDecryptSuccess(groupKey);
            return plain;
          } catch (err) {
            const diag = stabilizer.recordGroupDecryptFailure(groupKey, err);
            if (diag.shouldRepair && typeof auth.keys?.set === "function") {
              try {
                const addr = baseRepo.jidToSignalProtocolAddress(authorJid);
                const senderKeyId = `${group}::${addr}`;
                await resilientKeys.set({ "sender-key": { [senderKeyId]: null } });
                stabilizer.markSenderKeyRepaired(groupKey);
                onSessionRepair?.({
                  jid: group,
                  authorJid,
                  isGroup: true,
                  category: diag.category,
                  failureCount: diag.count,
                  error: err?.message || String(err)
                });
              } catch {
                // Ignore cleanup failure
              }
            }
            throw err;
          }
        });
      },

      async processSenderKeyDistributionMessage({ item, authorJid }) {
        const groupId = item?.groupId || "unknown";
        return lockManager.runLocked(`group:${groupId}:${authorJid}`, async () => {
          return baseRepo.processSenderKeyDistributionMessage({ item, authorJid });
        });
      },

      async encryptGroupMessage({ group, meId, data }) {
        return lockManager.runLocked(`group:${group}`, async () => {
          try {
            const res = await baseRepo.encryptGroupMessage({ group, meId, data });
            stabilizer.recordGroupEncryptSuccess();
            return res;
          } catch (err) {
            stabilizer.recordGroupEncryptFailure();
            throw err;
          }
        });
      },

      async getSenderKeyDistributionMessage({ group, meId }) {
        return lockManager.runLocked(`group:${group}`, () =>
          baseRepo.getSenderKeyDistributionMessage({ group, meId })
        );
      },

      async hasSenderKey({ group, meId }) {
        return baseRepo.hasSenderKey({ group, meId });
      },

      async getSessionInfo(jid) {
        return baseRepo.getSessionInfo(jid);
      },

      async injectE2ESession({ jid, session }) {
        const altJid = await resolveAlternateJid(jid);
        const lockKey = altJid && parseJid(jid).isLid ? altJid : jid;
        return lockManager.runLocked(lockKey, () =>
          baseRepo.injectE2ESession({ jid, session })
        );
      },

      async validateSession(jid) {
        const direct = await baseRepo.validateSession(jid);
        if (direct?.exists) return direct;
        const altJid = await resolveAlternateJid(jid);
        if (altJid) {
          const altRes = await baseRepo.validateSession(altJid);
          if (altRes?.exists) return { exists: true, viaAlias: altJid };
        }
        return direct;
      },

      async deleteSession(jids) {
        const list = Array.isArray(jids) ? jids : [jids];
        const expanded = new Set(list.filter(Boolean));
        for (const jid of list) {
          const alt = await resolveAlternateJid(jid);
          if (alt) expanded.add(alt);
        }
        return baseRepo.deleteSession(Array.from(expanded));
      },

      async migrateSession(fromJid, toJid) {
        if (fromJid && toJid) {
          lockManager.registerAlias(fromJid, toJid);
        }
        return lockManager.runLocked(fromJid || toJid, async () => {
          const res = await baseRepo.migrateSession(fromJid, toJid);
          if (res?.migrated > 0) {
            stabilizer.markSessionMigrated(res.migrated);
          }
          return res;
        });
      },

      async repairSession(jid) {
        const altJid = await resolveAlternateJid(jid);
        const targets = [jid, altJid].filter(Boolean);
        return lockManager.runLocked(altJid && parseJid(jid).isLid ? altJid : jid, async () => {
          await baseRepo.deleteSession(targets);
          stabilizer.markSessionRepaired(jid);
          return { repaired: true, clearedJids: targets };
        });
      },

      getStats() {
        return {
          stabilizer: stabilizer.getStats(),
          locks: lockManager.getStats(),
          keyStore: typeof resilientKeys.getStats === "function" ? resilientKeys.getStats() : null
        };
      },

      getHealth() {
        const stats = this.getStats();
        return {
          healthy: true,
          engine: "signal-wwr",
          ...stats
        };
      },

      close() {
        lockManager.clear();
        baseRepo.close?.();
      }
    };

    return repo;
  };
}

export const createSignalRepository = makeSignalWWRRepository;
