import test from "node:test";
import assert from "node:assert/strict";
import {
  IdentityLockManager,
  SessionIntegrityGuard,
  createResilientKeyStore,
  DecryptStabilizer,
  hydrateProtoBuffers,
  serializeProtoBuffers,
  createSignalRepository
} from "../src/index.js";

function makeMemoryKeyStore() {
  const store = new Map();
  return {
    async get(type, ids) {
      const out = {};
      for (const id of ids) {
        const val = store.get(`${type}:${id}`);
        if (val !== undefined) out[id] = val;
      }
      return out;
    },
    async set(data) {
      for (const [type, entries] of Object.entries(data || {})) {
        for (const [id, val] of Object.entries(entries || {})) {
          if (val === null || val === undefined) {
            store.delete(`${type}:${id}`);
          } else {
            store.set(`${type}:${id}`, val);
          }
        }
      }
    },
    async clear() {
      store.clear();
    },
    _raw: store
  };
}

test("IdentityLockManager serializes PN and LID aliases under canonical mutex", async () => {
  const mgr = new IdentityLockManager();
  mgr.registerAlias("6281234567890@s.whatsapp.net", "9988776655@lid");

  assert.equal(
    mgr.resolveCanonical("9988776655:0@lid"),
    "6281234567890@s.whatsapp.net"
  );

  const order = [];
  await Promise.all([
    mgr.runLocked("6281234567890@s.whatsapp.net", async () => {
      order.push("a:start");
      await new Promise((r) => setTimeout(r, 25));
      order.push("a:end");
    }),
    mgr.runLocked("9988776655@lid", async () => {
      order.push("b:start");
      order.push("b:end");
    })
  ]);

  assert.deepEqual(order, ["a:start", "a:end", "b:start", "b:end"]);
  assert.equal(mgr.activeCount, 0);
});

test("createResilientKeyStore filters corrupted sessions and caches valid entries", async () => {
  const raw = makeMemoryKeyStore();
  raw._raw.set("session:bad.0", "{not valid json");
  raw._raw.set("sender-key:grp::123.0", Buffer.from("corrupt-sender-key"));
  raw._raw.set("pre-key:1", { public: [1, 2, 3], private: [4, 5, 6] });

  const resilient = createResilientKeyStore(raw);

  const sessions = await resilient.get("session", ["bad.0"]);
  assert.equal(sessions["bad.0"], undefined);

  const senderKeys = await resilient.get("sender-key", ["grp::123.0"]);
  assert.equal(senderKeys["grp::123.0"], undefined);

  const pre1 = await resilient.get("pre-key", ["1"]);
  assert.deepEqual(pre1["1"], { public: [1, 2, 3], private: [4, 5, 6] });

  const pre2 = await resilient.get("pre-key", ["1"]);
  assert.deepEqual(pre2["1"], { public: [1, 2, 3], private: [4, 5, 6] });

  const stats = resilient.getStats();
  assert.equal(stats.hits, 1);
  assert.equal(stats.corruptedFiltered, 2);
});

test("DecryptStabilizer classifies errors and triggers repair threshold", () => {
  const stabilizer = new DecryptStabilizer({ autoRepairThreshold: 2 });

  const d1 = stabilizer.recordDecryptFailure("628111@s.whatsapp.net", new Error("MessageCounterError"));
  assert.equal(d1.category, "counter_desync");
  assert.equal(d1.shouldRepair, false);

  const d2 = stabilizer.recordDecryptFailure("628111@s.whatsapp.net", new Error("MessageCounterError"));
  assert.equal(d2.shouldRepair, true);

  const d3 = stabilizer.recordDecryptFailure("628222@s.whatsapp.net", new Error("Bad MAC"));
  assert.equal(d3.category, "bad_mac");
  assert.equal(d3.shouldRepair, true);

  stabilizer.recordDecryptSuccess("628111@s.whatsapp.net");
  assert.equal(stabilizer.getStats().decryptSuccess, 1);
});

test("createSignalRepository auto-repairs broken sessions and resolves PN/LID aliases", async () => {
  const deleted = [];
  const repairedEvents = [];
  const mapping = new Map([["628111@s.whatsapp.net", "112233@lid"]]);
  let decryptCalls = 0;

  const mockBaseRepo = {
    lidMapping: {
      storeLIDPNMappings: async (pairs) => {
        for (const p of pairs) mapping.set(p.pn, p.lid);
      },
      getLIDForPN: async (pn) => mapping.get(pn) || null,
      getLIDsForPNs: async () => [],
      getPNForLID: async (lid) => (lid === "112233@lid" ? "628111@s.whatsapp.net" : null),
      getPNsForLIDs: async () => [],
      close: () => {}
    },
    jidToSignalProtocolAddress: (jid) => jid,
    async decryptMessage({ jid }) {
      decryptCalls += 1;
      if (jid === "628111@s.whatsapp.net" || jid === "628999@s.whatsapp.net") {
        throw new Error("Bad MAC");
      }
      if (jid === "112233@lid") {
        return Buffer.from("decrypted-via-lid");
      }
      throw new Error("No matching sessions");
    },
    async encryptMessage({ data }) {
      return { type: "msg", ciphertext: Buffer.from(data) };
    },
    async validateSession(jid) {
      return { exists: jid === "112233@lid" };
    },
    async deleteSession(jids) {
      deleted.push(...jids);
    },
    async migrateSession() {
      return { migrated: 1, skipped: 0, total: 1 };
    },
    close: () => {}
  };

  const factory = createSignalRepository({
    baseRepository: mockBaseRepo,
    onSessionRepair: (ev) => repairedEvents.push(ev)
  });

  const keys = makeMemoryKeyStore();
  const repo = factory({ creds: {}, keys });

  // Should transparently recover via mapped LID session
  const plain = await repo.decryptMessage({
    jid: "628111@s.whatsapp.net",
    type: "msg",
    ciphertext: Buffer.from("abc")
  });
  assert.equal(plain.toString(), "decrypted-via-lid");
  assert.ok(decryptCalls >= 2);

  // Unmapped JID with Bad MAC triggers auto-repair cleanup
  await assert.rejects(
    repo.decryptMessage({
      jid: "628999@s.whatsapp.net",
      type: "msg",
      ciphertext: Buffer.from("xyz")
    }),
    /Bad MAC/
  );
  assert.ok(deleted.includes("628999@s.whatsapp.net"));
  assert.equal(repairedEvents.length, 1);

  const health = repo.getHealth();
  assert.equal(health.healthy, true);
  assert.equal(health.engine, "signal-wwr");
  assert.equal(health.stabilizer.sessionsRepaired, 1);
});

test("proto-bridge hydrates and serializes binary buffers losslessly", () => {
  const original = {
    imageMessage: {
      jpegThumbnail: Buffer.from([1, 2, 3, 4]),
      nested: [{ secret: new Uint8Array([9, 8, 7]) }]
    }
  };

  const serialized = serializeProtoBuffers(original);
  assert.equal(serialized.imageMessage.jpegThumbnail.__type, "Buffer");
  assert.equal(typeof serialized.imageMessage.jpegThumbnail.data, "string");

  const hydrated = hydrateProtoBuffers(serialized);
  assert.ok(Buffer.isBuffer(hydrated.imageMessage.jpegThumbnail));
  assert.deepEqual(Array.from(hydrated.imageMessage.jpegThumbnail), [1, 2, 3, 4]);
  assert.ok(Buffer.isBuffer(hydrated.imageMessage.nested[0].secret));
  assert.deepEqual(Array.from(hydrated.imageMessage.nested[0].secret), [9, 8, 7]);
});

test("SessionIntegrityGuard rejects invalid payloads cleanly", () => {
  const guard = new SessionIntegrityGuard();
  assert.equal(guard.isValidSessionPayload(null), false);
  assert.equal(guard.isValidSessionPayload("{bad"), false);
  assert.equal(guard.isValidSenderKeyPayload("not-an-array"), false);
  assert.equal(guard.isValidSenderKeyPayload(JSON.stringify([{ senderKeyId: 1 }])), true);
});

test("createSignalRepository standalone mode works with libsignal", async () => {
  const factory = createSignalRepository();
  const keys = makeMemoryKeyStore();
  const repo = factory({ creds: { registrationId: 1234 }, keys });

  assert.equal(repo.jidToSignalProtocolAddress("6281234567890@s.whatsapp.net"), "6281234567890.0");
  assert.equal(repo.jidToSignalProtocolAddress("99887766@lid"), "99887766_1.0");
  const status = await repo.validateSession("6281234567890@s.whatsapp.net");
  assert.equal(status.exists, false);
  const repair = await repo.repairSession("6281234567890@s.whatsapp.net");
  assert.equal(repair.repaired, true);
  assert.equal(repo.getHealth().engine, "signal-wwr");
  repo.close();
});
