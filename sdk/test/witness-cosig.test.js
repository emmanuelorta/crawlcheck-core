// 1.19.0: the witness job's own-key co-signature. Offline: a test key stands in for the pinned one (opts.witnessKey).
import { test } from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import { newLogStore, verifyWitnessCosig, witnessMessage, WITNESS_KEY } from "../dist/index.js";
import { logCheck } from "../dist/log.js";

const kp = crypto.generateKeyPairSync("ed25519"), kp2 = crypto.generateKeyPairSync("ed25519");
const raw = (k) => k.publicKey.export({ format: "der", type: "spki" }).subarray(-32);
const KEY = { key_id: crypto.createHash("sha256").update(raw(kp)).digest("hex").slice(0, 16), public_key: raw(kp).toString("base64url") };
const SHA = "b".repeat(64), BATCH = 7;
const cosig = (k, batch = BATCH, sha = SHA, time = 1765900000) => ({ v: 1, alg: "Ed25519", key_id: crypto.createHash("sha256").update(raw(k)).digest("hex").slice(0, 16), time, sig: crypto.sign(null, Buffer.from(witnessMessage(batch, sha, time)), k.privateKey).toString("base64url") });

test("the message is the documented one", () => { assert.equal(witnessMessage(7, SHA, 1), "crawlcheck-log-witness/v1\nbatch 7\nsth " + SHA + "\ntime 1\n"); });
test("a valid co-signature by the pinned key verifies", async () => { assert.equal((await verifyWitnessCosig(cosig(kp), BATCH, SHA, { key: KEY })).ok, true); });
test("tampered: another head, another batch, a changed signature, another key", async () => {
  assert.equal((await verifyWitnessCosig(cosig(kp), BATCH, "c".repeat(64), { key: KEY })).ok, false);
  assert.equal((await verifyWitnessCosig(cosig(kp), BATCH + 1, SHA, { key: KEY })).ok, false);
  const c = cosig(kp); c.sig = c.sig.slice(0, -2) + (c.sig.endsWith("AA") ? "BB" : "AA"); assert.equal((await verifyWitnessCosig(c, BATCH, SHA, { key: KEY })).ok, false);
  assert.equal((await verifyWitnessCosig(cosig(kp2), BATCH, SHA, { key: KEY })).ok, false);
});
test("a published key that differs from the pinned one fails", async () => {
  assert.equal((await verifyWitnessCosig(cosig(kp), BATCH, SHA, { key: KEY, published: { key_id: KEY.key_id, public_key: raw(kp2).toString("base64url") } })).ok, false);
});
test("absent co-signature or no pinned key: null, never a failure", async () => {
  assert.equal((await verifyWitnessCosig(null, BATCH, SHA, { key: KEY })).ok, null);
  if (/^__/.test(WITNESS_KEY.public_key)) assert.equal((await verifyWitnessCosig(cosig(kp), BATCH, SHA)).ok, null);
});

// logCheck against a fake log: the record's shape is what the server serves in each stage
const sth = { kind: "crawlcheck-log-sth", batch: BATCH, sha256: SHA, tree_size: 1, first_index: 0, batch_size: 1, prev_sth_sha256: null };
function fakeGet(rec, opts = {}) {
  return async (p) => {
    if (p === "/api/v1/log") return { head: null };
    if (p === "/api/v1/log/witness/latest") return rec;
    if (p === "/api/v1/log/sth/" + BATCH) return { sth, witnesses: [rec] };
    if (p === "/api/v1/log/witness/key") return opts.pub || { key_id: KEY.key_id, public_key: KEY.public_key };
    if (p.startsWith("/api/v1/log/sths")) return { sths: [] };
    return null;
  };
}
const base = { batch: BATCH, sth_sha256: SHA, at: "2026-12-16T22:00:00Z", witness: "scheduled-witness-job", run: { run_id: "1" } };
test("token absent (Stage B server): passes on the co-signature alone", async () => {
  const r = await logCheck(newLogStore(), fakeGet(Object.assign({}, base, { cosig: cosig(kp) })), { witnessKey: KEY });
  assert.equal(r.witnessed.cosig, true); assert.equal(r.witnessed.token, null); assert.equal(r.witnessed.ok, true); assert.ok(!r.witnessed.warning);
});
test("co-signature absent (older server): the token decides, exactly as before", async () => {
  const r = await logCheck(newLogStore(), fakeGet(Object.assign({}, base, { token: "a.b.c" })), { witnessKey: KEY });
  assert.equal(r.witnessed.cosig, null); assert.equal(r.witnessed.token, null); assert.equal(r.witnessed.ok, null); assert.match(r.witnessed.why, /no issuer key set given/);
});
test("both present: a bad token fails the record even with a good co-signature", async () => {
  const r = await logCheck(newLogStore(), fakeGet(Object.assign({}, base, { token: "not-a-jwt", cosig: cosig(kp) })), { witnessKey: KEY, jwks: { keys: [] } });
  assert.equal(r.witnessed.cosig, true); assert.equal(r.witnessed.token, false); assert.equal(r.witnessed.ok, false); assert.ok(r.witnessed.warning);
});
test("both present: a tampered co-signature fails the record", async () => {
  const c = cosig(kp); c.sig = cosig(kp2).sig;
  const r = await logCheck(newLogStore(), fakeGet(Object.assign({}, base, { token: "x.y.z", cosig: c })), { witnessKey: KEY });
  assert.equal(r.witnessed.cosig, false); assert.equal(r.witnessed.ok, false); assert.ok(r.witnessed.warning);
});
test("both present, token not checkable here (no issuer keys): not witnessed, not a failure", async () => {
  const r = await logCheck(newLogStore(), fakeGet(Object.assign({}, base, { token: "x.y.z", cosig: cosig(kp) })), { witnessKey: KEY });
  assert.equal(r.witnessed.cosig, true); assert.equal(r.witnessed.ok, null); assert.ok(!r.witnessed.warning);
});
test("the published key must match the pinned one inside logCheck too", async () => {
  const r = await logCheck(newLogStore(), fakeGet(Object.assign({}, base, { cosig: cosig(kp) }), { pub: { key_id: KEY.key_id, public_key: raw(kp2).toString("base64url") } }), { witnessKey: KEY });
  assert.equal(r.witnessed.cosig, false); assert.match(r.witnessed.why, /differs/);
});

test("live: the pinned key is the published one and the latest witness record's co-signature verifies", async (t) => {
  let w, k; try { w = await (await fetch("https://crawlcheck.io/api/v1/log/witness/latest", { headers: { "user-agent": "crawlcheck-selftest sdk-js-tests" } })).json(); k = await (await fetch("https://crawlcheck.io/api/v1/log/witness/key", { headers: { "user-agent": "crawlcheck-selftest sdk-js-tests" } })).json(); } catch (e) { t.skip("offline"); return; }
  assert.equal(k.public_key, WITNESS_KEY.public_key); assert.equal(k.key_id, WITNESS_KEY.key_id);
  if (!w.cosig) { t.skip("latest record predates the co-signature"); return; }
  assert.equal((await verifyWitnessCosig(w.cosig, w.batch, w.sth_sha256, { published: k })).ok, true);
});
