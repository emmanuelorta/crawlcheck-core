import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import { observe, readerKey, canon, SIG_PREFIX, TASKS_PREFIX } from "../action/observe.mjs";
const j = crypto.generateKeyPairSync("ed25519").privateKey.export({ format: "jwk" }), other = crypto.generateKeyPairSync("ed25519").privateKey.export({ format: "jwk" });
const RAW = JSON.stringify({ id: "ind:example-reader-1", x: j.x, d: j.d, network: "a rented server", operator: "Example Ltd" });
const pub = crypto.createPublicKey({ key: { kty: "OKP", crv: "Ed25519", x: j.x }, format: "jwk" });
const verify = (text, sig) => crypto.verify(null, Buffer.from(text, "utf8"), pub, Buffer.from(sig, "base64url"));
async function run(env, readerKeyValue) {
  const calls = []; let tokens = 0;
  const F = async (u, o) => { calls.push({ u: String(u), headers: (o && o.headers) || {}, body: o && o.body });
    if (/observe\/tasks/.test(u)) return Response.json({ ok: true, profile_sha256: "p", tasks: [{ task_id: "t1", domain: "example.com", url: "https://example.com/", identities: [{ id: "anon", headers: { "user-agent": "x" } }] }] });
    if (/observe\/signed/.test(u)) return Response.json({ ok: true, sha256: "f".repeat(64) });
    return new Response("hello", { status: 200 }); };
  const r = await observe({ base: "https://crawlcheck.test", domain: "", env, readerKey: readerKeyValue, fetch: F, oidcToken: async () => { tokens++; return "TOKEN"; } });
  return { r, calls, tokens, post: JSON.parse(calls.find((c) => /signed/.test(c.u)).body), tasks: calls.find((c) => /tasks/.test(c.u)) };
}
const ENV = { GITHUB_REPOSITORY: "someone/their-repo", GITHUB_RUN_ID: "987654321", GITHUB_SHA: "e".repeat(40), RUNNER_ENVIRONMENT: "github-hosted", RUNNER_OS: "Linux", RUNNER_ARCH: "X64" };
test("with an enrolled key the reading is signed with it and says only what its owner wrote", async () => {
  const { calls, tokens, post, tasks } = await run(ENV, RAW), e = post.envelope;
  assert.equal(e.observer_id, "ind:example-reader-1"); assert.equal(e.key.x, j.x); assert.ok(verify(SIG_PREFIX + canon(e), post.sig));
  assert.deepEqual(e.vantage, { provider: "a rented server", operated_by: "Example Ltd", country: null });
  assert.equal(tokens, 0); assert.ok(!("oidc" in post)); assert.ok(!tasks.headers.authorization);
  assert.ok(verify(TASKS_PREFIX + e.observer_id + "\n" + tasks.headers["x-cc-observer-time"], tasks.headers["x-cc-observer-sig"]));
  assert.ok(!/their-repo|987654321|github|azure|runner|eeeeee|X64|Linux/i.test(JSON.stringify(calls.filter((c) => /crawlcheck\.test/.test(c.u)))));
  assert.ok(!JSON.stringify(calls).includes(j.d));
});
test("two runs share the key and the id, not the run id", async () => { const a = await run(ENV, RAW), b = await run(ENV, RAW); assert.equal(a.post.envelope.key.x, b.post.envelope.key.x); assert.notEqual(a.post.envelope.run.run_id, b.post.envelope.run.run_id); });
test("without a key nothing changes: token, repository id", async () => { const { post, tokens } = await run(ENV, ""); assert.equal(tokens, 1); assert.equal(post.oidc, "TOKEN"); assert.equal(post.envelope.observer_id, "gha:someone/their-repo"); assert.equal(post.envelope.run.run_id, "987654321"); });
test("a broken key stops the step and is never printed", () => { for (const bad of ["{", "{}", JSON.stringify({ id: "x", x: j.x, d: j.d }), JSON.stringify({ id: "ind:abc-1", x: other.x, d: j.d })]) assert.throws(() => readerKey(bad), (e) => !e.message.includes(j.d)); assert.equal(readerKey(""), null); });
