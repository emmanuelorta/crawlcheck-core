// 1.17.0 DPoP: proofs verify per RFC 9449 and the client sends them on every call (no network: fetch is a local stub).
import { test } from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import { dpopKey, exchangeCode, CrawlCheck } from "../dist/index.js";
const dec = (s) => JSON.parse(Buffer.from(s, "base64url").toString("utf8"));
async function check(pf, htm, htu, token) {
  const [h, p, s] = pf.split("."); const H = dec(h), P = dec(p);
  assert.equal(H.typ, "dpop+jwt"); assert.ok(!("d" in H.jwk));
  const alg = H.alg === "ES256" ? { name: "ECDSA", hash: "SHA-256" } : { name: "Ed25519" };
  const imp = H.alg === "ES256" ? { name: "ECDSA", namedCurve: "P-256" } : { name: "Ed25519" };
  const k = await crypto.webcrypto.subtle.importKey("jwk", H.jwk, imp, false, ["verify"]);
  assert.ok(await crypto.webcrypto.subtle.verify(alg, k, Buffer.from(s, "base64url"), new TextEncoder().encode(h + "." + p)), "signature");
  assert.equal(P.htm, htm); assert.equal(P.htu, htu); assert.ok(Math.abs(P.iat - Date.now() / 1000) < 5); assert.ok(P.jti.length > 8);
  if (token) assert.equal(P.ath, crypto.createHash("sha256").update(token).digest("base64url")); else assert.ok(!("ath" in P));
  return { H, P };
}
for (const alg of ["ES256", "EdDSA"]) test("dpopKey " + alg + ": signed proof, thumbprint, fresh jti each time", async () => {
  const K = await dpopKey(alg);
  const a = await check(await K.proof("get", "https://crawlcheck.io/api/app/account?x=1#f", "ck_" + "1".repeat(40)), "GET", "https://crawlcheck.io/api/app/account", "ck_" + "1".repeat(40));
  const b = await check(await K.proof("POST", "https://crawlcheck.io/oauth/token"), "POST", "https://crawlcheck.io/oauth/token");
  assert.notEqual(a.P.jti, b.P.jti);
  const tp = K.publicJwk.kty === "EC" ? { crv: K.publicJwk.crv, kty: "EC", x: K.publicJwk.x, y: K.publicJwk.y } : { crv: K.publicJwk.crv, kty: "OKP", x: K.publicJwk.x };
  assert.equal(K.jkt, crypto.createHash("sha256").update(JSON.stringify(tp)).digest("base64url"));
});
test("exchangeCode sends a proof and refuses an unbound answer; the client sends DPoP on every call", async () => {
  const K = await dpopKey(); const seen = [];
  const f = async (url, init) => { seen.push({ url, init }); if (String(url).endsWith("/oauth/token")) return new Response(JSON.stringify({ access_token: "ck_" + "2".repeat(40), token_type: "DPoP", expires_in: 3600, scope: "read" }), { status: 200 }); return new Response("{}", { status: 200 }); };
  const t = await exchangeCode({ code: "cco_x", codeVerifier: "v".repeat(43), clientId: "c", redirectUri: "https://app.example/cb", dpop: K, fetch: f });
  assert.equal(t.token_type, "DPoP");
  await check(seen[0].init.headers.dpop, "POST", "https://crawlcheck.io/oauth/token");
  const c = new CrawlCheck({ accessToken: t.access_token, dpop: K, fetch: f, timeoutMs: 0 });
  await c.get("/api/app/account"); await c.get("/api/app/account");
  const h1 = seen[1].init.headers, h2 = seen[2].init.headers;
  assert.equal(h1.authorization, "DPoP " + t.access_token); assert.ok(!("x-crawlcheck-key" in h1));
  const p1 = await check(h1.dpop, "GET", "https://crawlcheck.io/api/app/account", t.access_token), p2 = await check(h2.dpop, "GET", "https://crawlcheck.io/api/app/account", t.access_token);
  assert.notEqual(p1.P.jti, p2.P.jti);
  const bad = async () => new Response(JSON.stringify({ access_token: "x", token_type: "Bearer" }), { status: 200 });
  await assert.rejects(exchangeCode({ code: "c", codeVerifier: "v".repeat(43), clientId: "c", redirectUri: "https://a/cb", dpop: K, fetch: bad }), /DPoP proof was sent/);
});
test("without dpop: Bearer token; a licence key still wins", async () => {
  const seen = []; const f = async (url, init) => { seen.push(init.headers); return new Response("{}", { status: 200 }); };
  await new CrawlCheck({ accessToken: "ck_" + "3".repeat(40), fetch: f, timeoutMs: 0 }).get("/api/app/account");
  assert.equal(seen[0].authorization, "Bearer ck_" + "3".repeat(40)); assert.ok(!("dpop" in seen[0]));
  await new CrawlCheck({ key: "cc_" + "a".repeat(32), accessToken: "ck_x", dpop: await dpopKey(), fetch: f, timeoutMs: 0 }).get("/api/app/account");
  assert.equal(seen[1]["x-crawlcheck-key"], "cc_" + "a".repeat(32)); assert.ok(!("authorization" in seen[1]) && !("dpop" in seen[1]));
});
