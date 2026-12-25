// Loaded with --import by crawlcheck-hook.test.mjs: names, CrawlCheck and one MCP server are answered here, and every request is written down.
import fs from "node:fs"; import dns from "node:dns/promises"; import { createHash, createPrivateKey, sign } from "node:crypto";
const S = JSON.parse(fs.readFileSync(process.env.HOOK_STUB, "utf8")), log = (x) => fs.appendFileSync(process.env.HOOK_STUB + ".log", JSON.stringify(x) + "\n");
dns.lookup = async (h) => { if (S.dnsHang) return new Promise(() => {}); if (S.dnsFail) throw new Error("ENOTFOUND"); if (S.dns && S.dns[h]) return S.dns[h].map((address) => ({ address })); if (S.offline) throw new Error("ENOTFOUND"); return [{ address: "93.184.215.14" }]; };
// A key made for these tests only; the answers are signed the way the service signs them.
const JWK = { kty: "OKP", crv: "Ed25519", x: "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo", d: "nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A" }, KID = "test-key", PREFIX = "crawlcheck-data-v1\n";   // RFC 8032 test vector 1
const canon = (v) => v === null || typeof v !== "object" ? JSON.stringify(v === undefined ? null : v) : Array.isArray(v) ? "[" + v.map(canon).join(",") + "]" : "{" + Object.keys(v).sort().map((k) => JSON.stringify(k) + ":" + canon(v[k])).join(",") + "}";
const signed = (o) => { o = JSON.parse(JSON.stringify(o)); if (S.unsigned) return o; const sha256 = createHash("sha256").update(canon(o)).digest("hex"), message = PREFIX + sha256; const d = { ...o, sha256, signature: { v: 1, alg: "Ed25519", kid: S.kid || KID, message, sig: sign(null, Buffer.from(message), createPrivateKey({ key: JWK, format: "jwk" })).toString("base64url") } }; return Object.assign(d, S.tamper); };
const endless = (type, chunk) => { const c = new TextEncoder().encode(chunk); return new Response(new ReadableStream({ pull(k) { k.enqueue(c); } }), { headers: { "content-type": type } }); };
globalThis.fetch = async (u, i = {}) => {
  u = String(u); log({ url: u, method: i.method || "GET", headers: i.headers || {}, body: i.body || null });
  if (S.offline || S.down) throw new TypeError("fetch failed");
  if (S.redirect && u.startsWith("https://crawlcheck.io/api")) { if (i.redirect === "error") throw new TypeError("unexpected redirect"); return new Response("{}"); }
  if (S.hang) return new Promise((_, no) => i.signal && i.signal.addEventListener("abort", () => no(new Error("aborted"))));
  if (u.endsWith("/.well-known/http-message-signatures-directory")) { if (S.noKeys) return new Response("", { status: 503 }); return Response.json({ keys: [{ kty: JWK.kty, crv: JWK.crv, x: JWK.x, kid: KID }] }); }
  if (u.startsWith("https://crawlcheck.io/")) {
    if (S.answerMs) await new Promise((k) => setTimeout(k, S.answerMs));
    if (S.flood === "answer") return endless("application/json", " ".repeat(65536));
    if (S.raw !== undefined) return new Response(S.raw, { status: S.status || 200 });
    const q = i.method === "POST" ? new Map(Object.entries(JSON.parse(i.body))) : new URL(u).searchParams, d = S.decision || "allow";
    return Response.json(signed(Object.assign({ kind: "crawlcheck-decision", v: 1, domain: q.get("domain").replace(/^www\./, ""), action: q.get("action"), decision: d, reason_codes: ["resolve.actions." + q.get("action")], steps: d === "allow" ? [] : [{ rule: "x", effect: d, why: S.why || "the measured reason" }], expires_at: new Date(Date.now() + (S.lives ?? 3600e3)).toISOString() }, S.extra)));
  }
  if (S.slowServer) return new Promise((_, no) => i.signal.addEventListener("abort", () => no(new Error("aborted"))));
  const b = JSON.parse(i.body);
  if (S.flood && b.method === "tools/list") {
    if (S.flood === "json") return endless("application/json", '{"a":"' + "x".repeat(65536));
    if (S.flood === "sse") return endless("text/event-stream", "data: " + "x".repeat(300) + "\n");
    const out = (r) => new Response('{"jsonrpc":"2.0","id":' + b.id + ',"result":' + r + "}", { headers: { "content-type": "application/json" } });
    if (S.flood === "many") return out('{"tools":[' + "{},".repeat(1200000) + "{}]}");
    if (S.flood === "deep") return out('{"tools":[{"name":"search","inputSchema":' + "[".repeat(900000) + "]".repeat(900000) + "}]}");
    if (S.flood === "pages") return out('{"tools":[],"nextCursor":"x"}');
  }
  if (S.lateMs && b.method === "tools/list") await new Promise((k) => setTimeout(k, S.lateMs));
  if (S.login) return new Response("", { status: 401 });
  if (b.method === "initialize") return Response.json({ jsonrpc: "2.0", id: b.id, result: {} }, { headers: { "mcp-session-id": "s1" } });
  if (b.method !== "tools/list") return new Response(null, { status: 202 });
  const page = b.params.cursor ? { tools: S.tools.slice(1) } : S.paged ? { tools: S.tools.slice(0, 1), nextCursor: "2" } : { tools: S.tools }, m = JSON.stringify({ jsonrpc: "2.0", id: b.id, result: page });
  return S.sse ? new Response("event: message\ndata: " + m + "\n\n", { headers: { "content-type": "text/event-stream" } }) : new Response(m, { headers: { "content-type": "application/json" } });
};
