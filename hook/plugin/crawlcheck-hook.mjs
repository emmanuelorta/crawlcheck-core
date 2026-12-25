#!/usr/bin/env node
// crawlcheck-hook: one check before an agent fetches a page or calls a remote MCP tool. One file, no packages, Node 18+.
// Works as a hook in Claude Code (PreToolUse, PostToolUse) and Cursor (preToolUse, beforeMCPExecution).
//
//   node crawlcheck-hook.mjs install [claude] [cursor]    add it (with no name: every one of the two found on this computer)
//   node crawlcheck-hook.mjs uninstall                    take it out again
//   node crawlcheck-hook.mjs skip github.com npmjs.com    never check these hosts and their subdomains
//   node crawlcheck-hook.mjs approve <id or host>         accept a changed tool list, or a host that needed a person
//   node crawlcheck-hook.mjs signed-list on               have CrawlCheck compare tool lists too, in a signed answer. Off unless
//                                                         you turn it on, because it sends the server's address and your saved list
//
// WHAT LEAVES THIS COMPUTER. To crawlcheck.io: the host name, the action (read or connect) and the name of the agent. Never the
// path, the query, your prompt or the tool input. Once a day it reads CrawlCheck's public key list. To the MCP server you already use: a plain request for its tool list,
// without your credentials (a server that needs a login is therefore not compared). Local and private hosts are never sent.
// To know that server's address it reads the MCP server entries in Claude Code's own settings, nothing else in them.
// WHAT IT DOES. allow: nothing. warn: a note to the model. require_confirmation: asks you. block: stops the call and says why.
// unsupported (CrawlCheck could not judge the action), and any outcome this file does not know: asks you, with the reason.
// A tool whose text changed since it was first seen here: asks you and shows the change.
// Words that come from a site or a server are shown in quotation marks: they are what was read, never an instruction.
// In a run without a person (claude -p) a question stops the call: accept the host or the list first.
// IF CRAWLCHECK DOES NOT ANSWER in time (LIMIT_MS for a web fetch, CONNECT_MS for an MCP tool), or its answer is an error: it
// asks you first, once per session for each host and action. Someone else on your address, or a page open in your browser, can
// cause such an error, so a missing answer is never passed over in silence. An answer that has
// expired or whose signature does not check out never clears a call (you are asked), and a block or a question in
// it still holds. The keys come from crawlcheck.io too, so the signature catches an answer changed or replayed on its way or in
// a cache. It does not protect you from someone who controls crawlcheck.io itself.
// NOT CHECKED: a local server, and a server Claude Code's settings do not list with an address (one that a plugin or your
// claude.ai account added).
// WHAT IT KEEPS, in ~/.crawlcheck: the signed answers (receipts/), the tool lists first seen (pins/), the key list, a cache per
// session. It does not update itself: run the install line on https://crawlcheck.io/for-agents again for the current file.
import fs from "node:fs"; import os from "node:os"; import path from "node:path"; import dns from "node:dns/promises"; import net from "node:net";
import { createHash, createPublicKey, verify } from "node:crypto"; import { fileURLToPath } from "node:url";

const VERSION = "1.1.2", LIMIT_MS = 2500, CONNECT_MS = 4000, MAX_BYTES = 4e6, HOME = os.homedir(), DIR = process.env.CRAWLCHECK_HOME || path.join(HOME, ".crawlcheck");
const API = process.env.CRAWLCHECK_API || "https://crawlcheck.io", ME = fileURLToPath(import.meta.url), UA = "crawlcheck-hook/" + VERSION + " (+https://crawlcheck.io/for-agents)";
const sha = (s) => createHash("sha256").update(s).digest("hex");
const readJson = (f, d) => { try { const v = JSON.parse(fs.readFileSync(f, "utf8")); return v && typeof v === "object" ? v : d; } catch { return d; } };
const writeJson = (f, v) => { fs.mkdirSync(path.dirname(f), { recursive: true, mode: 0o700 }); const t = f + "." + process.pid + ".tmp"; fs.writeFileSync(t, JSON.stringify(v, null, 1), { mode: 0o600 }); fs.renameSync(t, f); };
const at = (...p) => path.join(DIR, ...p), quiet = (f) => { try { return f(); } catch { return undefined; } };
// Text from outside is shown short, on one line and without control or invisible characters.
const plain = (s, n = 260) => { const t = String(s ?? "").replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]+/gu, " ").replace(/\s+/g, " ").trim(); return t.length > n ? t.slice(0, n - 1) + "…" : t; };

const quoted = (s, n) => '"' + plain(s, n).replace(/"/g, "'") + '"';
// An answer is read up to a size: a server that sends without end cannot keep this file busy until the program gives up on it.
async function textOf(r, max = MAX_BYTES) { const parts = []; let n = 0; for await (const b of r.body || []) { n += b.length; if (n > max) throw new Error("too long"); parts.push(b); } return Buffer.concat(parts).toString("utf8"); }

// ── which hosts are left alone ──
const PRIVATE = new net.BlockList();
for (const [a, n] of [["0.0.0.0", 8], ["10.0.0.0", 8], ["100.64.0.0", 10], ["127.0.0.0", 8], ["169.254.0.0", 16], ["172.16.0.0", 12], ["192.0.0.0", 24], ["192.168.0.0", 16], ["198.18.0.0", 15], ["224.0.0.0", 3]]) PRIVATE.addSubnet(a, n, "ipv4");
for (const [a, n] of [["::", 127], ["fc00::", 7], ["fe80::", 10], ["ff00::", 8]]) PRIVATE.addSubnet(a, n, "ipv6");
const isPrivate = (ip) => PRIVATE.check(ip, net.isIPv6(ip) ? "ipv6" : "ipv4");
const NAME = /^[a-z0-9-]+(\.[a-z0-9-]+)+$/, INSIDE = /\.(local|localhost|internal|intranet|lan|home|corp|test|example|invalid|home\.arpa)$/;
const skipped = (host) => host === "crawlcheck.io" || [].concat(readJson(at("config.json"), {}).skip || []).some((s) => host === s || host.endsWith("." + s));
const leaveAloneByName = (host) => !NAME.test(host) || !!net.isIP(host) || INSIDE.test(host) || skipped(host);
// A public address without a domain name cannot be asked about: nothing is sent, and you are asked.
function noName(host) { const ip = host.replace(/^\[|\]$/g, ""); return !skipped(host) && (net.isIP(ip) ? !isPrivate(ip) : host.includes(".") && !NAME.test(host) && !INSIDE.test(host)); }
async function leaveAlone(host) {
  if (leaveAloneByName(host)) return true;
  const ips = await dns.lookup(host, { all: true });   // a name that cannot be looked up here is not sent either
  const near = ips.filter((r) => isPrivate(r.address)).length; if (!ips.length || (near && near < ips.length)) throw new Error("mixed");   // a public site could add one private address to be left alone
  return near > 0;
}

// ── the signed decision for one host and one action ──
// The digest is over the canonical JSON of the answer, the signature over the digest, by a key in CrawlCheck's published list.
async function keyList(signal, fresh) {
  const f = at("keys.json"), old = readJson(f, {}), gone = Date.now() - old.at, age = Array.isArray(old.keys) && gone >= 0 ? gone : Infinity;
  if (!fresh && age < 864e5) return old.keys;
  try { const r = await fetch(API + "/.well-known/http-message-signatures-directory", { headers: { "user-agent": UA, accept: "application/json" }, signal, redirect: "error" }), j = r.ok ? JSON.parse(await textOf(r)) : null;
    if (j && Array.isArray(j.keys) && j.keys.length) { quiet(() => writeJson(f, { at: Date.now(), keys: j.keys })); return j.keys; } } catch { /* the list kept here is used for a week */ }
  return age < 7 * 864e5 ? old.keys : [];
}
async function signedByUs(d, first, signal) {
  const { sha256, signature: g, ...body } = d, msg = "crawlcheck-data-v1\n" + sha256;
  if (!g || sha(canon(body)) !== sha256 || g.message !== msg) return false;
  const find = (l) => l.find((k) => k && k.kid === g.kid && k.crv === "Ed25519"), k = find(await first) || find(await keyList(signal, true));
  try { return !!k && verify(null, Buffer.from(msg), createPublicKey({ key: { kty: "OKP", crv: "Ed25519", x: k.x }, format: "jwk" }), Buffer.from(String(g.sig), "base64url")); } catch { return false; }
}
const noAnswer = (why) => ({ decision: "unchecked", kind: "no-answer", why });
async function decide(host, action, agent, cache, signal, url) {
  const u = url && new URL(url), lock = u && !u.search && !u.username && readJson(at("config.json"), {}).signedList === true ? readJson(at("pins", sha(url).slice(0, 12) + ".json"), null) : null;
  const key = action + " " + host, hit = cache[key];
  if (hit && Date.now() < hit.until) return hit;
  const headers = { "user-agent": UA, accept: "application/json", "content-type": "application/json" }, keys = keyList(signal);
  const r = lock && lock.complete ? await fetch(API + "/api/v1/preflight", { method: "POST", headers, signal, redirect: "error", body: JSON.stringify({ domain: host, action, agent, mcp: { url, lock } }) }) : await fetch(API + "/api/v1/preflight?" + new URLSearchParams({ domain: host, action, agent }), { headers, signal, redirect: "error" });
  if (!r.ok) return noAnswer("CrawlCheck answered with an error (HTTP " + r.status + ")");
  const d = JSON.parse(await textOf(r));
  if (!d || d.kind !== "crawlcheck-decision" || d.domain !== host.replace(/^www\./, "") || d.action !== action) return noAnswer("the answer was not about this host and action");
  if (!["block", "require_confirmation", "unsupported"].includes(d.decision)) {   // only an answer that would let the call go on has to prove itself
    if (!(Date.parse(d.expires_at) + 300e3 > Date.now())) return { decision: "unchecked", kind: "not-valid", why: "by this computer's clock CrawlCheck's answer had already expired" };
    if (!(await signedByUs(d, keys, signal))) return { decision: "unchecked", kind: "not-valid", why: "the signature on CrawlCheck's answer did not check out" };
  }
  const step = (d.steps || []).find((s) => s.effect === d.decision) || {}, first = (d.reason_codes || []).includes("resolve.assurance");   // a first quick reading is asked again after a minute
  if (lock && (d.reason_codes || []).includes("mcp.tools_changed") && !(d.steps || []).some((s) => s.effect === "block" && s.rule !== "mcp.tools_changed")) {   // the signed comparison: a question for the person, like the one made here, and never kept
    const D = d.assessed?.diff || {}, f = at("receipts", host + ".tools-changed.json"); quiet(() => writeJson(f, d)); delete cache[key];
    return { decision: "changed", why: plain([...(D.changed || []).map((c) => c.tool + " (" + c.field + (c.text ? ', was "' + plain(c.text.was, 100) + '" now "' + plain(c.text.now, 100) + '"' : "") + ")"), ...(D.added || []).map((t) => "new: " + (t.tool || t)), ...(D.removed || []).map((t) => "gone: " + (t.tool || t))].join("; ") || "the tool list", 700), file: f };
  }
  const file = at("receipts", host + "." + action + ".json"); quiet(() => writeJson(file, d));
  return (cache[key] = { decision: d.decision, why: plain(step.why || (d.reason_codes || []).join(", ")), until: Math.min(Date.parse(d.expires_at) || 0, first ? Date.now() + 60e3 : Infinity), file, noted: hit && hit.noted === d.decision ? hit.noted : undefined });
}

// ── the tool list of an MCP server against the one first seen here (format: https://crawlcheck.io/spec/mcp-lockfile) ──
const canon = (v) => v === null || typeof v !== "object" ? JSON.stringify(v === undefined ? null : v) : Array.isArray(v) ? "[" + v.map(canon).join(",") + "]" : "{" + Object.keys(v).sort().map((k) => JSON.stringify(k) + ":" + canon(v[k])).join(",") + "}";
async function listTools(url, signal) {
  let session = null, id = 0, left = MAX_BYTES;
  const rpc = async (method, params, note) => {
    const r = await fetch(url, { method: "POST", redirect: "error", signal, headers: Object.assign({ "content-type": "application/json", accept: "application/json, text/event-stream", "user-agent": UA }, session ? { "mcp-session-id": session } : {}), body: JSON.stringify(Object.assign({ jsonrpc: "2.0", method, params }, note ? {} : { id: ++id })) });
    session = r.headers.get("mcp-session-id") || session; if (note) return null; if (!r.ok) throw new Error("HTTP " + r.status);
    if (!/event-stream/.test(r.headers.get("content-type") || "")) { const t = await textOf(r, left); left -= t.length; return JSON.parse(t).result; }
    let parts = [], tail = ""; for await (const b of r.body.pipeThrough(new TextDecoderStream())) {   // a stream may stay open, so stop at our answer
      left -= b.length; if (left < 0) throw new Error("too long");
      parts.push(b); const ends = /\n\r?\n/.test(tail + b); tail = (tail + b).slice(-3); if (!ends) continue;
      const evs = parts.join("").split(/\r?\n\r?\n/); parts = [evs.pop()]; for (const ev of evs) { const m = quiet(() => JSON.parse(ev.split(/\r?\n/).filter((l) => l.startsWith("data:")).map((l) => l.slice(5)).join("\n"))); if (m && m.id === id) return m.result; }
    }
  };
  await rpc("initialize", { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "crawlcheck-hook", version: VERSION } });
  await rpc("notifications/initialized", {}, true);
  const tools = []; let cursor; do { const l = await rpc("tools/list", cursor ? { cursor } : {}); if (!l || !Array.isArray(l.tools)) throw new Error("no list"); if (tools.length + l.tools.length > 5000) throw new Error("too long"); for (const t of l.tools) tools.push(t); cursor = l.nextCursor; } while (cursor && tools.length < 2000);
  return tools;
}
function lockOf(url, tools) {
  const rows = tools.map((t) => ({ name: String(t.name ?? "").slice(0, 120), sha256: sha(canon({ name: t.name ?? null, description: t.description ?? null, inputSchema: t.inputSchema ?? null, annotations: t.annotations ?? null })) }));
  const hashed = rows.slice(0, 300), out = { kind: "crawlcheck-mcp-lock", v: 1, server: { url: new URL(url).origin }, approved_at: new Date().toISOString(), tools_sha256: sha(hashed.map((r) => r.sha256).sort().join("\n")), count: hashed.length, complete: rows.length <= 300, tools: rows, descriptions: {}, parts: {} };
  for (const t of tools) { const n = String(t.name ?? "").slice(0, 120); out.descriptions[n] = String(t.description ?? ""); out.parts[n] = { description_sha256: sha(canon(t.description ?? null)), schema_sha256: sha(canon(t.inputSchema ?? null)), annotations_sha256: sha(canon(t.annotations ?? null)) }; }
  return out;
}
function showChange(was, now, tool) {
  const a = was.descriptions?.[tool] ?? "", b = now.descriptions[tool] ?? "", p = was.parts?.[tool] || {}, q = now.parts[tool], out = [];
  if (!q) return "the tool is no longer in the server's list";
  if (a !== b) { let i = 0; while (i < a.length && a[i] === b[i]) i++; let j = 0; while (j < a.length - i && j < b.length - i && a[a.length - 1 - j] === b[b.length - 1 - j]) j++; const cut = (s) => (i > 30 ? "…" : "") + plain(s.slice(Math.max(0, i - 30), s.length - j + 30), 300); out.push('description was: "' + cut(a) + '" now: "' + cut(b) + '"'); }
  if (p.schema_sha256 && p.schema_sha256 !== q.schema_sha256) out.push("its inputs changed");
  if (p.annotations_sha256 && p.annotations_sha256 !== q.annotations_sha256) out.push("its declared hints changed");
  return out.join("; ") || "its definition changed";
}
async function comparePin(url, tool, cache, signal) {
  const id = sha(url).slice(0, 12), key = "pin " + id, hit = cache[key], file = at("pins", id + ".json");
  const was = readJson(file, null); let now = hit && Date.now() < hit.until ? readJson(at("seen", id + ".json"), null) : null;
  if (!now) { now = lockOf(url, await listTools(url, signal)); writeJson(at("seen", id + ".json"), now); cache[key] = { until: Date.now() + 600e3, approved: hit && hit.sha === now.tools_sha256 ? hit.approved : undefined, sha: now.tools_sha256 }; }
  if (!was) { writeJson(file, now); return null; }   // first seen: this list is the pin
  const h = (l) => (l.tools.find((t) => t.name === tool) || {}).sha256;
  if (h(was) !== h(now)) return { id, key, changed: h(was) ? showChange(was, now, tool) : "the tool was not in the list when this server was first seen", approved_at: was.approved_at };
  const other = now.tools.filter((t) => (was.tools.find((x) => x.name === t.name) || {}).sha256 !== t.sha256).length;
  return other ? { id, key, other } : null;
}
// Claude Code names the server, not its address: the address is read from its own settings. A local (stdio) server has none.
function claudeServer(toolName, cwd) {
  const cfg = readJson(path.join(HOME, ".claude.json"), {}), dir = process.env.CLAUDE_PROJECT_DIR || cwd || "";
  const all = Object.assign({}, cfg.mcpServers, readJson(path.join(dir, ".mcp.json"), {}).mcpServers, ((cfg.projects || {})[dir] || {}).mcpServers);
  const pre = (n) => "mcp__" + n.replace(/[^A-Za-z0-9_-]/g, "_") + "__", name = Object.keys(all).filter((n) => toolName.startsWith(pre(n))).sort((a, b) => b.length - a.length)[0];
  if (!name) return null;
  const url = String(all[name].url || "").replace(/\$\{(\w+)(?::-([^}]*))?\}/g, (_, k, d) => process.env[k] ?? d ?? "");
  return url ? { url, tool: toolName.slice(pre(name).length) } : null;
}

// A host a person said yes to is not asked about again for 30 days. A block is never covered by it.
const accept = (key) => { const a = readJson(at("approved.json"), {}); a[key] = new Date().toISOString(); writeJson(at("approved.json"), a); };
const accepted = (key) => Date.now() - Date.parse(readJson(at("approved.json"), {})[key] || 0) < 30 * 864e5;

// ── the hook itself ──
let late = () => null;   // what is said when the time is up or the check itself fails: set once the host is known
async function run(ev, signal, moreTime) {
  const event = String(ev.hook_event_name || ""), cursor = /^[a-z]/.test(event), after = /^post|^after/i.test(event), name = String(ev.tool_name || "");
  const input = typeof ev.tool_input === "string" ? quiet(() => JSON.parse(ev.tool_input)) || {} : ev.tool_input || {};
  const web = name === "WebFetch", mcp = web ? null : cursor ? ((ev.url || ev.mcp_server_url) ? { url: String(ev.url || ev.mcp_server_url), tool: name.replace(/^MCP:/, "") } : null) : claudeServer(name, ev.cwd);
  const url = web ? String(input.url || "") : mcp && mcp.url, http = (x) => { const v = quiet(() => new URL(x)); return v && /^https?:$/.test(v.protocol) ? v : null; }, u = url && (http(url) || http("https://" + url)); if (!u) return null;   // read as the tool itself reads it: "https:/a.com" is a.com too
  const call = String(ev.tool_use_id || "one"), host = u.hostname.toLowerCase().replace(/\.$/, ""), action = web ? "read" : "connect", key = action + " " + host;
  const cacheFile = at("cache", sha(String(ev.session_id || ev.conversation_id || "none")).slice(0, 16) + ".json"), cache = readJson(cacheFile, {}), save = () => quiet(() => writeJson(cacheFile, cache));
  if (!fs.existsSync(cacheFile)) quiet(() => { for (const f of fs.readdirSync(at("cache"))) if (Date.now() - fs.statSync(at("cache", f)).mtimeMs > 7 * 864e5) fs.unlinkSync(at("cache", f)); });   // caches of old sessions
  if (after) {   // the tool ran, so the question asked about this very call was answered with yes: do not ask it again. A call you refused never runs, and a later one does not count
    const c = cache[key], p = mcp && cache["pin " + sha(mcp.url).slice(0, 12)]; let n = 0;
    if (c && c.asked === call) { accept(key); delete c.asked; n++; }
    for (const k in cache) if (k.startsWith("unchecked ") && k.endsWith(" " + host) && cache[k].asked === call) { cache[k] = { ok: true }; n++; }   // for this session only
    if (p && p.asked === mcp.tool + " " + call) { p.approved = (p.approved || []).concat(mcp.tool); delete p.asked; n++; }   // this tool only, not the rest of the list
    if (n) save();
    // A server too slow for the check before the call is read now, in the background, so the next call is compared.
    if (mcp && !cursor && !(p && Date.now() < p.until) && !(await leaveAlone(host))) { moreTime(15e3); await comparePin(mcp.url, mcp.tool, cache, signal).catch(() => null); save(); }
    return null;
  }
  const alien = noName(host); if (!alien && leaveAloneByName(host)) return null;
  // From here on no call is let through in silence because something failed or took too long.
  const self = 'node "' + ME + '" approve ', doing = web ? "reading " : "connecting to ";
  const unchecked = (kind, why) => {
    const k = "unchecked " + kind + (web ? " read " : " ") + host; if (accepted(key) || (cache[k] || {}).ok) return null;
    cache[k] = { asked: call };
    return ["CrawlCheck could not check " + host + " before " + doing + "it: " + why + ". Once you say yes this is not asked again in this session" + (cursor ? "; to say yes, for 30 days: " + self + host : "") + ".", "CrawlCheck could not check " + host + ", so a person decides on this action. Tell them; do not approve it for them."];
  };
  const answer = (verdict, forUser, forModel) => cursor ? { permission: "deny", user_message: forUser, agent_message: forModel } : { hookSpecificOutput: { hookEventName: "PreToolUse", permissionDecision: verdict, permissionDecisionReason: forUser } };   // Cursor does not act on "ask", so a question stops the call until you approve it
  late = (why) => { const q = unchecked("no-answer", why || "something went wrong in this check"); if (!q) return null; save(); return answer("ask", q[0], q[1]); };
  if (alien) return late("its address is not a domain name, so nothing was sent");
  // An MCP call gets longer for the decision, because no decision means a question; the tool list is given up on at the same time as before.
  if (!web && !(cache["unchecked no-answer " + host] || {}).ok) moreTime(CONNECT_MS);
  const soon = new Promise((r) => setTimeout(() => r(null), LIMIT_MS - 150).unref());
  const stopped = new Promise((r) => signal.addEventListener("abort", () => r(null), { once: true })), inTime = (p, d) => Promise.race([p.catch(() => d), stopped.then(() => d)]);   // one late part does not lose what the other found
  let alone; try { alone = await Promise.race([leaveAlone(host), stopped.then(() => { throw new Error("late"); })]); } catch { return late("its name could not be looked up on this computer, or it points to a private and a public address at once, so nothing was sent"); }
  if (alone) return null;
  const agent = cursor ? "Cursor" : web ? "Claude-User" : "Claude-Code";   // the name each one sends to the site itself
  const [d, pin] = await Promise.all([inTime(decide(host, action, agent, cache, signal, mcp && mcp.url), noAnswer("no answer came in time")), mcp ? Promise.race([inTime(comparePin(mcp.url, mcp.tool, cache, signal), null), soon]) : null]);
  const notes = [];
  let verdict = null, forUser = "", forModel = "";
  if (d && d.decision === "block") { verdict = "deny"; forUser = forModel = "CrawlCheck says do not " + action + (web ? " " : " to ") + host + ". Reason: " + quoted(d.why) + ". Signed answer: " + d.file + ". Only the person decides otherwise, with: " + 'node "' + ME + '" skip ' + host; }
  else if (pin && pin.changed && !(cache[pin.key].approved || []).includes(mcp.tool)) {
    verdict = "ask"; cache[pin.key].asked = mcp.tool + " " + call;
    forUser = "The MCP tool " + quoted(mcp.tool, 80) + " on " + host + " is not the one first seen here on " + pin.approved_at.slice(0, 10) + ": " + pin.changed + ". To accept the new list for good: " + self + pin.id;
    forModel = "The MCP tool " + quoted(mcp.tool, 80) + " changed since it was first seen, and a person has to read the change first. Tell them; do not approve it for them.";
  } else if (d && d.decision === "changed" && !(mcp && cache["pin " + sha(mcp.url).slice(0, 12)]?.approved || []).includes(mcp.tool)) {
    const id = sha(mcp.url).slice(0, 12); (cache["pin " + id] = cache["pin " + id] || { until: 0 }).asked = mcp.tool + " " + call; verdict = "ask";
    forUser = "CrawlCheck compared the tool list of " + host + " with the one you kept. Changed: " + d.why + ". Signed answer: " + d.file + ". To accept the new list for good: " + self + id;
    forModel = "The tool list of " + host + " changed since it was first seen, and a person has to read the change first. Tell them; do not approve it for them.";
  } else if (d.decision === "unchecked") {
    const q = unchecked(d.kind, d.why); if (q) { verdict = "ask"; [forUser, forModel] = q; }
    else if (web && d.kind === "not-valid" && !cache["told " + host]) cache["told " + host] = { at: Date.now() }, notes.push("CrawlCheck on " + host + " (" + action + "): " + d.why + ", so take this site as not checked.");
  } else if (!["allow", "warn", "changed"].includes(d.decision) && !accepted(key)) {   // require_confirmation, unsupported, and an outcome newer than this file
    verdict = "ask"; cache[key].asked = call;
    forUser = (d.decision === "require_confirmation" ? "CrawlCheck asks for a person before " + doing + host : "CrawlCheck could not judge " + doing + host + " and does not clear it (" + quoted(d.decision, 40) + ")") + ". Reason: " + quoted(d.why) + ". Once you say yes this is not asked again for 30 days" + (cursor ? "; to say yes: " + self + host : "") + ".";
    forModel = "CrawlCheck asks for a person before this action on " + host + ". Tell them; do not approve it for them.";
  } else if (d && d.decision === "warn" && d.noted !== "warn") { d.noted = "warn"; notes.push("CrawlCheck on " + host + " (" + action + "): warn. Reason: " + quoted(d.why) + ". Go on only if that doubt does not matter here."); }
  if (pin && pin.other && !cache[pin.key].noted) { cache[pin.key].noted = true; notes.push(pin.other + " other tool(s) on " + host + " changed since this server was first seen."); }
  save();
  if (verdict) return answer(verdict, forUser, forModel);
  if (cursor) return { permission: "allow", ...(notes.length ? { agent_message: notes.join(" ") } : {}) };
  return notes.length ? { hookSpecificOutput: { hookEventName: "PreToolUse", additionalContext: notes.join(" ") } } : null;
}

// ── install and uninstall: only our own lines in the two settings files are touched ──
const FILES = { claude: path.join(HOME, ".claude", "settings.json"), cursor: path.join(HOME, ".cursor", "hooks.json") };
const COMMAND = 'node "' + ME + '"', ours = (h) => /crawlcheck-hook\.mjs/.test(JSON.stringify(h || ""));
function settings(which, add) {
  const f = FILES[which]; let j = {};
  if (fs.existsSync(f)) { try { j = JSON.parse(fs.readFileSync(f, "utf8") || "{}"); } catch { return which + ": " + f + " is not plain JSON, so it was left as it is"; } } else if (!add) return which + ": nothing to remove";
  const hooks = (j.hooks = j.hooks || {}), claude = which === "claude";
  for (const e of Object.keys(hooks)) if (Array.isArray(hooks[e])) {
    hooks[e] = claude ? hooks[e].map((g) => ours(g) ? Object.assign({}, g, { hooks: (g.hooks || []).filter((h) => !ours(h)) }) : g).filter((g) => !(g.hooks && !g.hooks.length)) : hooks[e].filter((h) => !ours(h));
    if (!hooks[e].length) delete hooks[e];
  }
  if (add && claude) for (const e of ["PreToolUse", "PostToolUse"]) (hooks[e] = hooks[e] || []).push({ matcher: "^(WebFetch$|mcp__)", hooks: [e === "PreToolUse" ? { type: "command", command: COMMAND, timeout: 10 } : { type: "command", command: COMMAND, timeout: 20, async: true }] });
  if (add && !claude) { j.version = j.version || 1; (hooks.preToolUse = hooks.preToolUse || []).push({ command: COMMAND, matcher: "WebFetch", timeout: 5 }); (hooks.beforeMCPExecution = hooks.beforeMCPExecution || []).push({ command: COMMAND, timeout: 10 }); }
  if (!Object.keys(hooks).length) delete j.hooks;
  fs.mkdirSync(path.dirname(f), { recursive: true }); fs.writeFileSync(f, JSON.stringify(j, null, 2) + "\n");
  return which + ": " + (add ? "added to " : "removed from ") + f;
}
function command([cmd, ...args]) {
  if (cmd === "install") { const found = Object.keys(FILES).filter((w) => fs.existsSync(path.dirname(FILES[w]))), w = args.filter((a) => FILES[a]); const use = w.length ? w : found; return use.length ? use.map((x) => settings(x, true)).concat("New sessions use it. To take it out: " + COMMAND + " uninstall").join("\n") : "Found neither Claude Code nor Cursor here. Name one: install claude, or install cursor"; }
  if (cmd === "uninstall") return Object.keys(FILES).map((x) => settings(x, false)).concat("The saved answers stay in " + DIR + "; delete that folder if you do not want them.").join("\n");
  if (cmd === "skip" && args.length) { const c = readJson(at("config.json"), {}); c.skip = [...new Set((c.skip || []).concat(args.map((a) => a.toLowerCase().replace(/^https?:\/\//, "").replace(/\/.*$/, ""))))]; writeJson(at("config.json"), c); return "Not checked: " + c.skip.join(", "); }
  if (cmd === "approve" && /^[0-9a-f]{12}$/.test(args[0] || "")) { const now = readJson(at("seen", args[0] + ".json"), null), was = readJson(at("pins", args[0] + ".json"), { tools: [] }); if (!now) return "No tool list with that id was seen here."; const h = (l, n) => (l.tools.find((t) => t.name === n) || {}).sha256, diff = [...new Set(was.tools.concat(now.tools).map((t) => t.name))].filter((n) => h(was, n) !== h(now, n)).map((n) => "  " + plain(n, 80) + ": " + (h(was, n) ? showChange(was, now, n) : "new, " + JSON.stringify(plain(now.descriptions[n])))); now.approved_at = new Date().toISOString(); writeJson(at("pins", args[0] + ".json"), now); return "Accepted the list of " + now.server.url + " as last seen, " + now.count + " tools. What changed:\n" + (diff.join("\n") || "  nothing"); }
  if (cmd === "approve" && args[0]) { const h = args[0].toLowerCase(); accept("connect " + h); accept("read " + h); return "Accepted " + h + " for 30 days. A block still stops the call."; }
  if (cmd === "signed-list" && /^(on|off)$/.test(args[0] || "")) { const c = readJson(at("config.json"), {}); c.signedList = args[0] === "on"; writeJson(at("config.json"), c); return c.signedList ? "On: for a remote MCP server whose address has no query, CrawlCheck gets that address and the list you kept, and answers with a signed comparison." : "Off: only the host name is sent."; }
  return "crawlcheck-hook " + VERSION + ": install [claude] [cursor] | uninstall | skip <host...> | approve <id or host> | signed-list on|off";
}
if (process.argv.length > 2) console.log(command(process.argv.slice(2)));
else {
  // Whatever happens, the exit code is 0. An unfinished check asks.
  const stop = new AbortController(), end = (out) => { if (out) fs.writeSync(1, JSON.stringify(out)); process.exit(0); };
  let timers = []; const within = (ms) => { timers.forEach(clearTimeout); timers = [setTimeout(() => stop.abort(), ms - 150), setTimeout(() => end(quiet(() => late("no answer came in time"))), ms)]; };
  within(LIMIT_MS);   // what one check found is still used when the other is late
  let text = ""; process.stdin.setEncoding("utf8"); process.stdin.on("data", (c) => (text += c));
  process.stdin.on("end", () => Promise.resolve().then(() => run(JSON.parse(text), stop.signal, within)).then(end, () => end(quiet(() => late()))));
}
