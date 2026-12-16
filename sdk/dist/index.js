import * as V from "./verify.js";
import * as L from "./log.js";
import * as S from "./staple.js";
import * as M from "./mcp.js";
import * as R from "./revocations.js";
import * as C from "./continuity.js";
import * as F from "./frameworks.js";
import * as J from "./jcs.js";
import * as T from "./tsd.js";
export const CONTINUITY_DEFAULT_POLICY = C.CONTINUITY_DEFAULT_POLICY;
export const CONTINUITY_CHANGE_CLASSES = C.CONTINUITY_CHANGE_CLASSES;
export const CONTINUITY_FAILURE_CLASSES = C.CONTINUITY_FAILURE_CLASSES;
/** Compare offered tools with the approved baseline and apply the operator's policy; returns the record to keep. */
export const continuityCheck = C.continuityCheck;
/** The record for a check that could not compare (server, evidence or service failed). */
export const continuityFailure = C.continuityFailure;
/** The policy in force (default + yours) and its sha256. */
export const continuityPolicy = C.continuityPolicy;
/** Per-part hashes (description, schema, annotations) so a change can be named. Store lockParts(tools) as lock.parts. */
export const lockToolParts = C.lockToolParts;
/** jcs-v1 contract and extras digests of a tools/list result (every page; no cap). Equals lock.jcs_v1 from /api/v1/mcp/lock. */
export const jcsV1 = J.jcsV1;
/** RFC 8785 canonical JSON. */
export const jcsCanon = J.jcsCanon;
export const jcsContract = J.jcsContract;
export const jcsExtras = J.jcsExtras;
export const TSD_SPEC = T.TSD_SPEC;
/** The contract and extras digests of a complete tools/list result as mcp-tool-set-digest/1 defines them. Each side is a digest or an error code; a member outside the contract never takes the contract digest away. Equals lock.jcs_v1 in the ordinary case. */
export const toolSetDigest = T.toolSetDigest;
/** RFC 8785 text of a parsed JSON value; throws ToolSetDigestError (TSD-TEXT, TSD-NUMBER, TSD-DEPTH) where it has none. level: nesting level of v (1 = the tools array). */
export const tsdCanonical = T.tsdCanonical;
export const ToolSetDigestError = T.ToolSetDigestError;
/** The most tools a v1 lockfile hashes; a longer list is compared on that many and marked incomplete. */
export const LOCK_V1_MAX_TOOLS = C.LOCK_V1_MAX_TOOLS;
export const lockParts = C.lockParts;
/** The separate acceptance questions for one decision receipt. Act on policy_result, never on integrity_valid alone. */
/** Which continuity failure class a refused guard() result is. */
export const continuityClassOf = C.continuityClassOf;
export const GUARD_FAILURE_CLASSES = C.GUARD_FAILURE_CLASSES;
/** Which failure class a refused guard() result is. Finer than continuityClassOf (which is unchanged): operation_mismatch, replay_mismatch, revoked, split_view and response_malformed are named separately. guard() puts it on the result as failure_class. */
export const guardFailureClassOf = C.guardFailureClassOf;
export const acceptanceOf = C.acceptanceOf;
export const CRAWLCHECK_LOCK_KIDS = C.CRAWLCHECK_LOCK_KIDS;
/** Is this the lockfile CrawlCheck or the operator signed? Offline. lock is the baseline to compare against (unsigned parts removed). */
export const verifyLockBaseline = C.verifyLockBaseline;
/** Sign a lockfile you approved (or edited) with your own Ed25519 key, over its canonical JSON. Returns a copy with operator_signature. */
export const signLock = C.signLock;
/** A new operator key: keep privateKey away from the agent; pass publicKey in operatorKeys. */
export const newOperatorKey = C.newOperatorKey;
/** Thrown in review/enforce when a record's outcome is pause, refresh or deny and nobody re-approved (or a paused tool is called). */
export const ContinuityRefused = F.ContinuityRefused;
/** The shared gate behind the framework adapters. Default mode observe. */
export const continuityGate = F.continuityGate;
/** 1.13.0: continuityGate that fails at startup: throws ContinuityRefused when the baseline is untrusted (outside observe). */
export const openContinuityGate = F.openContinuityGate;
/** @openai/agents: wrap an MCP server so every listTools() is checked against lock. Records at server.continuity. */
export const withContinuity = F.withContinuity;
/** @langchain/mcp-adapters: loadMcpTools with the check. client: a MultiServerMCPClient or a connected MCP SDK Client. */
export const loadMcpToolsWithContinuity = F.loadMcpToolsWithContinuity;
/** The signing policy as data (https://crawlcheck.io/keys#policy): object purposes, purpose chains, start times. */
export const KEY_POLICY = V.KEY_POLICY;
/** Build the policy input from a key directory you hold and, optionally, the rotation record saved with it. */
export const keyPolicyFrom = V.keyPolicyFrom;
/** Does the signing policy accept this document's signing key for this object at its signing time? */
export const keyPolicyCheck = V.keyPolicyCheck;
/** Apply the signing policy to a verification: key_published (retired keys included), key_purpose, and the trust fields. */
export const applyKeyPolicy = V.applyKeyPolicy;
/** The signing policy for the key ids this release ships (purposes and start times; no rotation record), limited to the ids given. For offline use; online, publishedKeyPolicy() is current. */
export const pinnedKeyPolicy = V.pinnedKeyPolicy;
/** CrawlCheck's signing key ids (RFC 7638 thumbprints) as published when this release was cut. Offline, a document under any other key id has issuer_pinned: false. */
export const CRAWLCHECK_KEY_IDS = V.CRAWLCHECK_KEY_IDS;
function withTrust(v, kid, published, related = []) {
    let checks = v.checks;
    let issuer = null;
    if (published) {
        // keys are separated by purpose, so a decision's resolve answer or an answer's log head can carry another key; every one must be published
        const miss = related.filter((k) => k !== kid && !published.includes(k));
        issuer = !!kid && published.includes(kid) && miss.length === 0;
        const kc = { id: "key_published", ok: issuer, why: issuer ? "key id " + kid + " is in the published key directory" + (related.length ? ", and so is every key it leans on" : "") : miss.length && kid && published.includes(kid) ? "the document leans on key " + miss.join(", ") + ", which is NOT published - reject this document" : "key id " + (kid || "?") + " is NOT in the published key directory - reject this document" };
        checks = checks.some((c) => c.id === "key_published") ? checks.map((c) => c.id === "key_published" ? kc : c) : checks.concat([kc]);
    }
    const ran = checks.filter((c) => c.ok !== null), failed = checks.filter((c) => c.ok === false);
    const verified = ran.length > 0 && failed.length === 0;
    // The signature must have been checked and verify under the key whose thumbprint is the stated key id: a signature
    // check that did not run (no key carried, no signature, no Ed25519 here) is never a pass.
    const sg = checks.find((c) => c.id === "signature"), ki = checks.find((c) => c.id === "key_id");
    const signed = !!sg && sg.ok === true && !!ki && ki.ok === true;
    const integrity_valid = checks.filter((c) => c.id !== "key_published").every((c) => c.ok !== false) && (!kid || signed);
    const unavailable = checks.filter((c) => c.ok === null && c.id !== "key_published").map((c) => c.id);
    const accepted = verified && integrity_valid && issuer === true && signed;
    return Object.assign({}, v, { checks, verified, summary: failed.length ? failed.length + " check(s) FAILED" : ran.length + " of " + checks.length + " checks ran and passed",
        integrity_valid, issuer_trusted: issuer, issuer_pinned: published || !kid ? null : CRAWLCHECK_KEY_IDS.includes(kid) && signed, accepted,
        accepted_strict: accepted && unavailable.length === 0, assurance: unavailable.length ? "partial" : "complete", unavailable });
}
/** Verify an evidence bundle with no call to CrawlCheck (the same code as /crawlcheck-verify.mjs). */
export const verifyBundle = V.verifyBundle;
/** Verify a remediation receipt with no call to CrawlCheck. */
export const verifyReceipt = V.verifyReceipt;
/**
 * Verify a signed resolve answer, preflight decision receipt, data inventory, export part or deletion record offline.
 * Offline it is never accepted (issuer_trusted: null); issuer_pinned says whether the key id is one this release ships.
 * Pass opts.publishedKids (publishedKeyIds(), or CRAWLCHECK_KEY_IDS to trust the ids this release ships) to decide the issuer.
 */
export const verifyDocument = async (doc, opts) => V.applyPinnedPurpose(withTrust(await V.verifyDataDoc(doc), doc?.signature?.kid, opts && Array.isArray(opts.publishedKids) ? opts.publishedKids : null, opts && Array.isArray(opts.publishedKids) ? V.relatedKids(doc) : []), doc, opts && opts.publishedKids);
/** Verify a signed evidence export (and every bundle and receipt inside it) offline. */
export const verifyExport = V.verifyExport;
/** Verify a signed dispute resolution offline (re-runs the published decision table over the recorded readings). */
export const verifyResolution = V.verifyResolution;
export const canon = V.canon;
export const merkleRootHex = V.merkleRootHex;
export const otsInspect = V.otsInspect;
/** The header an agent sends with its request so the site can see it checked CrawlCheck first. */
export const RECEIPT_HEADER = "CrawlCheck-Receipt";
/** The domain the way CrawlCheck hashes and stores it: lowercased, no scheme, no leading www., no path or port. "" when not a domain. */
export function normalizeDomain(v) {
    const d = String(v ?? "").trim().toLowerCase().replace(/^https?:\/\//, "").replace(/^www\./, "").replace(/[\/?#].*$/, "").replace(/:\d+$/, "");
    return /^[a-z0-9-]+(\.[a-z0-9-]+)+$/.test(d) ? d : "";
}
/** { "CrawlCheck-Receipt": "v=1; sha256=..." } for a decision receipt. Send it only to the domain the receipt names, before expires_at. */
export function receiptHeader(receipt) { return { [RECEIPT_HEADER]: "v=1; sha256=" + receipt.sha256 }; }
function randomNonce() { const b = new Uint8Array(16); globalThis.crypto.getRandomValues(b); return Array.from(b, (x) => x.toString(16).padStart(2, "0")).join(""); }
async function sha256Hex(s) {
    const b = await globalThis.crypto.subtle.digest("SHA-256", new TextEncoder().encode(s));
    return Array.from(new Uint8Array(b), (x) => x.toString(16).padStart(2, "0")).join("");
}
export async function lockToolHash(t) {
    return sha256Hex(V.canon({ name: t?.name ?? null, description: t?.description ?? null, inputSchema: t?.inputSchema ?? t?.input_schema ?? null, annotations: t?.annotations ?? null }));
}
/** Hash a tools/list result the way a lockfile does: per tool, and the sorted per-tool hashes joined by \n. No network, no key. */
/** 1.14.0: also jcs_v1 (the jcs-v1 digests over every tool), and complete: false with offered when the list is longer than a v1 lockfile hashes (LOCK_V1_MAX_TOOLS). */
export async function lockFromTools(tools) {
    const rows = [], all = tools ?? [];
    for (const t of all.slice(0, LOCK_V1_MAX_TOOLS))
        rows.push({ name: String(t?.name ?? "").slice(0, 120), sha256: await lockToolHash(t) });
    rows.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : a.sha256 < b.sha256 ? -1 : 1));
    const out = { tools: rows, tools_sha256: await sha256Hex(rows.map((r) => r.sha256).sort().join("\n")), count: rows.length, complete: all.length <= LOCK_V1_MAX_TOOLS, jcs_v1: await jcsV1(all) };
    if (!out.complete)
        out.offered = all.length;
    return out;
}
/** Compare a lockfile with the tools a server lists now. Anything added, removed or changed means "block" until a person re-approves. Offline. */
export async function checkLock(lock, tools) {
    const now = await lockFromTools(tools);
    const was = {};
    (lock?.tools ?? []).forEach((r) => { was[r.name] = r.sha256; });
    const cur = {};
    now.tools.forEach((r) => { cur[r.name] = r.sha256; });
    const added = Object.keys(cur).filter((n) => !(n in was)), removed = Object.keys(was).filter((n) => !(n in cur)), modified = Object.keys(cur).filter((n) => n in was && was[n] !== cur[n]);
    const same = lock?.tools_sha256 === now.tools_sha256 && !added.length && !removed.length && !modified.length;
    const a = lock?.jcs_v1, b = now.jcs_v1;
    const jc = { alg: "jcs-v1", current_tools_sha256: b.tools_sha256 ?? null, current_extras_sha256: b.tools_sha256 === null ? null : b.extras_sha256 ?? null };
    if (a && typeof a.tools_sha256 === "string" && a.tools_sha256) {
        jc.approved_tools_sha256 = a.tools_sha256;
        jc.contract_unchanged = !!b.tools_sha256 && a.tools_sha256 === b.tools_sha256;
        jc.extras_unchanged = (a.extras_sha256 || null) === (b.extras_sha256 || null);
    }
    if (!now.complete)
        return { verdict: "incomplete", decision: "block", approved_tools_sha256: lock?.tools_sha256 ?? "", current_tools_sha256: now.tools_sha256, added, removed: [], modified, jcs_v1: jc, offered: now.offered }; // never connect on part of a list
    return { verdict: same ? "unchanged" : "changed", decision: same ? "connect" : "block", approved_tools_sha256: lock?.tools_sha256 ?? "", current_tools_sha256: now.tools_sha256, added, removed, modified, jcs_v1: jc };
}
/** The operation for calling an MCP tool: its name, the sha256 of its definition (as in the lockfile) and the scopes you will use. */
export async function toolOperation(tool, scopes) { const o = { tool: String(tool?.name ?? ""), tool_schema_sha256: await lockToolHash(tool) }; if (scopes && scopes.length)
    o.scopes = scopes.slice(); return o; }
/** The longest a receipt may stay valid, per action (seconds). A receipt that claims longer is refused. Published at https://crawlcheck.io/spec/guard */
export const ACTION_MAX_LIFETIME_S = { read: 86400, cite: 86400, connect: 3600, transact: 300, administer: 300 };
/** The most clock skew a receipt may claim (seconds). */
export const MAX_CLOCK_SKEW_S = 300;
const DECISIONS = ["allow", "warn", "require_confirmation", "block", "unsupported"];
function guardMode(m) { if (m === undefined || m === null || m === "enforce")
    return "enforce"; if (m === "observe")
    return "observe"; throw new Error("mode must be enforce or observe"); }
export function checkDecision(receipt, want) {
    const why = [], r = receipt;
    const f = { kind_ok: false, domain_matches: false, action_matches: false, times_present: false, not_expired: false, not_future: false, lifetime_ok: false, decision_known: false, resolve_bound: false };
    if (want.operation)
        f.operation_matches = false;
    if (want.nonce)
        f.nonce_matches = false;
    if (!r || typeof r !== "object" || Array.isArray(r))
        return { ok: false, why: ["no receipt: CrawlCheck sent " + (r === null || r === undefined ? "nothing" : typeof r)], fields: f };
    f.kind_ok = r.kind === "crawlcheck-decision" && r.v === 1;
    if (!f.kind_ok)
        why.push("not a v1 decision receipt (kind " + r.kind + ", v " + r.v + ")");
    const wd = normalizeDomain(want.domain);
    f.domain_matches = !!wd && normalizeDomain(r.domain) === wd;
    if (!f.domain_matches)
        why.push("the receipt is for " + r.domain + ", not " + want.domain);
    f.action_matches = String(r.action) === String(want.action);
    if (!f.action_matches)
        why.push("the receipt is for action " + r.action + ", not " + want.action);
    if (want.operation) {
        f.operation_matches = canon(r.operation ?? null) === canon(want.operation);
        if (!f.operation_matches)
            why.push(r.operation ? "the receipt is for another operation (" + canon(r.operation).slice(0, 120) + ")" : "the receipt is not scoped to an operation, and this request named one");
    }
    if (want.nonce) {
        f.nonce_matches = r.nonce === want.nonce;
        if (!f.nonce_matches)
            why.push(r.nonce ? "the receipt carries another request's nonce (replayed)" : "the receipt does not carry the nonce this request sent");
    }
    const now = want.now ?? Date.now(), skew = Math.min(Math.max(Number(r.clock_skew_s) || 0, 0), MAX_CLOCK_SKEW_S) * 1000;
    const at = Date.parse(r.decided_at), exp = Date.parse(r.expires_at);
    if (!isFinite(at) || !isFinite(exp))
        why.push("decided_at or expires_at missing");
    else {
        f.times_present = true;
        f.not_expired = !(now > exp + skew);
        if (!f.not_expired)
            why.push("expired at " + r.expires_at);
        f.not_future = !(at > now + skew);
        if (!f.not_future)
            why.push("decided in the future (" + r.decided_at + "): check the clock");
        const max = ACTION_MAX_LIFETIME_S[String(want.action)];
        if (max === undefined)
            why.push("unknown action " + want.action);
        else {
            f.lifetime_ok = !(exp - at > max * 1000 + 1000);
            if (!f.lifetime_ok)
                why.push("valid for " + Math.round((exp - at) / 1000) + " s; a " + want.action + " receipt may last at most " + max + " s");
        }
    }
    f.decision_known = DECISIONS.indexOf(r.decision) >= 0;
    if (!f.decision_known)
        why.push("unknown decision " + r.decision);
    f.resolve_bound = !!(r.resolve && /^[0-9a-f]{64}$/.test(String(r.resolve.sha256 || "")));
    if (!f.resolve_bound)
        why.push("the receipt names no resolve answer");
    return { ok: why.length === 0, why, fields: f };
}
/** Headers guardedFetch still sends after a redirect leaves the origin the caller named. Everything else stays behind. */
export const GUARDED_SAFE_HEADERS = ["accept", "accept-language", "accept-encoding", "user-agent", "cache-control", "pragma"];
export const LOG_ID = L.LOG_ID;
/** A new, empty transparency-log store (plain JSON: persist it between runs). */
export const newLogStore = L.newLogStore;
/** Check one signed tree head against the store and keep it. Pass publishedKids or keyPolicy: a head that is not signed by a published key is invalid and is not kept. A fork carries both contradicting signed heads. */
export const logObserve = L.logObserve;
/** Check the head inside a Resolve answer (transparency.sth), if it carries one. */
export const logObserveAnswer = L.logObserveAnswer;
/** The signed heads a store holds, newest first: what a client sends its peers. */
export const logHeads = L.logHeads;
/** Gossip: check another client's heads against this store. */
export const logGossip = L.logGossip;
/** Re-check a saved store against CrawlCheck's keys: forks and heads that are not signed by a published key are dropped. */
export const logPrune = L.logPrune;
/** Verify the outside witness's co-signature: a GitHub OIDC JWT (RS256) whose audience is crawlcheck-sth:<head sha256>. */
export const verifyWitnessToken = L.verifyWitnessToken;
export const GITHUB_OIDC_JWKS = "https://token.actions.githubusercontent.com/.well-known/jwks";
/** Parse a ccr1 record (CrawlCheck-Staple header value or <domain>._v.crawlcheck.io TXT). */
export const parseStaple = S.parseStaple;
/** The CrawlCheck-Staple header of a response (fetch Response, Headers or a plain header map), or null. */
export const stapleFromResponse = S.stapleFromResponse;
/** Verify a staple offline: published key, signature, the record names opts.host (or a parent), fresh_until in the future. Expired or foreign staples are never valid. */
export const stapleCheck = S.stapleCheck;
/** A new, empty revocation store. */
export const newRevocationStore = R.newRevocationStore;
/** Apply a VERIFIED crawlcheck-revocations document (full list or ?since= delta) to a store. */
export const applyRevocations = R.applyRevocations;
/** The entry that revokes this domain (or a parent domain) for this action, or null. Offline. */
export const revokedFor = R.revokedFor;
/** Thrown by the hooks when a connect or tools/call is refused; the request was never sent. */
export const McpPreflightRefused = M.McpPreflightRefused;
/** The two hooks (beforeConnect, beforeToolCall) plus afterConnect for lockfiles, for any MCP client stack. */
export const mcpPreflight = M.mcpPreflight;
/** Wrap an MCP client (the official @modelcontextprotocol/sdk Client, or anything with connect(transport) and callTool(params)) so both run the preflight first. Returns the same client with client.preflight set. */
export const withPreflight = M.withPreflight;
/** The server URL a transport will talk to, if it exposes one (Streamable HTTP and SSE transports do). */
export const transportUrl = M.transportUrl;
const dpB64u = (b) => { const u = b instanceof Uint8Array ? b : new Uint8Array(b); let s = ""; for (let i = 0; i < u.length; i++)
    s += String.fromCharCode(u[i]); return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, ""); };
const dpSubtle = () => { const c = globalThis.crypto; if (!c || !c.subtle)
    throw new Error("DPoP needs WebCrypto (globalThis.crypto.subtle): Node 20+ and every current browser have it"); return c.subtle; };
const dpUuid = () => { const c = globalThis.crypto; if (c && typeof c.randomUUID === "function")
    return c.randomUUID(); const b = new Uint8Array(16); c.getRandomValues(b); return dpB64u(b); };
/** Make a DPoP key: ES256 (P-256, default) or EdDSA (Ed25519). The private key is created non-extractable and never leaves this object. */
export async function dpopKey(alg = "ES256") {
    const sub = dpSubtle();
    const gen = alg === "ES256" ? { name: "ECDSA", namedCurve: "P-256" } : { name: "Ed25519" };
    const sig = alg === "ES256" ? { name: "ECDSA", hash: "SHA-256" } : { name: "Ed25519" };
    const kp = await sub.generateKey(gen, false, ["sign", "verify"]);
    const j = await sub.exportKey("jwk", kp.publicKey);
    const publicJwk = alg === "ES256" ? { kty: "EC", crv: j.crv, x: j.x, y: j.y } : { kty: "OKP", crv: j.crv, x: j.x };
    const tp = alg === "ES256" ? JSON.stringify({ crv: j.crv, kty: "EC", x: j.x, y: j.y }) : JSON.stringify({ crv: j.crv, kty: "OKP", x: j.x });
    const jkt = dpB64u(await sub.digest("SHA-256", new TextEncoder().encode(tp)));
    const enc = (o) => dpB64u(new TextEncoder().encode(JSON.stringify(o)));
    return {
        alg, publicJwk, jkt,
        async proof(method, url, accessToken) {
            const u = new URL(url);
            const htu = u.protocol + "//" + u.host + u.pathname;
            const claims = { jti: dpUuid(), htm: method.toUpperCase(), htu, iat: Math.floor(Date.now() / 1000) };
            if (accessToken)
                claims.ath = dpB64u(await sub.digest("SHA-256", new TextEncoder().encode(accessToken)));
            const si = enc({ typ: "dpop+jwt", alg, jwk: publicJwk }) + "." + enc(claims);
            return si + "." + dpB64u(await sub.sign(sig, kp.privateKey, new TextEncoder().encode(si)));
        },
    };
}
/** Step 3 of the OAuth flow (https://crawlcheck.io/docs/api#oauth): exchange an authorization code for an access token.
 * With `dpop`, the token comes back bound to that key (token_type "DPoP"); pass the same key to new CrawlCheck({ accessToken, dpop }). */
export async function exchangeCode(o) {
    const base = (o.base ?? "https://crawlcheck.io").replace(/\/+$/, ""), url = base + "/oauth/token", f = o.fetch ?? globalThis.fetch;
    const h = { "content-type": "application/x-www-form-urlencoded", accept: "application/json" };
    if (o.dpop)
        h["dpop"] = await o.dpop.proof("POST", url);
    if (o.idempotencyKey)
        h["idempotency-key"] = o.idempotencyKey;
    const body = new URLSearchParams({ grant_type: "authorization_code", client_id: o.clientId, code: o.code, redirect_uri: o.redirectUri, code_verifier: o.codeVerifier }).toString();
    const r = await f(url, { method: "POST", headers: h, body });
    const t = await r.text();
    let j;
    try {
        j = JSON.parse(t);
    }
    catch {
        j = t;
    }
    if (!r.ok)
        throw new CrawlCheckError(r.status, "/oauth/token", j);
    if (o.dpop && j.token_type !== "DPoP")
        throw new Error("CrawlCheck returned a " + j.token_type + " token although a DPoP proof was sent");
    return j;
}
export class CrawlCheckError extends Error {
    status;
    body;
    path;
    constructor(status, path, body) {
        const m = body && typeof body === "object" ? (body.error?.message ?? body.error ?? body.message) : null;
        super("CrawlCheck " + path + " answered " + status + (m ? ": " + (typeof m === "string" ? m : JSON.stringify(m)) : ""));
        this.name = "CrawlCheckError";
        this.status = status;
        this.body = body;
        this.path = path;
    }
    /** true when the answer was "this needs a licence for the domain (or the owner's session)". */
    get locked() { return this.status === 403; }
}
export class CrawlCheck {
    base;
    key;
    token;
    dpop;
    f;
    extra;
    /** The transparency-log store this client checks every signed tree head against. Persist it (JSON) between runs. */
    log;
    /** The signed revocation list this client holds. Persist it (JSON) between runs; syncRevocations() keeps it current. */
    revocations;
    /** Private mode (ClientOptions.privateLookups). */
    privateLookups;
    constructor(opts = {}) {
        this.base = (opts.base ?? "https://crawlcheck.io").replace(/\/+$/, "");
        this.key = opts.key;
        this.token = opts.accessToken;
        this.dpop = opts.dpop;
        this.extra = opts.headers ?? {};
        this.log = opts.logStore ?? newLogStore();
        this.revocations = opts.revocationStore ?? newRevocationStore();
        this.privateLookups = !!opts.privateLookups;
        const f = opts.fetch ?? globalThis.fetch;
        if (typeof f !== "function")
            throw new Error("no fetch available: pass { fetch } (Node 18+ and every browser have one)");
        const tm = opts.timeoutMs ?? 30000;
        // 1.16.1: no request waits for ever. The timer covers the wait for the response; the signal also stops a body that stalls.
        this.f = !(tm > 0) ? f.bind(globalThis) : ((u, i) => new Promise((res, rej) => {
            const ac = new AbortController();
            const t = setTimeout(() => { rej(Object.assign(new Error("CrawlCheck did not answer within " + tm + " ms"), { name: "TimeoutError" })); try {
                ac.abort();
            }
            catch { } }, tm);
            if (i && i.signal) {
                if (i.signal.aborted)
                    ac.abort();
                else
                    i.signal.addEventListener("abort", () => ac.abort(), { once: true });
            }
            Promise.resolve().then(() => f.call(globalThis, u, Object.assign({}, i || {}, { signal: ac.signal }))).then((v) => { clearTimeout(t); res(v); }, (e) => { clearTimeout(t); rej(e); });
        }));
    }
    /** Any documented GET, typed from the OpenAPI document: client.get("/api/explain", { domain: "example.com" }). */
    async get(path, query) {
        return this.req("GET", path, query);
    }
    /** Any documented POST, typed from the OpenAPI document. */
    async post(path, body, query) {
        return this.req("POST", path, query, body);
    }
    // ── read before acting ──
    /** The signed ResolveV1 answer: crawl policy, delivery, machine files, capabilities, entity, findings, freshness and a decision per action. */
    async resolve(domain) {
        if (this.privateLookups) { // only the hash prefix leaves this process
            const p = await this.resolvePrivate(domain);
            if (!p.ready)
                throw new CrawlCheckError(503, "/api/v1/resolve-prefix", { error: p.why || "the prefix index is not built yet" });
            if (!p.found)
                throw new CrawlCheckError(404, "/api/v1/resolve-prefix", { error: "CrawlCheck holds no public measurement of " + domain + "; in private mode the domain is never sent, so no just-in-time answer is made" });
            if (!p.accepted)
                throw new CrawlCheckError(502, "/api/v1/resolve-prefix", { error: "the answer in the bucket did not verify: " + (p.verification ? p.verification.summary : "no verification") });
            await this.observeAnswer(p.answer);
            return p.answer;
        }
        const a = await this.get("/api/v1/resolve", { domain });
        await this.observeAnswer(a); // a head that contradicts one this client already holds is recorded in this.log.forks
        return a;
    }
    kidCache = null;
    /** The key ids CrawlCheck publishes (/.well-known/http-message-signatures-directory), cached for an hour. */
    async publishedKids() {
        if (this.kidCache && Date.now() - this.kidCache.at < 3600e3)
            return this.kidCache.kids;
        const r = await this.f(this.base + "/.well-known/http-message-signatures-directory", { headers: { accept: "application/json" } });
        const j = await r.json();
        const kids = ((j && j.keys) || []).map((k) => k.kid).filter(Boolean);
        this.kidCache = { at: Date.now(), kids };
        return kids;
    }
    /**
     * The verdict for a domain, preferring a valid staple the site sent (opts.staple, or opts.response's CrawlCheck-Staple
     * header): no request to CrawlCheck is made when the staple verifies. An expired, foreign or invalid staple is ignored
     * and the signed answer is fetched instead; source says which was used and staple says why.
     */
    async resolveFor(domain, opts = {}) {
        const rec = opts.staple || (opts.response ? stapleFromResponse(opts.response) : null);
        let chk = null;
        if (rec) {
            let kids = [];
            try {
                kids = await this.publishedKids();
            }
            catch {
                kids = [];
            }
            chk = await stapleCheck(rec, { host: normalizeDomain(domain), publishedKids: kids });
            if (chk.valid && chk.decisions)
                return { source: "staple", decisions: chk.decisions, staple: chk };
        }
        const a = await this.resolve(domain);
        const act = (k) => (a && a.actions && a.actions[k] && a.actions[k].decision) || null;
        return { source: "network", decisions: { read: act("read"), cite: act("cite"), connect: act("connect"), transact: act("transact") }, staple: chk, answer: a };
    }
    /** Up to 100 domains in one call; each answer is a full signed ResolveV1 document. */
    async resolveBatch(domains) {
        const r = await this.post("/api/v1/resolve", { domains });
        for (const a of (r && r.answers) || [])
            await this.observeAnswer(a);
        return r;
    }
    /** Split-view check: the current head, GitHub's witness co-signature on the last witnessed head, and the chain from it down to every head this client holds. Reports the heads it holds to /api/v1/log/gossip unless report is false. */
    async logCheck(opts = {}) {
        const kids = await this.publishedKeyIds(), ko = await this.logKeyOptions();
        return L.logCheck(this.log, (p) => this.req("GET", p), { publishedKids: kids, keyPolicy: ko.keyPolicy, maxWalk: opts.maxWalk, maxUnwitnessedMinutes: opts.maxUnwitnessedMinutes,
            fetchJwks: async () => { const r = await this.f(GITHUB_OIDC_JWKS); return r.ok ? r.json() : null; },
            post: opts.report === false ? undefined : (p, b) => this.req("POST", p, undefined, b) });
    }
    /** Check heads another client sent (logHeads on their side) against this client's store. */
    async logGossip(sths) {
        const g = await logGossip(this.log, sths, await this.logKeyOptions());
        for (const r of g.results)
            if (r.state === "invalid")
                this.noteIgnored(r, r.why);
        return g;
    }
    /** Log heads this client was shown and did not keep, newest last (at most 50): not signed by a key CrawlCheck publishes for log heads, or not a head at all. They are never stored and never count as a fork. */
    logIgnored = [];
    noteIgnored(h, why) { this.logIgnored.push({ batch: h && Number.isInteger(h.batch) ? h.batch : null, sha256: h && typeof h.sha256 === "string" ? h.sha256 : null, why: why || "not a head CrawlCheck signed", at: new Date().toISOString() }); if (this.logIgnored.length > 50)
        this.logIgnored.shift(); }
    /** What a log head must be signed with before this client keeps it: the published signing policy, or (when the directory cannot be read) the policy for the key ids this release ships. A head is never kept on its own word. */
    async logKeyOptions() { try {
        return { keyPolicy: await this.publishedKeyPolicy() };
    }
    catch {
        return { keyPolicy: pinnedKeyPolicy() };
    } }
    async observeAnswer(a) {
        const t = a && a.transparency;
        if (!t || t.state !== "included" || !t.sth)
            return;
        try {
            const r = await logObserveAnswer(this.log, a, await this.logKeyOptions());
            if (r.state === "invalid")
                this.noteIgnored(t.sth, r.why);
        }
        catch { /* an unreadable head is not kept */ }
    }
    /**
     * Fetch the signed revocation list (a ?since= delta when the store already holds one), verify it (integrity and a
     * published signing key) and apply it. A delta that no longer reaches back is replaced by the full list. Nothing is
     * applied from a document that does not verify. Call it on a timer (poll_seconds, 60) and before going offline.
     */
    async syncRevocations(opts = {}) {
        const st = this.revocations;
        const get = async (since) => (await this.req("GET", "/api/v1/revocations", since ? { since } : undefined));
        let doc = await get(opts.full || !st.generated_at ? null : st.generated_at);
        const verify = async (d) => this.verifyDocument(d, true);
        let v = await verify(doc);
        if (!v.accepted)
            return { applied: false, full: false, added: 0, removed: 0, reason: "the revocation list did not verify: " + v.summary, total: Object.keys(st.revoked).length, generated_at: st.generated_at, verification: v };
        let r = applyRevocations(st, doc);
        if (!r.applied && doc && doc.since) {
            doc = await get(null);
            v = await verify(doc);
            if (!v.accepted)
                return { applied: false, full: true, added: 0, removed: 0, reason: "the full revocation list did not verify: " + v.summary, total: Object.keys(st.revoked).length, generated_at: st.generated_at, verification: v };
            r = applyRevocations(st, doc);
        }
        return Object.assign({}, r, { total: Object.keys(st.revoked).length, generated_at: st.generated_at, verification: v });
    }
    /** The policy engine: a signed decision receipt (allow | warn | require_confirmation | block | unsupported). A policy can only make the decision stricter. */
    async preflight(domain, action = "read", opts = {}) {
        const b = { domain, action };
        if (opts.agent)
            b.agent = opts.agent;
        if (opts.template)
            b.template = opts.template;
        if (opts.policy)
            b.policy = opts.policy;
        if (opts.nonce)
            b.nonce = opts.nonce;
        if (opts.operation)
            b.operation = opts.operation;
        if (opts.mcp && opts.mcp.url)
            b.mcp = (opts.mcp.tools_sha256 ? { url: opts.mcp.url, tools_sha256: opts.mcp.tools_sha256 } : { url: opts.mcp.url });
        return this.post("/api/v1/preflight", b);
    }
    kpCache = null;
    /** the key directory and rotation record, read now (cached 10 minutes), as the signing policy reads them. */
    async publishedKeyPolicy() {
        if (this.kpCache && Date.now() - this.kpCache.at < 600e3)
            return this.kpCache.kp;
        const d = await this.req("GET", "/.well-known/http-message-signatures-directory");
        let rot = null;
        try {
            const r = await this.f(this.base + "/.well-known/security-key-rotation.json", { headers: { accept: "application/json" } });
            if (r.ok)
                rot = await r.json();
        }
        catch {
            rot = null;
        }
        const kp = Object.assign(await keyPolicyFrom(d, rot), { read_at: new Date().toISOString(), source: "online" });
        this.kpCache = { at: Date.now(), kp };
        return kp;
    }
    /** Verify a signed document here. With onlineKeys (default), its signing key must also be in the published directory and the signing policy must accept it. */
    async verifyDocument(doc, onlineKeys = true) {
        const kp = onlineKeys ? await this.publishedKeyPolicy() : null;
        const v = withTrust(await V.verifyDataDoc(doc), doc?.signature?.kid, kp ? kp.kids : null, V.relatedKids(doc));
        return kp && doc?.signature ? applyKeyPolicy(v, doc, kp) : v;
    }
    /**
     * Preflight, verify the receipt, check it is for THIS operation, and decide. Proceeds on allow; warn only with allowWarn;
     * require_confirmation only if confirm() says yes; block, unsupported and every failure never (fail closed: an error,
     * an unreachable CrawlCheck, a malformed, foreign, expired, replayed or out-of-scope receipt all return proceed false
     * with why[]). Passes the acceptance suite at https://crawlcheck.io/spec/guard
     * Every result carries failure_class (null when it proceeds; otherwise one of GUARD_FAILURE_CLASSES). With
     * opts.mode "observe" the same checks run and are reported (would_proceed, failure_class, why) and nothing is refused.
     */
    async guard(domain, action = "read", opts = {}) {
        const mode = guardMode(opts.mode);
        const g = await this.guardDecide(domain, action, opts);
        g.failure_class = g.proceed ? null : guardFailureClassOf(g); // guardDecide names the class itself where the result alone cannot tell
        g.mode = mode;
        g.enforced = mode !== "observe";
        g.would_proceed = g.proceed;
        if (mode === "observe")
            g.proceed = true; // observe: checked and reported, never refused. header stays null unless the receipt was accepted.
        if (opts.onRecord) {
            try {
                await opts.onRecord(g);
            }
            catch { /* a failing recorder never changes the result */ }
        }
        return g;
    }
    async guardDecide(domain, action, opts) {
        const nonce = opts.nonce || randomNonce();
        let scope = null;
        const no = (why, receipt = null, verification = null) => ({ proceed: false, receipt, verification, header: null, why, acceptance: receipt && scope ? acceptanceOf(receipt, verification, scope, { allowWarn: !!opts.allowWarn }) : null });
        const rv = revokedFor(this.revocations, normalizeDomain(domain) || domain, action); // refused offline, before any request
        if (rv)
            return Object.assign(no([rv.domain + " is on CrawlCheck's signed revocation list for " + action + " (" + (rv.causes.join(", ") || rv.state || "revoked") + (rv.since ? ", since " + rv.since : "") + "; list of " + this.revocations.generated_at + ")"]), { revoked: rv });
        let receipt;
        try {
            receipt = await this.preflight(domain, action, Object.assign({}, opts, { nonce }));
        }
        catch (e) {
            return Object.assign(no(["CrawlCheck did not give a decision: " + (e?.message || e)]), { failure_class: (/^(TimeoutError|AbortError)$/.test(String(e?.name)) || /timed? ?out|abort/i.test(String(e?.message || e)) ? "check_timeout" : "service_unavailable") });
        }
        // A fork counts only when both of its heads are signed by a published key (a store saved by an earlier release may hold unchecked ones).
        if (this.log.forks.some((f) => f.issuer_checked !== true)) {
            try {
                await logPrune(this.log, await this.logKeyOptions());
            }
            catch { /* left as it is: refused below */ }
        }
        if (this.log.forks.length)
            return Object.assign(no(["the transparency log has shown this client two histories (split view)"], receipt), { split_view: this.log.forks.slice() });
        scope = checkDecision(receipt, { domain, action, nonce, now: opts.now, operation: opts.operation });
        if (!receipt || typeof receipt !== "object")
            return Object.assign(no(scope.why), { failure_class: "response_malformed" });
        const online = opts.onlineKeys ?? true;
        if (!online && !opts.keyPolicy && !(Array.isArray(opts.publishedKids) && opts.publishedKids.length))
            return Object.assign(no(["onlineKeys is false and no keyPolicy or publishedKids were pinned: the signer cannot be checked"], receipt), { failure_class: "key_unknown" });
        let verification;
        try {
            const kp = online ? await this.publishedKeyPolicy() : opts.keyPolicy || null; // purpose, retired and compromised keys, not only "published"
            verification = withTrust(await V.verifyDataDoc(receipt), receipt?.signature?.kid, kp ? kp.kids : opts.publishedKids, V.relatedKids(receipt));
            if (kp)
                verification = applyKeyPolicy(verification, receipt, kp);
            else
                verification = V.applyPinnedPurpose(verification, receipt, opts.publishedKids); // key ids only: the purposes of the ids this release knows still apply
        }
        catch (e) {
            return no(["the receipt could not be verified: " + (e?.message || e)].concat(scope.why), receipt);
        }
        const why = scope.why.slice();
        if (!verification.integrity_valid)
            why.push("integrity failed: " + verification.checks.filter((c) => c.ok === false).map((c) => c.id).join(", "));
        if (verification.issuer_trusted !== true)
            why.push("signed by a key that is not in CrawlCheck's published key directory");
        else if (verification.key_policy_valid === false)
            why.push("the signing policy rejects this key for a decision receipt: " + (verification.checks.find((c) => c.id === "key_purpose") || {}).why);
        else if (verification.key_policy_code === "purpose_unknown")
            why.push("the receipt is signed by a listed key whose purpose this release does not know, so it cannot tell a decision key from any other: pass keyPolicy instead of publishedKids");
        if (why.length)
            return no(why, receipt, verification);
        const d = receipt.decision;
        let proceed = d === "allow" || (d === "warn" && !!opts.allowWarn), confirmed = null;
        if (d === "require_confirmation") {
            if (opts.confirm) {
                try {
                    proceed = confirmed = (await opts.confirm(receipt)) === true;
                }
                catch {
                    proceed = confirmed = false;
                }
            }
        }
        if (!proceed)
            why.push(d === "warn" ? "decision is warn and allowWarn is not set" : d === "require_confirmation" ? (opts.confirm ? "a human did not confirm" : "decision is require_confirmation and no confirm() was given") : "decision is " + d);
        const acceptance = acceptanceOf(receipt, verification, scope, { allowWarn: !!opts.allowWarn, confirmed });
        return { proceed: proceed && acceptance.accepted, receipt, verification, header: proceed && acceptance.accepted ? receiptHeader(receipt) : null, why, acceptance };
    }
    /**
     * fetch() with the check where the action runs: guard() before the first request, and again before every redirect hop
     * to a new domain. The site is contacted only after its domain proceeds; a refused hop is never requested. Redirects
     * are followed by hand (GET/HEAD only), to http(s) only, at most maxHops (10). The receipt header is sent only to the
     * domain it names. In a browser a cross-origin redirect hides its target, so it is refused rather than followed blind.
     * The result and every hop carry failure_class. With opts.mode "observe" a hop the guard would refuse is recorded
     * (would_proceed false, failure_class, why) and requested anyway, without a receipt header; a URL or redirect that
     * cannot be checked at all (fetch_refused) is refused in both modes.
     */
    async guardedFetch(url, opts = {}) {
        const action = opts.action ?? "read", max = opts.maxHops ?? 10, f = opts.fetch ? opts.fetch.bind(globalThis) : this.f;
        const init = Object.assign({}, opts.init || {}), method = String(init.method || "GET").toUpperCase();
        const hops = [], seen = new Map(), mode = guardMode(opts.mode);
        let cur = url, origin0 = "";
        try {
            origin0 = new URL(url).origin;
        }
        catch {
            origin0 = "";
        }
        // The result, with the class: the first hop enforce would have refused, else fetch_refused for a refusal made here.
        const out = (proceed, response, why, local = false) => {
            const bad = hops.find((h) => h.would_proceed === false);
            return { proceed, response, url: cur, hops, why, failure_class: bad ? bad.failure_class ?? null : local ? "fetch_refused" : null, mode, enforced: mode !== "observe", would_proceed: !bad && !local };
        };
        for (let n = 0; n <= max; n++) {
            let u;
            try {
                u = new URL(cur);
            }
            catch {
                return out(false, null, ["not a URL: " + cur], true);
            }
            if (u.protocol !== "https:" && u.protocol !== "http:")
                return out(false, null, ["refused a " + u.protocol + " URL"], true);
            const dom = normalizeDomain(u.hostname);
            if (!dom)
                return out(false, null, ["not a public domain name: " + u.hostname], true);
            const op = { method: method, url: cur }; // each hop's receipt names that exact request
            let g = seen.get(method + " " + cur);
            if (!g) {
                g = await this.guard(dom, action, Object.assign({}, opts, { operation: op }));
                seen.set(method + " " + cur, g);
            }
            const hop = { url: cur, domain: dom, proceed: g.proceed, decision: g.receipt ? String(g.receipt.decision) : null, why: g.why, failure_class: g.failure_class !== undefined ? g.failure_class : g.proceed ? null : guardFailureClassOf(g), would_proceed: g.would_proceed ?? g.proceed };
            hops.push(hop);
            if (!g.proceed)
                return out(false, null, [dom + ": " + (g.why.join("; ") || "refused")]);
            // hdr1 (1.15.2): the caller's headers belong to the origin the caller named. On any other origin (host, scheme or
            // port) only a short allowlist travels, so an Authorization or Cookie header never follows a redirect to someone else.
            const sameOrigin = u.origin === origin0;
            const h = new Headers();
            new Headers(init.headers || {}).forEach((v, k) => { if (sameOrigin || GUARDED_SAFE_HEADERS.includes(k.toLowerCase()))
                h.set(k, v); });
            if (g.header)
                for (const [k, v] of Object.entries(g.header))
                    h.set(k, v);
            const res = await f(cur, Object.assign({}, init, { headers: h, redirect: "manual" }));
            hop.status = res.status;
            if (res.type === "opaqueredirect")
                return out(false, null, ["the runtime hid the redirect target, so it cannot be checked"], true);
            const loc = res.headers.get("location");
            if (![301, 302, 303, 307, 308].includes(res.status) || !loc)
                return out(true, res, []);
            if (method !== "GET" && method !== "HEAD")
                return out(true, res, ["redirect not followed for " + method]);
            try {
                cur = new URL(loc, cur).toString();
            }
            catch {
                return out(false, null, ["unreadable redirect target " + loc], true);
            }
        }
        return out(false, null, ["more than " + max + " redirects"], true);
    }
    /** Look a domain up without sending it: only the first prefixLen hex characters of sha256(domain) leave this process (one more character per 413, up to 8). found false with ready true means no public measurement. */
    /** Make a signed lockfile for an MCP server (CrawlCheck reads tools/list; no tool is called). Save it; check with checkLock before every connect. */
    /** One signed verdict on a business fact (phone, address, hours, service_area) against what the business publishes: GET /api/v1/field-check. */
    async fieldCheck(domain, field, value) { return this.req("GET", "/api/v1/field-check", { domain: normalizeDomain(domain), field, value }); }
    async mcpLock(url) { return this.req("GET", "/api/v1/mcp/lock", { url }); }
    /** Read the server's tools now (through CrawlCheck) and compare with a lockfile; the answer is signed. For a fully offline check, list the tools yourself and call checkLock. */
    async mcpLockCheck(lock, url) { return this.req("POST", "/api/v1/mcp/lock/check", undefined, { lock, url: url ?? lock?.server?.url ?? undefined }); }
    /** Tool-poisoning scan of a server URL or a tool list. */
    async mcpScan(target) { return (typeof target === "string" ? this.req("GET", "/api/v1/mcp/scan", { url: target }) : this.req("POST", "/api/v1/mcp/scan", undefined, { tools: target })); }
    async resolvePrivate(domain, prefixLen = 2) {
        const d = normalizeDomain(domain);
        if (!d)
            throw new Error("not a domain name: " + domain);
        if (prefixLen < 2 || prefixLen > 8)
            throw new Error("prefixLen must be 2 to 8");
        const h = await sha256Hex(d);
        let r;
        // a 413 means more than 100 measured domains share the prefix (the corpus grows); send one more hex character and
        // try again, up to 8. Each extra character halves the bucket twice and still never names the domain.
        for (let n = prefixLen;; n++) {
            try {
                r = await this.req("GET", "/api/v1/resolve-prefix/" + h.slice(0, n));
                break;
            }
            catch (e) {
                if (e instanceof CrawlCheckError && e.status === 503)
                    return { found: false, ready: false, in_bucket: null, answer: null, verification: null, accepted: false, why: "the prefix index is not built yet" };
                if (e instanceof CrawlCheckError && e.status === 413 && n < 8)
                    continue;
                throw e;
            }
        }
        const hit = (r.answers || []).find((a) => a.domain_sha256 === h);
        if (!hit)
            return { found: false, ready: true, in_bucket: r.in_bucket ?? null, answer: null, verification: null, accepted: false };
        const verification = await this.verifyDocument(hit.answer);
        return { found: true, ready: true, in_bucket: r.in_bucket ?? null, answer: hit.answer, verification, accepted: !!verification.accepted && normalizeDomain(hit.answer.domain) === d };
    }
    /** For sites: check a CrawlCheck-Receipt header received with a request to host. accept only when the receipt is held, names host, has not expired, decided allow or warn, and verifies with a published key. */
    async checkReceiptHeader(headerValue, host) {
        const m = String(headerValue || "").match(/sha256=([0-9a-fA-F]{64})/) || String(headerValue || "").trim().match(/^([0-9a-fA-F]{64})$/);
        if (!m)
            return { accept: false, why: "no receipt digest in the header", check: null, verification: null };
        const sha = m[1].toLowerCase(), h = normalizeDomain(host);
        let r;
        try {
            r = await this.req("GET", "/api/v1/decisions/" + sha, { host: h });
        }
        catch (e) {
            if (e instanceof CrawlCheckError && e.status === 404)
                return { accept: false, why: "CrawlCheck holds no receipt with that digest", check: e.body, verification: null };
            throw e;
        }
        const rc = r.receipt || {}, verification = await this.verifyDocument(rc);
        return { accept: !!r.accept && !!verification.accepted && rc.sha256 === sha && normalizeDomain(rc.domain) === h, why: r.reason, check: r, verification };
    }
    /** Signed change feed (what changed since a time, optionally for one domain). */
    changes(q = {}) { return this.get("/api/v1/changes", q); }
    /** Report what happened after acting. Outcomes are kept apart from the signed record and never rewrite it. */
    outcome(body) { return this.post("/api/v1/outcome", body); }
    /** The registry record (RDAP) and lifecycle of a domain. */
    domain(domain) { return this.get("/api/v1/domain", { domain }); }
    // ── the records ──
    /** The whole observation in one shape: findings (gated like the site), trust, freshness, score ledger, evidence links. */
    machineRecord(q) { return this.get("/api/v1/machine-record", q); }
    /** Scan a domain now (free lane without a key; the licensed lane with one). */
    scan(domain) { return this.post("/api/v1/scan", { domain }); }
    /** A stored report by id, in the public v1 shape. */
    async report(id) { return this.req("GET", "/r/" + encodeURIComponent(id) + ".json"); }
    // ── why ──
    explain(q) { return this.get("/api/explain", q); }
    impact(q) { return this.get("/api/impact", q); }
    whatIf(q) { return this.get("/api/whatif", q); }
    locate(q) { return this.get("/api/locate", q); }
    // ── proof ──
    /** Every server-side verifier on one record. */
    verify(id) { return this.get("/api/verify", { id }); }
    /** The evidence bundle (anonymous: subject and leaves withheld; with a licence for the domain: complete). */
    bundle(id) { return this.get("/api/bundle", { id, download: "0" }); }
    /** Download the bundle and verify it here, with the offline verifier: no trust in the API's own answer. */
    async verifyOffline(id) { const b = await this.bundle(id); return withTrust(await verifyBundle(b), b?.manifest?.signature?.kid, await this.publishedKeyIds()); }
    /** A signed remediation receipt by its id (rc1:…). */
    async receipt(id) { const r = await this.get("/api/receipt", { id }); return r.receipt; }
    /** Fetch a receipt and verify its hash and signature here. key_published stays null offline: compare the key id with publishedKeyIds(). */
    async verifyReceiptOffline(id) { const rc = await this.receipt(id); return withTrust(await verifyReceipt(rc), rc?.signature?.kid, await this.publishedKeyIds()); }
    /** The observer's published Ed25519 key ids (RFC 7638 thumbprints), to close the one check a verifier cannot do offline. */
    async publishedKeyIds() {
        const d = await this.req("GET", "/.well-known/http-message-signatures-directory");
        const out = [];
        for (const k of (d?.keys ?? [])) {
            if (!k?.x)
                continue;
            const h = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(JSON.stringify({ crv: k.crv, kty: k.kty, x: k.x }))));
            let s = "";
            for (const b of h)
                s += String.fromCharCode(b);
            out.push(btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, ""));
        }
        return out;
    }
    receipts(domain) { return this.get("/api/receipts", { domain }); }
    // ── the suite ──
    /** Run the published conformance fixtures through THIS package's verifier. Every result must be ok. */
    async conformance() {
        const ix = await this.req("GET", "/conformance/index.json");
        const results = [];
        for (const f of ix.fixtures) {
            const doc = await this.req("GET", new URL(f.file).pathname + new URL(f.file).search);
            const res = f.kind === "receipt" ? await verifyReceipt(doc) : await verifyBundle(doc);
            const got = {};
            for (const c of res.checks)
                got[c.id] = c.ok;
            const diffs = Object.keys(f.expected.checks).filter((k) => got[k] !== f.expected.checks[k]).map((k) => k + " expected " + f.expected.checks[k] + " got " + got[k]);
            if (res.verified !== f.expected.verified)
                diffs.push("verified expected " + f.expected.verified + " got " + res.verified);
            results.push({ name: f.name, group: f.group, ok: diffs.length === 0, diffs, must_reject: f.must_reject ?? null });
        }
        return { ok: results.every((r) => r.ok), results, built_at: ix.built_at, verifier_sha256: ix.verifier.sha256 };
    }
    async req(method, path, query, body) {
        const u = new URL(path, this.base + "/");
        if (query)
            for (const [k, v] of Object.entries(query))
                if (v !== undefined && v !== null)
                    u.searchParams.set(k, Array.isArray(v) ? v.join(",") : String(v));
        const h = Object.assign({ accept: "application/json" }, this.extra);
        if (this.key)
            h["x-crawlcheck-key"] = this.key;
        else if (this.token && this.dpop) {
            h["authorization"] = "DPoP " + this.token;
            h["dpop"] = await this.dpop.proof(method, u.toString(), this.token);
        }
        else if (this.token)
            h["authorization"] = "Bearer " + this.token;
        if (body !== undefined)
            h["content-type"] = "application/json";
        const r = await this.f(u.toString(), { method, headers: h, body: body === undefined ? undefined : JSON.stringify(body) });
        const t = await r.text();
        let j;
        try {
            j = t ? JSON.parse(t) : null;
        }
        catch {
            j = t;
        }
        if (!r.ok)
            throw new CrawlCheckError(r.status, u.pathname, j);
        return j;
    }
}
const AT_ACTIONS = ["read", "cite", "connect", "transact", "administer"];
function atDomain(v) { const s = String(v ?? "").trim(); try {
    return normalizeDomain(/^[a-z][a-z0-9+.-]*:\/\//i.test(s) ? new URL(s).hostname : s);
}
catch {
    return "";
} }
// 1.9.2: an action that is GIVEN but not one of the five fails closed (it used to fall back to "read", so a crew asking about
// "pay" got a read decision). An absent action still means read.
function atAction(v) { if (v === undefined || v === null || v === "")
    return "read"; return AT_ACTIONS.includes(String(v)) ? String(v) : null; }
const atBadAction = (v) => ({ proceed: false, why: ["unknown action: " + String(v) + " (use read, cite, connect, transact or administer)"] });
export function agentTools(cc, opts = {}) {
    const max = opts.maxChars ?? 20000;
    return [
        { name: "crawlcheck_check_site",
            description: "Before acting on a website, get CrawlCheck's signed decision for that action: allow, warn, require_confirmation, block or unsupported, with the reasons. Use it before reading, citing, connecting to, buying from or administering a site you have not checked. proceed is false whenever the site should not be used for that action.",
            parameters: { type: "object", additionalProperties: false, required: ["site"], properties: {
                    site: { type: "string", description: "The site's domain or any URL on it, e.g. example.com or https://example.com/page" },
                    action: { type: "string", enum: AT_ACTIONS, description: "What you are about to do: read (default), cite, connect (an API or MCP server), transact (pay, book, submit personal data) or administer" }
                } },
            execute: async (a) => {
                const domain = atDomain(a?.site), action = atAction(a?.action);
                if (!action)
                    return atBadAction(a?.action);
                if (!domain)
                    return { proceed: false, why: ["not a public domain name: " + String(a?.site ?? "")] };
                const g = await cc.guard(domain, action, opts);
                return { domain, action, proceed: g.proceed, failure_class: g.failure_class ?? null, decision: g.receipt ? String(g.receipt.decision) : null, why: g.why, reasons: Array.isArray(g.receipt?.steps) ? g.receipt.steps.map((x) => String(x?.why ?? "")).filter(Boolean) : [], reason_codes: g.receipt?.reason_codes ?? [],
                    receipt_sha256: g.receipt?.sha256 ?? null, verified: g.verification ? g.verification.accepted : false, alternatives: g.receipt?.alternatives ?? null,
                    facts: g.receipt?.facts ?? null };
            } },
        { name: "crawlcheck_verify_fact",
            description: "Check one fact you hold about a business against what the business itself publishes: its phone number, street address, opening hours or a place it serves. Returns CrawlCheck's signed verdict (published now, published before, or not this business, and who does publish it). Use it before giving someone a phone number, address or hours, especially ones that came from an AI answer or a directory.",
            parameters: { type: "object", additionalProperties: false, required: ["site", "field", "value"], properties: {
                    site: { type: "string", description: "The business's website domain or any URL on it" },
                    field: { type: "string", enum: ["phone", "address", "hours", "service_area"], description: "Which fact the value is" },
                    value: { type: "string", description: "The value you hold, e.g. (720) 555-0100, 1200 Main St, Mon 8am, or a city name" }
                } },
            execute: async (a) => {
                const domain = atDomain(a?.site), field = String(a?.field ?? ""), value = String(a?.value ?? "").trim().slice(0, 200);
                if (!domain)
                    return { ok: false, why: ["not a public domain name: " + String(a?.site ?? "")] };
                if (!["phone", "address", "hours", "service_area"].includes(field) || !value)
                    return { ok: false, why: ["give field (phone, address, hours or service_area) and value"] };
                let doc;
                try {
                    doc = await cc.fieldCheck(domain, field, value);
                }
                catch (e) {
                    return { ok: false, domain, field, value, why: [String(e?.message ?? e)] };
                }
                const v = await cc.verifyDocument(doc).catch(() => null);
                return Object.assign({}, doc, { ok: true, verified: v ? (v.accepted ?? v.verified) === true : false, verification: v ? v.summary : "could not verify" });
            } },
        { name: "crawlcheck_fetch",
            description: "Fetch a web page only if CrawlCheck allows reading that site; every redirect to a new domain is checked again before it is followed. Returns the page text (truncated) or, when refused, why. Prefer this over a plain fetch for sites you have not checked.",
            parameters: { type: "object", additionalProperties: false, required: ["url"], properties: {
                    url: { type: "string", description: "The http(s) URL to fetch" },
                    action: { type: "string", enum: ["read", "cite"], description: "read (default) or cite, if the text will be quoted back to someone" }
                } },
            execute: async (a) => {
                if (a?.action !== undefined && a?.action !== null && a?.action !== "" && a.action !== "read" && a.action !== "cite")
                    return Object.assign(atBadAction(a.action), { url: String(a?.url ?? "") });
                const r = await cc.guardedFetch(String(a?.url ?? ""), Object.assign({}, opts, { action: (a?.action === "cite" ? "cite" : "read") }));
                const hops = r.hops.map((h) => ({ url: h.url, domain: h.domain, decision: h.decision, proceed: h.proceed, status: h.status ?? null }));
                if (!r.proceed || !r.response)
                    return { proceed: false, url: r.url, failure_class: r.failure_class ?? null, why: r.why, hops };
                const text = await r.response.text();
                return { proceed: true, url: r.url, status: r.response.status, content_type: r.response.headers.get("content-type"), text: text.slice(0, max), truncated: text.length > max, chars: text.length, hops };
            } }
    ];
}
/** Shape agentTools() for a framework. call(name, args) runs a tool by name for formats that hand you the call (OpenAI, Anthropic, MCP). For the Vercel AI SDK wrap each parameters object: tool({ description, parameters: jsonSchema(t.parameters), execute: t.execute }). */
export function toolsFor(format, tools) {
    const by = new Map(tools.map((t) => [t.name, t]));
    const call = async (name, args) => { const t = by.get(name); if (!t)
        return { proceed: false, why: ["no CrawlCheck tool named " + name] }; return t.execute(typeof args === "string" ? (() => { try {
        return JSON.parse(args);
    }
    catch {
        return {};
    } })() : (args ?? {})); };
    if (format === "openai")
        return { tools: tools.map((t) => ({ type: "function", function: { name: t.name, description: t.description, parameters: t.parameters } })), call };
    if (format === "anthropic")
        return { tools: tools.map((t) => ({ name: t.name, description: t.description, input_schema: t.parameters })), call };
    if (format === "mcp")
        return { tools: tools.map((t) => ({ name: t.name, description: t.description, inputSchema: t.parameters, annotations: { readOnlyHint: true, openWorldHint: true } })), call };
    return { tools: Object.fromEntries(tools.map((t) => [t.name, { description: t.description, parameters: t.parameters, execute: t.execute }])), call };
}
/** Vercel AI SDK adapter (1.10.0): `import * as ai from "ai"; const tools = vercelTools(cc, ai);` then generateText({ tools, ... }).
 * Same three tools as agentTools(); they fail closed. The schema is given as both inputSchema (AI SDK 5+) and parameters (AI SDK 4). */
export function vercelTools(cc, ai, opts = {}) {
    if (!ai || typeof ai.tool !== "function" || typeof ai.jsonSchema !== "function")
        throw new Error('vercelTools needs the "ai" module: import * as ai from "ai"');
    return Object.fromEntries(agentTools(cc, opts).map((t) => { const sc = ai.jsonSchema(t.parameters); return [t.name, ai.tool({ description: t.description, inputSchema: sc, parameters: sc, execute: (args) => t.execute(args) })]; }));
}
/** LangChain.js adapter (1.10.0): `import * as lc from "@langchain/core/tools"; const tools = langchainTools(cc, lc);`
 * Same three tools as agentTools(); each returns its result as a JSON string; they fail closed. */
export function langchainTools(cc, lc, opts = {}) {
    if (!lc || typeof lc.tool !== "function")
        throw new Error('langchainTools needs "@langchain/core/tools": import * as lc from "@langchain/core/tools"');
    return agentTools(cc, opts).map((t) => lc.tool(async (input) => JSON.stringify(await t.execute(input ?? {})), { name: t.name, description: t.description, schema: t.parameters }));
}
export default CrawlCheck;
