// 1.17.1: the SDK names itself (User-Agent crawlcheck-sdk-js/<v>) and sends an agent name on every preflight.
import test from "node:test"; import assert from "node:assert/strict";
import { CrawlCheck, SDK_VERSION } from "../dist/index.js";
const cap = () => { const seen = []; return { seen, fetch: async (u, i) => { seen.push({ u, i }); return new Response(JSON.stringify({ decision: "allow" }), { status: 200, headers: { "content-type": "application/json" } }); } }; };
test("user agent names the SDK and its version", async () => {
  const c = cap(); const cc = new CrawlCheck({ fetch: c.fetch, agent: "acme-bot/1" }); await cc.preflight("example.com", "read");
  assert.equal(c.seen[0].i.headers["user-agent"], "crawlcheck-sdk-js/" + SDK_VERSION);
  assert.equal(JSON.parse(c.seen[0].i.body).agent, "acme-bot/1");
});
test("a per-call agent wins over the client default", async () => {
  const c = cap(); const cc = new CrawlCheck({ fetch: c.fetch, agent: "acme-bot/1" }); await cc.preflight("example.com", "read", { agent: "other/2" });
  assert.equal(JSON.parse(c.seen[0].i.body).agent, "other/2");
});
test("a caller-set user agent is kept (our suites keep their self-tag)", async () => {
  const c = cap(); const cc = new CrawlCheck({ fetch: c.fetch, agent: "x", headers: { "user-agent": "crawlcheck-selftest sdk-js-tests" } }); await cc.preflight("example.com", "read");
  assert.equal(c.seen[0].i.headers["user-agent"], "crawlcheck-selftest sdk-js-tests");
});
test("no agent anywhere: CRAWLCHECK_AGENT, then npm_package_name, then unnamed-sdk-client", async () => {
  const a = process.env.CRAWLCHECK_AGENT, n = process.env.npm_package_name;
  try {
    process.env.CRAWLCHECK_AGENT = "env-agent"; assert.equal(new CrawlCheck({ fetch: cap().fetch }).agent, "env-agent");
    delete process.env.CRAWLCHECK_AGENT; process.env.npm_package_name = "@acme/app"; assert.equal(new CrawlCheck({ fetch: cap().fetch }).agent, "@acme/app");
    delete process.env.npm_package_name; assert.equal(new CrawlCheck({ fetch: cap().fetch }).agent, "unnamed-sdk-client");
  } finally { if (a === undefined) delete process.env.CRAWLCHECK_AGENT; else process.env.CRAWLCHECK_AGENT = a; if (n === undefined) delete process.env.npm_package_name; else process.env.npm_package_name = n; }
});
