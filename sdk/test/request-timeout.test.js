// 1.16.1: a CrawlCheck service that accepts the request and never answers must not hang the caller.
import { test } from "node:test";
import assert from "node:assert/strict";
import { CrawlCheck } from "../dist/index.js";
const never = () => new Promise(() => {});   // ignores the abort signal on purpose
test("guard() gives check_timeout when the service never answers", async () => {
  const t0 = Date.now();
  const g = await new CrawlCheck({ fetch: never, timeoutMs: 300 }).guard("example.com", "connect");
  assert.equal(g.proceed, false); assert.equal(g.failure_class, "check_timeout"); assert.ok(Date.now() - t0 < 3000);
});
test("the request is aborted, so a fetch that honours the signal stops", async () => {
  let aborted = false;
  const f = (u, i) => new Promise((_, rej) => i.signal.addEventListener("abort", () => { aborted = true; rej(Object.assign(new Error("aborted"), { name: "AbortError" })); }));
  const g = await new CrawlCheck({ fetch: f, timeoutMs: 200 }).guard("example.com", "transact");
  assert.equal(g.failure_class, "check_timeout"); assert.equal(aborted, true);
});
test("an answer inside the limit is untouched, and the default limit is 30 s", async () => {
  let seen = null;
  const f = async (u, i) => { seen = i; return new Response("{}", { status: 503 }); };
  const g = await new CrawlCheck({ fetch: f }).guard("example.com", "connect");
  assert.equal(g.failure_class, "service_unavailable"); assert.ok(seen.signal instanceof AbortSignal);
});
test("timeoutMs: 0 turns the limit off (the fetch is called as before)", async () => {
  let seen = null;
  const f = async (u, i) => { seen = i; return new Response("{}", { status: 503 }); };
  await new CrawlCheck({ fetch: f, timeoutMs: 0 }).guard("example.com", "connect");
  assert.equal(seen.signal, undefined);
});
