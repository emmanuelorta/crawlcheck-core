import test from "node:test";
import assert from "node:assert/strict";
import { AGENTS } from "../src/robots.js";
import { facts, problems, rewrite, run, typedNumbers } from "../scripts/readme-facts.mjs";

const region = (name, value) => `For <!-- facts:${name} -->${value}<!-- /facts --> agents`;

test("the README files match the source and carry no typed figure", async () => {
  assert.deepEqual(await run(), []);
});

test("the agent figure is the length of the table the package ships", async () => {
  assert.equal((await facts())["named-agents"], String(AGENTS.length));
});

test("a wrong region is reported, and the rewrite corrects it", async () => {
  const values = await facts();
  const wrong = region("named-agents", AGENTS.length + 1);
  assert.equal(problems("x.md", wrong, values, []).length, 1);
  assert.deepEqual(problems("x.md", rewrite(wrong, values), values, []), []);
});

test("an unknown or unclosed region is reported", () => {
  assert.equal(problems("x.md", region("nope", 1), {}, []).length, 1);
  assert.match(problems("x.md", "a <!-- facts:node -->b", {}, []).join(), /not closed/);
});

test("typed counts and versions are found in prose, code and hyphenated words", () => {
  for (const [text, value] of [
    ["we list 207 agents", "207"], ["733,482 sites", "733,482"], ["over 700k sites", "700k"], ["version v1.2.3", "v1.2.3"],
    ["a top-500 list", "500"], ["CrawlCheck/2.0", "2.0"], ["twelve tools", "twelve"], ["`42` rules", "42"], ["// 19 bundles", "19"],
  ]) assert.deepEqual(typedNumbers(text).map((n) => n.value), [value], text);
});

test("addresses, dates, RFC numbers and allow-listed text are not figures", () => {
  assert.deepEqual(typedNumbers("RFC 9309, 2026-11-09 17:00 UTC, https://example.com/10.5/x, sha256, IPv6, `/api/v1/log`"), []);
  assert.deepEqual(typedNumbers("a soft 404", [{ text: "soft 404" }]), []);
  assert.match(problems("x.md", "no such text", {}, [{ text: "soft 404" }]).join(), /remove it/);
});
