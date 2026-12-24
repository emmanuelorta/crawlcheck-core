// skills/crawlcheck/SKILL.md is a copy of https://crawlcheck.io/SKILL.md. This is the only way to change it.
//
//   npm run skill:sync                     fetch the page, replace the copy and record its SHA-256
//   node scripts/sync-skill.mjs --check    fetch the page and exit 1 when the copy differs; changes nothing
//
// Both need the network. The offline half (the copy was not edited by hand) is in readme-facts.mjs --check.
import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";

const ROOT = new URL("../", import.meta.url);
const RECORD = new URL("scripts/skill-copy.json", ROOT);
const record = JSON.parse(readFileSync(RECORD, "utf8"));
const target = new URL(record.file, ROOT);

const res = await fetch(record.source, { signal: AbortSignal.timeout(20000) });
if (!res.ok) throw new Error(`sync-skill: ${record.source} answered ${res.status}`);
const live = await res.text();
if (!/^---\r?\nname: crawlcheck\r?\n/.test(live)) throw new Error("sync-skill: the page is not the skill file");

if (live === readFileSync(target, "utf8")) console.log("sync-skill: the copy matches the page");
else if (process.argv[2] === "--check") { console.error(`sync-skill: ${record.file} differs from ${record.source} (run: npm run skill:sync)`); process.exitCode = 1; }
else {
  writeFileSync(target, live);
  record.sha256 = createHash("sha256").update(live).digest("hex");
  writeFileSync(RECORD, JSON.stringify(record, null, 2) + "\n");
  console.log(`sync-skill: updated ${record.file}; review the diff before you commit it`);
}
