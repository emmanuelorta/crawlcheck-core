// Keeps every figure in the README files equal to the source it describes.
//
//   npm run facts                           rewrite the marked regions from the source, and record new agents and crawlers
//   node scripts/readme-facts.mjs --check   change nothing; exit 1 when a region is out of date or a number is typed by hand
//
// npm test runs --check, so a wrong README fails the tests on every machine and is never corrected without being seen.
//
// A region is  <!-- facts:NAME -->value<!-- /facts -->  and NAME is a key of the object facts() returns. Do not put a
// region inside a code span or a code block (the comment would show) or at the start of a line (Markdown would read
// the rest of that line as HTML).
//
// Any other number or version in a covered file fails the check unless readme-facts-allow.json lists the exact text
// and why it cannot go out of date. A figure that lives on crawlcheck.io does not belong there: link to the page.
import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { pathToFileURL } from "node:url";

const ROOT = new URL("../", import.meta.url);
const read = (path) => readFileSync(new URL(path, ROOT), "utf8");

export const FILES = [
  "README.md", "SECURITY.md", "action/README.md", "action/action.yml", "sdk/README.md", "sdk-python/README.md",
];

// Files that cannot hold a region (a comment would be part of the value): the exact wording is compared instead.
export const INLINE = { "action/action.yml": [{ re: /\bNode ([\d.]+\+)/g, fact: "node" }] };

// The names the tables shipped when last recorded. A lost name fails the tests; npm run facts adds new names only.
export const NAMES = "test/fixtures/agent-names.json";

// Names for the feed families in BOT_IP_FEEDS (the part of the key before "_"). A new family without a name here fails.
const OPERATORS = {
  openai: "OpenAI", anthropic: "Anthropic", perplexity: "Perplexity", google: "Google", bing: "Bing", apple: "Apple",
  duckduckgo: "DuckDuckGo", mistral: "Mistral", ahrefs: "Ahrefs", amazon: "Amazon",
};

// One value for a pattern. No match, or two matches that disagree, is an error rather than a guess.
function first(path, re) {
  const found = [...new Set([...read(path).matchAll(new RegExp(re, "gm"))].map((m) => m[1]))];
  if (found.length !== 1) throw new Error(`readme-facts: ${path} gives ${found.length} values for ${re}`);
  return found[0];
}

// The most signed heads the SDK asks for in one request, seen from the request it makes.
async function headsPerRequest() {
  const { walkHeads } = await import("../sdk/src/log.js");
  let most = 0;
  await walkHeads(async (path) => {
    const q = new URL(path, "https://x.invalid").searchParams, to = Number(q.get("to")), n = Number(q.get("n"));
    most = Math.max(most, n);
    return { sths: Array.from({ length: n }, (_, i) => ({ batch: to - i })) };
  }, 100000, 1);
  return String(most);
}

export async function names() {
  const { AGENTS } = await import("../src/robots.js");
  const { CRAWLERS } = await import("../src/agents.js");
  return { agents: AGENTS.map((a) => a[0]), crawlers: CRAWLERS.map((c) => c[0]) };
}

// What the tables lost and gained since the names were recorded.
export function nameChanges(recorded, now) {
  const lost = [], added = [];
  for (const table of Object.keys(now)) {
    const before = recorded[table] || [];
    lost.push(...before.filter((n) => !now[table].includes(n)).map((n) => `${table}: ${n}`));
    added.push(...now[table].filter((n) => !before.includes(n)).map((n) => `${table}: ${n}`));
  }
  return { lost, added };
}

export async function facts() {
  const { AGENTS } = await import("../src/robots.js");
  const { BOT_IP_FEEDS, verifyLines } = await import("../src/agents.js");
  const { LOCK_V1_MAX_TOOLS } = await import("../sdk/src/continuity.js");
  const operators = [...new Set(Object.keys(BOT_IP_FEEDS).map((key) => key.split("_")[0]))].map((family) => {
    if (!OPERATORS[family]) throw new Error(`readme-facts: name the feed operator "${family}" in OPERATORS`);
    return OPERATORS[family];
  });
  const node = (path) => JSON.parse(read(path)).engines.node.replace(/^>=/, "") + "+";
  return {
    "named-agents": String(AGENTS.length),
    "feed-operators": operators.join(", "),
    "log-max-lines": String(verifyLines("x\n".repeat(5000), { feeds: {} }).counted),
    "log-max-chars": first("src/agents.js", /String\(lines \|\| ""\)\)\.slice\(0, (\d+)\)/),
    "node": node("package.json"),
    "sdk-node": node("sdk/package.json"),
    "sdk-timeout-ms": first("sdk/src/index.ts", /opts\.timeoutMs \?\? (\d+)/),
    "sdk-lock-max-tools": String(LOCK_V1_MAX_TOOLS),
    "sdk-hash-prefix": first("sdk/src/index.ts", /prefixLen = (\d+)/),
    "sdk-heads-per-request": await headsPerRequest(),
    "py-heads-per-request": first("sdk-python/crawlcheck/log.py", /n = min\((\d+), k - lo \+ 1\)/),
    "py-python": first("sdk-python/pyproject.toml", /requires-python = ">=([\d.]+)"/) + "+",
    "py-lock-max-tools": first("sdk-python/crawlcheck/continuity.py", /LOCK_V1_MAX_TOOLS = (\d+)/),
    "py-hash-prefix": first("sdk-python/crawlcheck/client.py", /prefix_len=(\d+)/),
  };
}

const REGION = /<!-- facts:([\w-]+) -->([\s\S]*?)<!-- \/facts -->/g;

export function rewrite(text, values) {
  return text.replace(REGION, (_, name) => {
    if (!(name in values)) throw new Error(`readme-facts: unknown fact "${name}"`);
    return `<!-- facts:${name} -->${values[name]}<!-- /facts -->`;
  });
}

// Every number that is not inside a region, an address, a date, an RFC number or the allow-list.
const NUMBER = /(?<![\w.])(?:v?\d+(?:[.,:]\d+)*[a-z]*|(?:two|three|four|five|six|seven|eight|nine|ten|eleven|twelve|dozens?|hundreds?|thousands?|millions?)\b)/gi;

export function typedNumbers(text, allowed = []) {
  const blank = (s) => s.replace(/[^\n]/g, " ");
  let rest = text.replace(REGION, blank);
  for (const { text: literal } of allowed) rest = rest.split(literal).join(blank(literal));
  rest = rest
    .replace(/\/api\/[\w\/.-]+/g, blank)
    .replace(/https?:\/\/[^\s)>"'`\]]+/g, blank)
    .replace(/\b\d{4}-\d{2}-\d{2}(?: \d{2}:\d{2} UTC)?/g, blank)
    .replace(/\bRFC \d+/g, blank);
  const found = [];
  rest.split("\n").forEach((line, i) => {
    for (const m of line.matchAll(NUMBER)) found.push({ line: i + 1, value: m[0] });
  });
  return found;
}

// A marker inside a code block or a code span is shown to the reader, and one that starts a line turns the line into HTML.
export function shownMarkers(text) {
  const out = [];
  let fence = null;
  text.split("\n").forEach((line, i) => {
    const f = line.match(/^ {0,3}(`{3,}|~{3,})/);
    if (f) fence = fence === null ? f[1] : f[1].startsWith(fence) ? null : fence;
    if (!line.includes("<!-- facts:")) return;
    const spans = [...line.matchAll(/(?<!`)(`+)(?!`)(.*?)(?<!`)\1(?!`)/g)].some((m) => /<!-- \/?facts/.test(m[2]));
    if (fence !== null || spans || /^\s*<!-- facts:/.test(line) || /^(?: {4}|\t)/.test(line)) out.push(i + 1);
  });
  return out;
}

export function problems(file, text, values, allowed) {
  const out = [];
  for (const line of shownMarkers(text)) out.push(`${file}:${line}: a facts marker would show to the reader here`);
  for (const { re, fact } of INLINE[file] || []) {
    const found = [...text.matchAll(re)];
    if (!found.length) out.push(`${file}: no text matches ${re} any more`);
    for (const m of found) if (m[1] !== values[fact]) out.push(`${file}: "${m[0]}", the source says "${values[fact]}" (run: npm run facts)`);
    text = text.replace(re, (m) => " ".repeat(m.length));
  }
  if ((text.match(/<!-- \/?facts\b/g) || []).length !== 2 * [...text.matchAll(REGION)].length) out.push(`${file}: a facts marker is not closed`);
  for (const [, name, value] of text.matchAll(REGION)) {
    if (!(name in values)) out.push(`${file}: unknown fact "${name}"`);
    else if (value !== values[name]) out.push(`${file}: ${name} says "${value}", the source says "${values[name]}" (run: npm run facts)`);
  }
  for (const a of allowed) if (!text.includes(a.text)) out.push(`${file}: allow-list entry no longer in the file, remove it: ${a.text}`);
  for (const n of typedNumbers(text, allowed)) out.push(`${file}:${n.line}: "${n.value}" is typed by hand`);
  return out;
}

export async function run({ write = false } = {}) {
  const values = await facts();
  const allow = JSON.parse(read("scripts/readme-facts-allow.json"));
  const out = [];
  for (const file of FILES) {
    let text = read(file);
    if (write) {
      let next = rewrite(text, values);
      for (const { re, fact } of INLINE[file] || []) next = next.replace(re, (m, value) => m.replace(value, values[fact]));
      if (next !== text) { writeFileSync(new URL(file, ROOT), next); console.log(`readme-facts: updated ${file}`); }
      text = next;
    }
    out.push(...problems(file, text, values, allow[file] || []));
  }
  // The skill file is a copy of a page on crawlcheck.io, so it is compared with the bytes last fetched, never edited here.
  const skill = JSON.parse(read("scripts/skill-copy.json"));
  if (createHash("sha256").update(read(skill.file)).digest("hex") !== skill.sha256) out.push(`${skill.file}: edited by hand; it is a copy of ${skill.source} (run: npm run skill:sync)`);
  const now = await names();
  const { lost, added } = nameChanges(JSON.parse(read(NAMES)), now);
  if (lost.length) out.push(`lost since the names were recorded: ${lost.join(", ")} (a deliberate removal: delete the name from ${NAMES} too)`);
  else if (added.length && write) { writeFileSync(new URL(NAMES, ROOT), JSON.stringify(now, null, 1) + "\n"); console.log(`readme-facts: recorded ${added.join(", ")}`); }
  else if (added.length) out.push(`not recorded yet: ${added.join(", ")} (run: npm run facts)`);
  // The registries show these one-line descriptions; no region fits in them, so they carry no number at all.
  const descriptions = {
    "package.json": JSON.parse(read("package.json")).description,
    "sdk/package.json": JSON.parse(read("sdk/package.json")).description,
    "sdk-python/pyproject.toml": first("sdk-python/pyproject.toml", /^description = "(.*)"$/m),
  };
  for (const [file, text] of Object.entries(descriptions)) out.push(...problems(`${file} description`, text, values, []));
  return out;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const mode = process.argv[2] || "";
  if (!["", "--check"].includes(mode)) { console.error(`readme-facts: unknown option ${mode}`); process.exit(2); }
  const found = await run({ write: mode === "" });
  for (const p of found) console.error(p);
  if (found.length) process.exitCode = 1;
  else console.log("readme-facts: every figure matches the source");
}
