// Keeps every figure in the README files equal to the source it describes.
//
//   node scripts/readme-facts.mjs           rewrite the marked regions from the source
//   node scripts/readme-facts.mjs --check   change nothing; exit 1 when a region is out of date or a number is typed by hand
//   node scripts/readme-facts.mjs --auto    --check in CI (CI is set), rewrite everywhere else, then the typed-number check
//
// A region is  <!-- facts:NAME -->value<!-- /facts -->  and NAME is a key of the object facts() returns. Do not put a
// region inside a code span or a code block (the comment would show) or at the start of a line (Markdown would read
// the rest of that line as HTML).
//
// Any other number or version in a covered file fails the check unless readme-facts-allow.json lists the exact text
// and why it cannot go out of date. A figure that lives on crawlcheck.io does not belong there: link to the page.
import { readFileSync, writeFileSync } from "node:fs";
import { pathToFileURL } from "node:url";

const ROOT = new URL("../", import.meta.url);
const read = (path) => readFileSync(new URL(path, ROOT), "utf8");

export const FILES = [
  "README.md", "SECURITY.md", "action/README.md", "skills/crawlcheck/SKILL.md", "sdk/README.md", "sdk-python/README.md",
];

// Names for the feed families in BOT_IP_FEEDS (the part of the key before "_"). A new family without a name here fails.
const OPERATORS = {
  openai: "OpenAI", anthropic: "Anthropic", perplexity: "Perplexity", google: "Google", bing: "Bing", apple: "Apple",
  duckduckgo: "DuckDuckGo", mistral: "Mistral", ahrefs: "Ahrefs", amazon: "Amazon",
};

function first(path, re) {
  const m = read(path).match(re);
  if (!m) throw new Error(`readme-facts: ${path} no longer matches ${re}`);
  return m[1];
}

export async function facts() {
  const { AGENTS } = await import("../src/robots.js");
  const { BOT_IP_FEEDS } = await import("../src/agents.js");
  const operators = [...new Set(Object.keys(BOT_IP_FEEDS).map((key) => key.split("_")[0]))].map((family) => {
    if (!OPERATORS[family]) throw new Error(`readme-facts: name the feed operator "${family}" in OPERATORS`);
    return OPERATORS[family];
  });
  const node = (path) => JSON.parse(read(path)).engines.node.replace(/^>=/, "") + "+";
  return {
    "named-agents": String(AGENTS.length),
    "feed-operators": operators.join(", "),
    "node": node("package.json"),
    "sdk-node": node("sdk/package.json"),
    "sdk-timeout-ms": first("sdk/src/index.ts", /opts\.timeoutMs \?\? (\d+)/),
    "sdk-lock-max-tools": first("sdk/src/continuity.js", /LOCK_V1_MAX_TOOLS = (\d+)/),
    "sdk-hash-prefix": first("sdk/src/index.ts", /prefixLen = (\d+)/),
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

export function problems(file, text, values, allowed) {
  const out = [];
  if ((text.match(/<!-- \/?facts\b/g) || []).length !== 2 * [...text.matchAll(REGION)].length) out.push(`${file}: a facts marker is not closed`);
  for (const [, name, value] of text.matchAll(REGION)) {
    if (!(name in values)) out.push(`${file}: unknown fact "${name}"`);
    else if (value !== values[name]) out.push(`${file}: ${name} says "${value}", the source says "${values[name]}" (run: npm run readme:facts)`);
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
      const next = rewrite(text, values);
      if (next !== text) { writeFileSync(new URL(file, ROOT), next); console.log(`readme-facts: updated ${file}`); }
      text = next;
    }
    out.push(...problems(file, text, values, allow[file] || []));
  }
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
  if (!["", "--check", "--auto"].includes(mode)) { console.error(`readme-facts: unknown option ${mode}`); process.exit(2); }
  const found = await run({ write: mode === "" || (mode === "--auto" && !process.env.CI) });
  for (const p of found) console.error(p);
  if (found.length) process.exitCode = 1;
  else console.log("readme-facts: every figure matches the source");
}
