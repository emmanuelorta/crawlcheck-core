# crawlcheck-core

[![tests](https://github.com/emmanuelorta/crawlcheck-core/actions/workflows/test.yml/badge.svg)](https://github.com/emmanuelorta/crawlcheck-core/actions/workflows/test.yml)
[![M8ven Score](https://m8ven.ai/badge/mcp/emmanuelorta-crawlcheck-core-1e8pcy?v=14eba43ebb66b365fa254a7141aafdaf)](https://m8ven.ai/mcp/emmanuelorta-crawlcheck-core-1e8pcy?s=readme)

The dependency-free modules of [CrawlCheck](https://crawlcheck.io), the verification layer for the agentic web, extracted from the production service. These are the readers behind its signed answer about what a site permits and serves to AI crawlers and agents. No build step, no dependencies, ESM, Node 20+.

The hosted service fetches a site as a set of named crawler request profiles plus comparison controls, and measures it section by section across three stages (the current counts are published, with the date they were read, at [crawlcheck.io/spec/canonical.json](https://crawlcheck.io/spec/canonical.json); this README does not repeat them, so it cannot fall behind) — **reach** (can the crawler get in), **read** (what it actually receives), **quote** (can an answer engine lift it). This repository is the open core: the readers and checks that need no network, no store and no key, published so the measurements can be reproduced.

**What is here today:** the robots.txt policy reader, the crawler identifier / log-line forgery verifier, the quotable-content reader, the image-signal reader, and the markdown-negotiation and agent-surface probes. **What stays in the service:** the scoring — the thresholds each reading is judged against, the weight every section carries in the grade, and the corpus calibration those numbers were set from — plus fetching as those crawler identities, the record over time, monitoring, the dataset, and billing. The rule is simple: **a reading of your page is a fact you are entitled to check, and the calibration is the product.**

## MCP server

CrawlCheck is also a remote MCP server, listed in the official MCP Registry as `io.github.emmanuelorta/crawlcheck`. This repository is its open-source part; the server itself is hosted.

- **Endpoint:** `https://crawlcheck.io/mcp`
- **Transport:** Streamable HTTP (JSON-RPC 2.0 over HTTP POST)
- **Authentication:** none. Every tool is free and needs no API key or account.
- **Limits:** 5 scans per 10 seconds per address. Every signed answer verifies offline against `https://crawlcheck.io/.well-known/http-message-signatures-directory` (see the SDKs below).

### Client configuration

Claude Code:

```sh
claude mcp add --transport http crawlcheck https://crawlcheck.io/mcp
```

Claude Desktop, Cursor, VS Code and other clients that take a JSON server list:

```json
{
  "mcpServers": {
    "crawlcheck": { "type": "http", "url": "https://crawlcheck.io/mcp" }
  }
}
```

Clients that only speak stdio can bridge with `npx mcp-remote https://crawlcheck.io/mcp`.

### Tools (29)

| Tool | What it does |
|---|---|
| `preflight` | One signed go/no-go decision (allow, warn, require_confirmation, block or unsupported) for one action (read, cite, connect, transact, administer) on one domain. |
| `resolve_domain` | The full signed record for one domain: claims, what each crawler is served, who controls it, a decision per action, changes and evidence. |
| `scan_domain` | Scans a domain now (5-15 s) and returns its graded record: grade, score, section scores and findings. |
| `crawler_path` | For each crawler identity (ClaudeBot, GPTBot, Googlebot and others), where its path into a domain stops. |
| `resolve_robots` | Whether each named answer engine, search crawler and training crawler may fetch one path, read the way crawlers read robots.txt. |
| `resolve_rights` | Signed: what a site declares AI may do with a page (train, ground, summarize, cite, transact). |
| `check_site_safety` | Whether a domain is listed as malware or phishing on public block lists, and where to request a review. |
| `best_source` | Ranks 2 to 10 candidate sites, or the measured businesses for a trade and city, with signed reasons. |
| `mcp_servers` | A domain's MCP endpoints from the official MCP Registry with handshake status, tool count and tool-list drift. |
| `mcp_precheck` | Signed: what public change logs will record when an MCP server ships a new tool list. |
| `registry_lookup` | Whether a domain is in CrawlCheck's registry and which agent files it serves. |
| `machine_record` | The stored machine record of one past scan, with the evidence roots and verifier links. |
| `list_verified_capabilities` | What a domain declares agents can do (OpenAPI, MCP tools, A2A skills, API catalog), classed by safety, and which were confirmed. |
| `fix_robots` | The domain's served robots.txt corrected (named groups that lost the * rules, missing Sitemap line). |
| `fix_entitymap` | A starter entity map from the domain's latest scan, with anything the site never stated marked. |
| `fix_machine_chain` | Fix plan for the MACHINE_CHAIN_HEAVY finding. |
| `fix_mostly_code` | Fix plan for the PAGE_IS_MOSTLY_CODE finding. |
| `fix_stale_cache` | Read-only fix plan for STALE_CACHE_SERVED. |
| `draft_llms` | A draft llms.txt built from the homepage and up to 25 declared pages, for the owner to edit. |
| `explain_finding` | Why one finding was decided: the rule and revision, the fetches compared, and proof it is in the signed record. |
| `field_check` | A signed verdict on one business fact (phone, address, hours or service area) against the business's own site and its dated history. |
| `corpus_state` | How representative the public dataset is (domains measured, platform, rendering, size, language, kind). |
| `public_counts` | CrawlCheck's own figures, read from source with a timestamp. |
| `telemetry` | Verified-crawler traffic observed on crawlcheck.io: which named crawlers arrived and how many claims were confirmed. |
| `verify_crawler_log` | Checks up to 200 access-log lines: verified, spoofed or unverifiable per crawler-naming line. |
| `video_check` | A search and AI visibility checklist for one YouTube video. |
| `video_channel` | A YouTube channel's totals and up to 200 uploads. |
| `video_site` | How a website carries its videos (embeds, facades, VideoObject markup). |
| `search_docs` | Searches crawlcheck.io's published pages (guides, API reference, specifications, glossary) and returns the answering passages. |

Call `preflight` before you read, cite, connect to or transact with a site or MCP server you have not verified, and follow its decision.

## Also in this repository: the SDKs

- **`sdk/`** — [`@crawlcheck/sdk`](https://www.npmjs.com/package/@crawlcheck/sdk) (npm): the typed client for the CrawlCheck API and the zero-dependency offline verifier for signed answers, evidence bundles and receipts. `npm test` runs its suite against production.
- **`sdk-python/`** — [`crawlcheck`](https://pypi.org/project/crawlcheck/) (PyPI): the same client and verifier for Python 3.9+, no dependencies.

Both are published from the private service repository by a workflow that refuses to publish unless the directory here is byte-identical to what it ships, so this copy is the source the package pages point at, not a mirror that can drift.

## Install

```bash
npm install crawlcheck-core
```

Published on the npm registry as [`crawlcheck-core`](https://www.npmjs.com/package/crawlcheck-core); `npm install github:emmanuelorta/crawlcheck-core` still works if you want the repository head. Every subpath below resolves from either install.

## robots — which crawlers your robots.txt actually admits

```js
import { crawlerPolicy } from "crawlcheck-core/robots";

const policy = crawlerPolicy(robotsTxt, /* unreadable */ false, "/wp-admin/");
policy.agents.find(a => a.ua === "GPTBot");
// { ua:"GPTBot", label:"OpenAI training corpus", role:"train",
//   allowed:true, allowed_root:true, named:true, rules_shadowed:true }
policy.shadowed;
// [{ uas:["gptbot"], missing:["/wp-admin/","/feed/"], missing_count:2 }]
```

For each of 116 named agents (answer engines, search indexes, training crawlers, tools, social unfurlers, regional engines, and a few retired names still seen in robots.txt files) it reports: which user-agent group applies (`named`), whether the given path and the root are allowed under that group, and whether the group **shadows** the `*` rules.

### The shadowing defect

A crawler obeys only its most specific group. The moment you write

```
User-agent: *
Disallow: /wp-admin/

User-agent: GPTBot
Allow: /
```

GPTBot no longer sees `Disallow: /wp-admin/` — the `*` group stops applying to it entirely. Sites that add an allowlist for AI agents routinely void every rule they thought still held. `shadowedGroups()` lists each named group and the `*` disallows it lost. This was found on our own sites first: [how to block AI crawlers](https://crawlcheck.io/guides/how-to-block-ai-crawlers) and the glossary entry for [user-agent group](https://crawlcheck.io/glossary#user-agent-group).

### API

| Export | What it does |
|---|---|
| `crawlerPolicy(txt, unreadable, path)` | Full per-agent policy for one file. `measured:false` with a reason when the file is empty or unreadable — an absence is never reported as a policy |
| `parseGroups(txt)` | RFC 9309 groups: consecutive `User-agent` lines share one group; `Allow`/`Disallow` rules in order |
| `groupFor(groups, ua)` | The group that applies to an agent, per RFC 9309: the most specific matching token wins (version suffix ignored), every group naming that token is combined, a group for a more specific token (`Googlebot-News`) never applies to the general crawler, Google's documented fallbacks (`Google-InspectionTool` obeys `Googlebot`) apply, and `*` is the last resort |
| `pathAllowed(group, path)` / `rootAllowed(group)` | RFC 9309 matching (`*` anywhere, trailing `$` anchors the end); longest rule wins; `Allow` beats `Disallow` at equal length |
| `ruleMatches(rule, path)` / `decide(rules, path)` | The matcher itself, and the decision with the rule that made it |
| `shadowedGroups(groups)` | Named groups for which a `*` disallow is lost (not covered by one of the group's own rules, e.g. its own `Disallow: /`) |
| `AGENTS` | The 116-agent table: `[token, label, role]` |

### What it does not do

`Crawl-delay`, `Sitemap` and unknown fields are ignored, and percent-encoding is not normalised (rules and paths are compared as written). Path matching follows RFC 9309: `*` matches any run of characters and a trailing `$` anchors the end, so `Disallow: /` + `Allow: /$` opens the homepage and nothing else. Versions before 0.6.0 stripped `*` and ignored `$`; production changed on 2026-09-30, and 0.6.0 brings this module back to the service's reading. The tests check parity on real robots.txt files, including paths decided by `*` rules.

## agents — who fetched, and whether they are who they claim

```js
import { identifyBot, loadRanges, verifyLines } from "crawlcheck-core/agents";

identifyBot("Mozilla/5.0 (compatible; GPTBot/1.2; +https://openai.com/gptbot)"); // "GPTBot"

const ranges = await loadRanges(fetch);          // the operators' published IP feeds (cache this for a day)
const r = verifyLines(accessLogText, ranges);
r.tally;            // { verified, spoofed, unverifiable, no_bot }
r.forged_rate_pct;  // spoofed / (verified + spoofed), or null when nothing is checkable
r.rows[0];          // { line, bot, ip, verdict, why }
```

Three verdicts, never two. **Verified**: the address is inside a range the claimed operator publishes. **Spoofed**: it is outside every range that operator publishes. **Unverifiable**: the operator publishes no feed (Common Crawl, ByteDance, Meta) or the feed could not be read — and that is reported as unverifiable, not as forgery. The forged rate divides by verified + spoofed only; counting unverifiable hits as forged would inflate it and counting them as genuine would understate it.

| Export | What it does |
|---|---|
| `identifyBot(ua)` | The named crawler token in a user-agent, longest match wins; `null` for browsers |
| `verifyLines(lines, ranges)` | The verifier behind `/api/tool/verify`: string or array of log lines → tally, rate, per-line verdicts |
| `verifyBotIP(bot, ip, ranges)` | `true` / `false` / `null` for one hit |
| `loadRanges(fetch)` | Fetches the 10 operator feeds (OpenAI ×3, Anthropic, Perplexity ×2, Google ×2, Bing, Apple) into the shape the verifier reads. The only network call in the package; absent feeds make their operator unverifiable |
| `ipInCidr(ip, cidr)`, `ip4ToInt`, `ip6ToBig` | Range matching, IPv4 and IPv6 (including IPv4-mapped) |
| `BOT_TOKENS`, `BOT_FEED_OF`, `BOT_IP_FEEDS`, `CRAWLERS` | The tables: tokens, token → feed family, feed URLs, and the 18-row operator/role/purpose table |

Why this exists: CrawlCheck's own telemetry once counted 78 of 85 "GPTBot" hits as forged — they were our own test requests. Reverse DNS is the older check the feeds replace; a user-agent is a self-assertion and proves nothing on its own.

## quotable — what an answer engine can lift from the page

```js
import { quotable } from "crawlcheck-core/quotable";

const { signals } = quotable(html, "Acme Fencing LLC");

signals.lead_defines;    // does the first sentence say what this IS
signals.answer_units;    // paragraphs of 15-70 words that carry a fact
signals.quotable_share;  // % of sentences an engine could attribute unedited
signals.faq_questions;   // declared in FAQPage markup
signals.faq_visible;     // ...and actually readable on the page
```

The question is not whether the copy is good. It is whether, when an answer engine wants to state a fact about this page, there is a sentence on it that can be lifted **as it stands** — or whether the engine has to assemble one, in which case the answer carries the engine's wording rather than yours.

This module publishes the **reading**, not the scoring. Every count and share the production service records for a page is produced here and is reproducible byte-for-byte against a live scan — that is what the parity test does, and it refuses to compare unless the page bytes still match the ones the fixture was captured from. What the service keeps is what those readings are judged against: the thresholds, the weight the section carries in the overall grade, and the multi-hundred-site corpus pass the numbers were calibrated from.

The distinction is not a marketing line, it is the one that keeps the product honest. Anyone can check that we read their page correctly; nobody has to take our word for a number. What they cannot lift is the calibration, which is the part that took a corpus to earn.

Two details that are easy to get wrong and are settled here. **FAQ parity is checked against the whole visible page**, not the stripped body — an FAQ accordion inside a `<footer>` is still text a reader can see. And **counts come from body paragraphs and list items with navigation, header, footer and forms removed**, because a nav menu is not prose and counting it inflates every ratio on the page.

| Export | What it does |
|---|---|
| `quotable(html, nameHint)` | The production call site in one call: parses the JSON-LD graph and returns `{ signals }` |
| `quoteSignals(html, nodes, nameHint)` | The reader. `nodes` comes from `ldGraphNodes(html)`; `null` when the input has no `<body>` |

Scoring the reading — `quoteRows`, `quoteBlock`, the section weight and the score version — is in the service, not this package. Point the free scan at a URL to see the rows: <https://crawlcheck.io/>.

## rows — the three-state row every reader returns

```js
import { tgt, pctScore } from "crawlcheck-core/rows";
```

A row is `{ k, cur, opt, ok, why }`: the check, what this page currently does, what it should do, the verdict, and why it matters. **`ok: null` is the third state and it is load-bearing** — it means *measured but not scored*. A signal too rare to judge on, one that does not apply to this kind of site, or one that is purely informational is shown to the reader and deliberately left out of the arithmetic. `pctScore()` divides by the scored rows only and returns `null`, never `0`, for a section with none: an unmeasured section is not a failing one.

That rule is why a service-area business is not marked down for having no street address, and why a brand-new site with no field performance data is not reported as slow. Most audit tools have two states, and every gap in their own measurement becomes your zero.

## surfaces — markdown negotiation, and the Accept header that made a site an F

```js
import { agentSurfaces, grab } from "crawlcheck-core/surfaces";

const root = await grab("https://example.com/");
const out = await agentSurfaces("https://example.com", root);

out.found.markdown;    // Accept: text/markdown got a text/markdown answer
out.found.agents_md;   // an authored /agents.md, not a 200 of HTML
out.found.link_header; // read off the root response — no extra request
out.evidence.markdown; // { content_type: "text/markdown; charset=utf-8" }
```

A scanner's `Accept` header is part of its identity, and getting it wrong makes the whole grade a measurement of the wrong document. This fetcher sent `Accept: */*` until 2026-09-01. vercel.com answered that with 3,025 bytes of `text/markdown`, while every named-crawler row — which sends `text/html` — received the 521 KB page. The scan then scored mobile 0 (there is no viewport meta in a markdown file), entity-map parity 0, and graded the site **F**: a grade about a document no crawler is ever handed. Googlebot, GPTBot and ClaudeBot all send a browser-shaped Accept, so `CRAWLER_ACCEPT` does too.

Markdown negotiation is therefore measured **on purpose, once**, in its own request — never as a side effect of how the page was fetched. Conflating "this site offers markdown to agents" with "our fetcher asked for the wrong thing" is the failure mode, and one test in this package exists solely to pin it: exactly one request carries `Accept: text/markdown`, and every other request carries `CRAWLER_ACCEPT`.

The other rule here is that **a 200 answering with HTML is a soft 404**. `/SKILL.md`, `/agents.md` and the three `.well-known` paths are absent on most sites, and a catch-all route returns the SPA shell at 200 for all of them; a naive check reports every one of those as present. Nine of the ten rows this module renders are informational and none is scored — adoption is early, absence is not a defect, and a row that says *NOT APPLICABLE: no Product, Offer or checkout found* is measuring the site rather than the checklist.

| Export | What it does |
|---|---|
| `agentSurfaces(base, root)` | The four `.well-known` probes fired together, the Link header off `root`, and the markdown negotiation request |
| `grab(url)` | CrawlCheck's fetcher: crawler UA, browser-shaped Accept, 10s abort, body read to 60,000 chars |
| `skillMd(host)` / `agentsMd(host)` | `/SKILL.md` with its YAML frontmatter, `/agents.md` — both with the soft-404 rule |
| `agentSurfaceRows(result)` | The ten rows, including the applicability wording |
| `looksHtml(body, ctype)`, `UA`, `CRAWLER_ACCEPT`, `SURFACE_PATHS` | The pieces, exported so a caller can reproduce one probe |

## jsonld — the entities a page actually declares

```js
import { ldGraphNodes } from "crawlcheck-core/jsonld";
ldGraphNodes(html); // root nodes and @graph children, merged by @id
```

Two rules, both easy to get wrong. A node nested inside another node is a **value** — a PostalAddress, an Offer, a ListItem, an Answer — not a subject the page is asserting, and it is not held to the standards an entity is. And the **same `@id` twice is one subject**: RDF merges statements, so a reader that keeps the first node and drops the second reads a site declaring a typeless fingerprint stub before its full Organization as having an untyped business. That was measured on a live site, which is why the merge is here.

## images — what an engine can learn from the pictures

```js
import { imageSignals, imageRows } from "crawlcheck-core/images";

const sig = imageSignals(html);
// { total:9, no_alt:0, empty_alt:0, no_dimensions:0, lazy:7, lazy_above_fold:0,
//   modern_format:8, svg:1, og_image:true, ld_image:true, ld_imageobject:true, ... }
imageRows({ images: sig });   // eight rows, five scored
```

Five rows are scored: a missing alt attribute, width and height declared, nothing lazy-loaded above the fold, an entity image in the JSON-LD, an og:image. Three are reported and deliberately never scored, and that is the point of the module.

`alt=""` **is not a missing alt.** It is the correct markup for a decorative image, and most real sites are nearly all decorative alt, so scoring it fails almost every site on a signal that is usually right. Only a missing *attribute* counts. File format and hero priority are preferences rather than defects. And a page with no images returns one unscored row, so the section scores `null` instead of zero.

The reader carries a fix that came out of writing these tests: the attribute pattern excluded whitespace, so any quoted value containing a space read back as an empty string and `alt="a cedar fence"` was indistinguishable from `alt=""`. Measured on six live homepages, that reported 15 of 15, 9 of 9 and 10 of 11 images as decorative when almost all carried real alt text.

## Tests

```bash
npm test            # 48 tests, no network (4 skipped)
CC_LIVE=1 npm test  # 48: adds the four live parity checks
```

**robots** — RFC group parsing, precedence, the shadowing case both ways, unmeasured inputs, table integrity, and RFC 9309 wildcard and end-anchor cases, and parity with the production service on two real robots.txt files.

**agents** — token matching, IPv4/IPv6 range logic, the three-state verdict, and parity with the production verifier on 11 real log lines against a stored snapshot of the five operator feeds those lines touch (`test/fixtures/ranges.json`, dated inside the file).

**quotable** — the reader (what counts as a paragraph, the lead test, question headings, FAQ parity, what makes a sentence quotable), the rows (which are scored, which are deliberately not, what happens under five paragraphs), the JSON-LD graph rules, and parity with a live production scan.

**surfaces** — the Accept headers actually sent, one negotiation request and only one, soft-404 handling, and the row wording.

### How the parity fixtures work

Each `.quotable.json` holds the output of one real scan at crawlcheck.io — the service's own numbers, copied unaltered, with the scan id, score version and build sha they came from. The page itself is **not** committed. Instead the fixture stores `page_sha256`, the digest of the exact response body that scan read, and the live test re-fetches the page with the same user-agent and Accept, refuses to compare unless the bytes are identical, and only then checks that this module reproduces all 21 fields and the section score.

That makes drift loud instead of silent. A stored HTML blob would keep passing forever against a page that no longer exists; a digest mismatch says plainly that the site changed, not the reader, and the fixture needs recapturing.

One of the two fixtures is deliberately **not** a re-fetch target. `emmanuelorta.com` renders live figures on an hourly refresh — measured on 2026-09-03, an identical-length response returned a different digest three hours after capture — so its fixture carries `reproducible: false` and the reason. It stays because the two recorded readings disagree (100 against 67; nine FAQ questions against none; markdown negotiated against not), which is what proves the reader does not flatten one site into another.

**images** — the three distinctions above pinned as tests (missing vs empty alt, a page with no images, format and priority unscored), the row contract and the three-state verdict, malformed input, and parity with a live production scan reproducing every field the service recorded from the same bytes.

## Roadmap

Next: the machine-file readers (llms.txt, entity map, the soft-404 and challenge verdicts behind them). Each ships only with a parity test against the live service.

## Sponsors

crawlcheck-core and the SDKs are MIT licensed and free to use. If they save you time, you can [sponsor the work on GitHub](https://github.com/sponsors/emmanuelorta): sponsorship pays for fixes, tests against real sites, and keeping the libraries in step with how crawlers and agents behave.

**Agency sponsors** — none yet.

**Backers** — none yet.

**Supporters** — none yet.

## Licence

MIT. Built by [Emmanuel Orta](https://emmanuelorta.com/). The service itself is at [crawlcheck.io](https://crawlcheck.io): a free A–F audit of what AI crawlers and agents are served, no account.
