# crawlcheck-core

[![tests](https://github.com/emmanuelorta/crawlcheck-core/actions/workflows/test.yml/badge.svg)](https://github.com/emmanuelorta/crawlcheck-core/actions/workflows/test.yml)

The dependency-free modules of [CrawlCheck](https://crawlcheck.io), the verification layer for the agentic web, extracted from the production service. Use them to check, on your own machine, what a robots.txt file permits each AI crawler, whether a log line really came from the crawler it names, what an answer engine can quote from a page, and which agent files a site serves. No build step, no dependencies, ESM, Node <!-- facts:node -->20+<!-- /facts -->.

For a full graded report on a live site, run the free scan at [crawlcheck.io](https://crawlcheck.io/). This package is for when you want to run the checks yourself, in a test, a CI job or your own tool.

## Contents

- [MCP server](#mcp-server)
- [Install](#install)
- [robots](#robots--which-crawlers-your-robotstxt-actually-admits) · [agents](#agents--who-fetched-and-whether-they-are-who-they-claim) · [quotable](#quotable--what-an-answer-engine-can-lift-from-the-page) · [rows](#rows--the-three-state-row) · [surfaces](#surfaces--markdown-negotiation-and-agent-files) · [jsonld](#jsonld--the-entities-a-page-declares) · [images](#images--what-an-engine-can-learn-from-the-pictures)
- [SDKs](#sdks) · [Tests](#tests) · [Licence](#licence)

## MCP server

CrawlCheck is also a remote MCP server, listed in the official MCP Registry as `io.github.emmanuelorta/crawlcheck`.

- **Endpoint:** `https://crawlcheck.io/mcp`
- **Transport:** Streamable HTTP (JSON-RPC 2.0 over HTTP POST)
- **Authentication:** none. Every tool is free and needs no API key or account.
- **Limits:** each address may start only a few scans in a short window, and a scan over that limit is refused until the window passes. The current figure is in the server's own `initialize` instructions and in the [API documentation](https://crawlcheck.io/docs/api). Every signed answer verifies offline against `https://crawlcheck.io/.well-known/http-message-signatures-directory` (see the [SDKs](#sdks)).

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

### Tools

What the main tools do. The full current list, with each tool's input schema, is the server's own answer to `tools/list`.

| Tool | What it does |
|---|---|
| `preflight` | One signed go/no-go decision (allow, warn, require_confirmation, block or unsupported) for one action (read, cite, connect, transact, administer) on one domain. |
| `resolve_domain` | The full signed record for one domain: claims, what each crawler is served, who controls it, a decision per action, changes and evidence. |
| `scan_domain` | Scans a domain now and returns its graded record: grade, score, section scores and findings. |
| `crawler_path` | For each crawler identity (ClaudeBot, GPTBot, Googlebot and others), where its path into a domain stops. |
| `resolve_robots` | Whether each named answer engine, search crawler and training crawler may fetch one path, read the way crawlers read robots.txt. |
| `resolve_rights` | Signed: what a site declares AI may do with a page (train, ground, summarize, cite, transact). |
| `check_site_safety` | Whether a domain is listed as malware or phishing on public block lists, and where to request a review. |
| `best_source` | Ranks a short list of candidate sites (the tool's description states the most it takes), or the measured businesses for a trade and city, with signed reasons. |
| `mcp_servers` | A domain's MCP endpoints from the official MCP Registry with handshake status, tool count and tool-list drift. |
| `mcp_precheck` | Signed: what public change logs will record when an MCP server ships a new tool list. |
| `registry_lookup` | Whether a domain is in CrawlCheck's registry and which agent files it serves. |
| `machine_record` | The stored machine record of one past scan, with the evidence roots and verifier links. |
| `list_verified_capabilities` | What a domain declares agents can do (OpenAPI, MCP tools, A2A skills, API catalog), classed by safety, and which were confirmed. |
| `fix_plan` | A ready correction or an ordered fix plan for one known problem: the served robots.txt corrected, a draft llms.txt, a starter entity map, or the steps for a page that is mostly code, a stale cache or a heavy machine chain. |
| `explain_finding` | Why one finding was reported: the evidence behind it and proof it is in the signed record. |
| `field_check` | A signed verdict on one business fact (phone, address, hours or service area) against the business's own site and its dated history. |
| `service_facts` | CrawlCheck's own figures with their date: its counts, how representative the public dataset is, and the crawler traffic seen on crawlcheck.io. |
| `inspect_sitemap` | What a crawler finds in a site's sitemaps now: each file's status, the pages listed, last-changed dates and every problem. |
| `verify_crawler_log` | Checks access-log lines: verified, spoofed or unverifiable per crawler-naming line. Each call has a maximum number of lines, stated in the tool's input schema; send a longer log in parts. |
| `video` | A checklist for one YouTube video, a channel's totals and uploads (up to the number the tool's description states), or how a website carries its videos. |
| `search_docs` | Searches crawlcheck.io's published pages (guides, API reference, specifications, glossary) and returns the answering passages. |

Call `preflight` before you read, cite, connect to or transact with a site or MCP server you have not verified, and follow its decision.

For the API behind the tools and its limits, read the [API documentation](https://crawlcheck.io/docs/api). CrawlCheck's live figures (crawler profiles, rules, sites measured), each with its date and source, are at [spec/canonical.json](https://crawlcheck.io/spec/canonical.json).

## Install

```bash
npm install crawlcheck-core
```

Published on npm as [`crawlcheck-core`](https://www.npmjs.com/package/crawlcheck-core); `npm install github:emmanuelorta/crawlcheck-core` installs the repository head. Every subpath below resolves from either install, and everything is also exported from the package root.

## robots — which crawlers your robots.txt actually admits

```js
import { crawlerPolicy } from "crawlcheck-core/robots";

const policy = crawlerPolicy(robotsTxt, /* unreadable */ false, "/wp-admin/");
policy.agents.find(a => a.ua === "GPTBot");
// { ua:"GPTBot", label:"OpenAI training and index", role:"train",
//   allowed:true, allowed_root:true, named:true, rules_shadowed:true, rules_drifted:false }
policy.shadowed;
// [{ uas:["gptbot"], missing:["/wp-admin/"], missing_count:1, declares_own_rules:false }]
policy.drift;
// [] (see "The other direction" below)
```

For each of <!-- facts:named-agents -->116<!-- /facts --> named agents (answer engines, search indexes, training crawlers, tools, social unfurlers, regional engines, and a few retired names still seen in robots.txt files) it reports which user-agent group applies (`named`), whether the given path and the root are allowed under that group, and whether the group **shadows** a `*` disallow or **drifts** from a `*` allow exception.

### The shadowing defect

A crawler obeys only its most specific group. The moment you write

```
User-agent: *
Disallow: /wp-admin/

User-agent: GPTBot
Allow: /
```

GPTBot no longer sees `Disallow: /wp-admin/`: the `*` group stops applying to it entirely. Sites that add an allowlist for AI agents routinely void every rule they thought still held. `shadowedGroups()` lists each named group and the `*` disallows it lost. A group that answers a `*` disallow with an `Allow` for exactly the same path has made that exception on purpose, and that path is not reported. `Allow: /` excuses nothing: a group with only `Allow: /` is still reported. More: [how to block AI crawlers](https://crawlcheck.io/guides/how-to-block-ai-crawlers) and the glossary entry for [user-agent group](https://crawlcheck.io/glossary#user-agent-group).

### The other direction: a dropped Allow exception

A named group can also block **more** than `*` does, because it does not inherit the `*` group's `Allow` lines either. If `*` closes a folder but keeps the stylesheets inside it open

```
User-agent: *
Allow: /wp-content/*.css
Disallow: /wp-content/

User-agent: Googlebot
Disallow: /wp-content/
```

then Googlebot is refused every `.css` file under `/wp-content/`, which every other crawler may fetch, and it renders the site without its styles. Copying the `*` disallows into a named group without its `Allow` lines does exactly this, and the shadowing check cannot see it because nothing was dropped from the disallows. `driftedGroups()` reports each such group with the paths it closes and the `Allow` lines that would reopen them; `crawlerPolicy()` returns them as `drift` and marks each affected agent `rules_drifted:true`. A group that refuses the whole site is a deliberate block and is not reported.

Both checks compare **decisions**, not rule text: a `*` rule is tested at its own path and at a path inside it, under the `*` group and under the crawler's own rules, and every group that names the same crawler is combined first (RFC 9309). A group whose own `Allow` reopens a path that its `Disallow` covers is therefore reported, an `Allow` placed in a second group for the same crawler counts, and an exact-path `Allow` such as `Allow: /$` beside `Disallow: /` does not hide an allowlist group that drops the `Disallow`. Every crawler in a reported group is listed in `uas`, and `crawlerPolicy()` gives the number of flagged agents as `shadowed_agents` and `drift_agents`.

| Export | What it does |
|---|---|
| `crawlerPolicy(txt, unreadable, path)` | Full per-agent policy for one file. `measured:false` with a reason when the file is empty or unreadable: an absence is never reported as a policy |
| `parseGroups(txt)` | RFC 9309 groups: consecutive `User-agent` lines share one group; `Allow`/`Disallow` rules in order |
| `groupFor(groups, ua)` | The group that applies to an agent, per RFC 9309: the most specific matching token wins (version suffix ignored), every group naming that token is combined, a group for a more specific token (`Googlebot-News`) never applies to the general crawler, Google's documented fallbacks (`Google-InspectionTool` obeys `Googlebot`) apply, and `*` is the last resort |
| `starGroup(groups)` | The `*` group, if any |
| `pathAllowed(group, path)` / `rootAllowed(group)` | RFC 9309 matching (`*` anywhere, trailing `$` anchors the end); longest rule wins; `Allow` beats `Disallow` at equal length |
| `ruleMatches(rule, path)` / `decide(rules, path)` | The matcher itself, and the decision with the rule that made it |
| `shadowedGroups(groups)` | Named groups that admit a path a `*` disallow refuses (the group refuses less than `*`) |
| `driftedGroups(groups)` | Named groups that close a path the `*` group keeps open with an `Allow` exception (the group refuses more than `*`), with the `Allow` lines to add |
| `AGENTS` | The agent table: `[token, label, role]` |

`Crawl-delay`, `Sitemap` and unknown fields are ignored, and percent-encoding is not normalised (rules and paths are compared as written). `Disallow: /` + `Allow: /$` opens the homepage and nothing else.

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

Three verdicts, never two. **Verified**: the address is inside a range the claimed operator publishes. **Spoofed**: it is outside every range that operator publishes. **Unverifiable**: the operator publishes no feed (Common Crawl, ByteDance, Meta) or the feed could not be read, and that is reported as unverifiable, not as forgery. The forged rate divides by verified + spoofed only. A user-agent is a self-assertion and proves nothing on its own.

| Export | What it does |
|---|---|
| `identifyBot(ua)` | The named crawler token in a user-agent, longest match wins; `null` for browsers |
| `verifyLines(lines, ranges)` | String or array of log lines → tally, rate, per-line verdicts. One call reads the first <!-- facts:log-max-lines -->200<!-- /facts --> non-empty lines and at most <!-- facts:log-max-chars -->20000<!-- /facts --> characters, and `counted` says how many lines it read; pass a longer log in parts |
| `verifyBotIP(bot, ip, ranges)` | `true` / `false` / `null` for one hit |
| `loadRanges(fetch)` | Fetches the operators' published IP feeds (<!-- facts:feed-operators -->OpenAI, Anthropic, Perplexity, Google, Bing, Apple, DuckDuckGo, Mistral, Ahrefs, Amazon<!-- /facts -->) into the shape the verifier reads. The only network call in this module; an absent feed makes its operator unverifiable |
| `ipInCidr(ip, cidr)`, `ip4ToInt`, `ip6ToBig` | Range matching, IPv4 and IPv6 (including IPv4-mapped) |
| `BOT_TOKENS`, `BOT_FEED_OF`, `BOT_IP_FEEDS`, `CRAWLERS` | The tables: tokens, token → feed family, feed URLs, and the operator/role/purpose table |

The same check is free online: [crawlcheck.io](https://crawlcheck.io/) and the `verify_crawler_log` MCP tool.

## quotable — what an answer engine can lift from the page

```js
import { quotable } from "crawlcheck-core/quotable";

const { signals } = quotable(html, "Acme Fencing LLC");

signals.lead_defines;    // does the first sentence say what this IS
signals.answer_units;    // short paragraphs that carry a checkable fact
signals.quotable_share;  // % of sentences an engine could attribute unedited
signals.faq_questions;   // declared in FAQPage markup
signals.faq_visible;     // ...and actually readable on the page
```

The question is not whether the copy is good. It is whether, when an answer engine wants to state a fact about this page, there is a sentence on it that can be lifted **as it stands**, or whether the engine has to assemble one, in which case the answer carries the engine's wording rather than yours.

The module returns readings (counts and shares), not a grade. FAQ markup is checked against the whole visible page, and counts come from body paragraphs and list items with navigation, header, footer and forms removed, because a nav menu is not prose.

| Export | What it does |
|---|---|
| `quotable(html, nameHint)` | Parses the page's JSON-LD and returns `{ signals }` in one call |
| `quoteSignals(html, nodes, nameHint)` | The reader. `nodes` comes from `ldGraphNodes(html)`; `null` when the input has no `<body>` |

To see how a page grades, run the free scan at <https://crawlcheck.io/>.

## rows — the three-state row

```js
import { tgt, pctScore } from "crawlcheck-core/rows";
```

A row is `{ k, cur, opt, ok, why }`: the check, what this page currently does, what it should do, the verdict, and why it matters. **`ok: null` is the third state**: measured but not counted, for a signal that does not apply to this kind of site or is informational. `pctScore()` counts only rows with a verdict and returns `null`, never `0`, when there are none: an unmeasured section is not a failing one. That is why a service-area business is not marked down for having no street address.

## surfaces — markdown negotiation and agent files

```js
import { agentSurfaces, grab } from "crawlcheck-core/surfaces";

const root = await grab("https://example.com/");
const out = await agentSurfaces("https://example.com", root);

out.found.markdown;    // Accept: text/markdown got a text/markdown answer
out.found.agents_md;   // an authored /agents.md, not a 200 of HTML
out.found.link_header; // read off the root response, no extra request
out.evidence.markdown; // { content_type: "text/markdown; charset=utf-8" }
```

Two rules make these checks trustworthy. **Markdown negotiation is tested in its own request**, never as a side effect of how the page was fetched; every other request sends a browser-shaped `Accept`, as real crawlers do, so a site that serves markdown to `*/*` is not mistaken for its HTML page. And **a 200 that answers with HTML is a soft 404**: a catch-all route that returns its app shell for `/agents.md` or a `.well-known` path does not count as having the file.

| Export | What it does |
|---|---|
| `agentSurfaces(base, root)` | The `.well-known` probes, the Link header off `root`, and the markdown negotiation request |
| `grab(url)` | A fetch with a crawler user-agent, a browser-shaped Accept, a timeout and a body-size cap |
| `skillMd(host)` / `agentsMd(host)` | `/SKILL.md` with its YAML frontmatter, `/agents.md`, both with the soft-404 rule |
| `agentSurfaceRows(result)`, `surfaceApplicability(result)` | The rows, including the not-applicable wording |
| `looksHtml(body, ctype)`, `abortable`, `UA`, `CRAWLER_ACCEPT`, `TIMEOUT_MS`, `SURFACE_PATHS` | The pieces, exported so a caller can reproduce one probe |

## jsonld — the entities a page declares

```js
import { ldGraphNodes } from "crawlcheck-core/jsonld";
ldGraphNodes(html); // root nodes and @graph children, merged by @id
```

A node nested inside another node is a **value** (a PostalAddress, an Offer, an Answer), not a subject the page is asserting. And the **same `@id` twice is one subject**: statements are merged and `@type` is unioned, the way RDF reads them.

## images — what an engine can learn from the pictures

```js
import { imageSignals, imageRows } from "crawlcheck-core/images";

const sig = imageSignals(html);
// { total, no_alt, empty_alt, no_dimensions, lazy, lazy_above_fold,
//   modern_format, svg, og_image, ld_image, ld_imageobject, ... }
imageRows({ images: sig });   // rows in the three-state format above
```

`alt=""` **is not a missing alt.** It is the correct markup for a decorative image, so only a missing *attribute* is reported as a problem. File format and hero priority are shown as information, not defects, and a page with no images returns one informational row instead of a zero.

## SDKs

- **`sdk/`**: [`@crawlcheck/sdk`](https://www.npmjs.com/package/@crawlcheck/sdk) (npm), the typed client for the CrawlCheck API and the zero-dependency offline verifier for signed answers, evidence bundles and receipts.
- **`sdk-python/`**: [`crawlcheck`](https://pypi.org/project/crawlcheck/) (PyPI), the same client and verifier for Python, no dependencies.

## Tests

```bash
npm test            # no network; live checks are skipped
CC_LIVE=1 npm test  # adds the live checks
```

The suite covers RFC 9309 group parsing and matching, the shadowing case both ways, unreadable inputs, IPv4/IPv6 range logic and the three verdicts, the quotable reader, the image reader, the agent-file probes (including the soft-404 rule and the single markdown request), and checks against real robots.txt files and real log lines.

## Sponsors

crawlcheck-core and the SDKs are MIT licensed and free to use. If they save you time, you can [sponsor the work on GitHub](https://github.com/sponsors/emmanuelorta): sponsorship pays for fixes, tests against real sites, and keeping the libraries in step with how crawlers and agents behave.

## Licence

MIT. Built by [Emmanuel Orta](https://emmanuelorta.com/). The service itself is at [crawlcheck.io](https://crawlcheck.io): a free A–F audit of what AI crawlers and agents are served, no account.
