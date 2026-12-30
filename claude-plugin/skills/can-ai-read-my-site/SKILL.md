---
name: can-ai-read-my-site
description: Scan a public website and explain how it reads to AI crawlers and search agents, with a grade, the findings and the first fix. Use when a site owner asks whether ChatGPT, Claude, Perplexity or Google can read, crawl or cite their site.
---

# Can AI read my site?

Useful when the person owns or works on a site and asks why AI assistants do not find, read or cite it, or wants an audit of robots.txt, llms.txt, structured data or what each crawler is served.

## How

1. Ask for the domain if it was not given.
2. Call `scan_domain` with the domain. It takes several seconds and returns a grade from A to F, section scores, findings and a link to the full report. A null grade means the site was not measured (refused, unreachable or not a site), not that it scored low.
3. Lead with the grade and the one finding that costs the most. Then list the remaining findings in order of weight, each with what was measured.
4. For a single question, a narrower tool is quicker:
   - which AI crawlers can reach the site: `crawler_path`
   - what robots.txt allows each crawler: `resolve_robots`
   - what the site lets AI do with its pages: `resolve_rights`
   - what a crawler finds in the sitemap: `inspect_sitemap`
   - a correction for a known finding: `fix_plan` (it changes nothing on the site)
5. Give the report link so the person can open the evidence.

## Notes

- Scans are limited to 5 per 10 seconds per address. One scan per domain is enough; a domain scanned in the last 2 minutes returns the same report.
- The scanner sends other crawlers' user-agent strings to see what each is served. Log lines with those names during a scan are the scan, not visits by those crawlers.
- Findings come from fetches CrawlCheck made, each dated. None is written by a model.
