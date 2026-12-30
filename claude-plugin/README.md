# CrawlCheck for Claude

CrawlCheck answers questions about a website or an MCP server from its own measurements, and signs each answer so it can be checked offline. This plugin adds the CrawlCheck connector and three skills to Claude.

CrawlCheck (crawlcheck.io) is owned by VSNARY. It is not affiliated with other products that use a similar name.

## Install

In Claude Code:

    /plugin install crawlcheck --marketplace emmanuelorta/crawlcheck-core

In Claude on the web or desktop, add it from the plugin directory once it is listed there.

## What you can ask

- "Is example.com safe to buy from?" A signed decision for one action on one site: allow, warn, require confirmation, block or unsupported, with the evidence it rests on.
- "Can ChatGPT and Claude read my site?" A graded scan from A to F with every finding, what was measured and the first fix.
- "Did this MCP server change since I approved it?" The tools a server really serves, and what changed since the last reading.

## What is in the plugin

| Part | What it is |
|---|---|
| Connector | The remote MCP server at `https://crawlcheck.io/mcp`. No sign-in, no key. 22 tools, all free. |
| Skill `check-a-site` | How to ask for a decision about one action on one site and how to read the answer. |
| Skill `can-ai-read-my-site` | How to scan a site and explain the result to its owner. |
| Skill `check-an-mcp-server` | How to look at a remote MCP server before connecting, and how to see whether it changed. |

The plugin contains no hooks, no scripts and no local programs. Nothing runs on your computer.

## What leaves your computer

Only what a tool call needs. When Claude calls a CrawlCheck tool, the call goes to `https://crawlcheck.io/mcp` with the tool's inputs: usually a domain name, sometimes an address, an action, or text you asked it to check. Your prompt, your files and your other tools are not sent. A scan stores a public report page for the scanned domain. Privacy policy: https://crawlcheck.io/policy

## What an answer means

- Every answer comes from fetches CrawlCheck made, each with the time it was read. None is written by a model.
- Decisions and records are signed with Ed25519 keys published by CrawlCheck ([key directory](https://crawlcheck.io/.well-known/http-message-signatures-directory)), and there is an [offline verifier](https://crawlcheck.io/crawlcheck-verify.mjs).
- A decision is not an approval of a site, and an unchanged tool list is not proof that a tool is safe.

## Limits

5 scans per 10 seconds per address. Other tools are limited per address as described in the API reference: https://crawlcheck.io/docs/api

## Support

Documentation: https://crawlcheck.io/docs/quickstart

Questions and problems: contact@crawlcheck.io

## License

MIT. See `LICENSE`.
