# CrawlCheck hook

One check before an agent fetches a page or calls a remote MCP tool. It warns, asks the person or blocks, each time for a named reason, and shows when a tool's text changed since it was last seen.

- `crawlcheck-hook.mjs` is the file served at https://crawlcheck.io/crawlcheck-hook.mjs. Its SHA-256 is printed on https://crawlcheck.io/for-agents; compare before you install.
- `plugin/` is the same file packaged as a Claude Code plugin.
- `test/` holds the tests. They use no network: `node --test hook/test/crawlcheck-hook.test.mjs` from the repository root.

When crawlcheck.io gives no answer, the hook asks the person instead of staying silent. A name that resolves to a private address, or to a private and a public address at once, is asked about as well.

Install steps and the full list of reasons: https://crawlcheck.io/for-agents#install
