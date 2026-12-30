---
name: check-an-mcp-server
description: Look at a remote MCP server before connecting to it, or see whether its tools changed since it was last read. Use when the person asks whether an MCP server is what it claims, what tools it serves, or whether an approved server has changed.
---

# Check an MCP server

Useful when the person is about to add a remote MCP server, or already approved one and wants to know whether it is still the same.

## How

1. Get the server's address or the domain that hosts it.
2. Before connecting: call `mcp_servers` (or `mcp_precheck` for a single endpoint). It reports which MCP servers the domain really serves and what their tool lists say.
3. For a server looked at before: call `mcp_compare`. It reports whether the tool list changed since the earlier reading, and what changed (a tool added, removed, or its description rewritten).
4. For a go or no-go on connecting, call `preflight` with the action `connect`.
5. Report what was found: the tools served, anything that changed, and the date of each reading.

## What this does and does not show

- An unchanged tool list does not mean a tool is safe. It means the definition read today matches the one read before.
- A changed list is not proof of bad behaviour. Most changes are ordinary releases. Show the change and let the person decide.
- A server that needs a sign-in can only be read as far as it answers without one.
