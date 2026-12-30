# Changelog

## 1.19.3 (2026-12-30)

- No code change. This version is published from the public repository, so npm attaches a provenance attestation again. Versions 1.17.1 to 1.19.2 were published without one.

## 1.19.2 (2026-12-21)

- `toolSetDigest` reads all three input forms of mcp-tool-set-digest/1 section 3: the tools array, a `tools/list` result object, and a JSON-RPC response. Before this only the array was read and the other two gave `TSD-TOOL`.
- A result object with a `nextCursor` member, an empty string included, gives `TSD-PAGE`. An object with both a `tools` and a `result` member gives `TSD-TOOL`. Digests of a bare array are unchanged.
- Tests: the specification's current 94 vectors (73 before), plus the wrapper cases.

## 1.19.1 (2026-12-16)

- `logCheck` summary names the witness job, not a vendor, and reports "up to the head the witness job co-signed" when the record passed (`witnessed.ok`), not on the token alone. Docstrings reworded the same way. No change to what is checked.

## 1.19.0 (2026-12-16)

- The witness job now co-signs each head with its own Ed25519 key, pinned in this release and published, signed, at `https://crawlcheck.io/api/v1/log/witness/key`. `logCheck` verifies that co-signature (`witnessed.cosig`) and compares the published key with the pinned one.
- `logCheck`: a record without the earlier identity token passes on the co-signature alone; a record without a co-signature (an older server) is checked on the token as before; when both are present both must hold (`witnessed.ok`). `witnessed.warning` is set only when one of them fails.
- New: `WITNESS_KEY`, `witnessMessage(batch, sth, time)`, `verifyWitnessCosig(cosig, batch, sth, opts)`.
- The witness is described as what it is: CrawlCheck's own separately keyed scheduled job, run outside the serving system, not an independent party.

## 1.17.1 (2026-12-16)

- The client names itself: requests carry `User-Agent: crawlcheck-sdk-js/<version>` (in a browser, where User-Agent cannot be set, `X-CrawlCheck-Client`). A User-Agent you set in `headers` is kept.
- `agent` client option: the agent name every `preflight` and `guard()` sends when a call passes none, so MCP connect guards (`withPreflight`, `withContinuity`) are named too. Default: `CRAWLCHECK_AGENT`, else the running app's package name, else `unnamed-sdk-client` with one console warning. `SDK_VERSION` exported.

## 1.17.0 (2026-12-16)

- `observerIdentity(checks)`: reads `checks.observer_identity`, the new name for whether a second-observer reading's key is bound to a signed run identity, and falls back to `checks.github_identity` (deprecated, served until 2027-06-16).
- Types: `observer_identity` beside `github_identity` on observation checks.
- `WITNESS_TOKEN_ISSUER` exported: the witness token's expected issuer.
- Witness-token verdict texts name "the token issuer" instead of a vendor. The checks are unchanged.

## 1.16.7 (2026-12-10)

- No code change. The package's maintainer contact is now contact@crawlcheck.io; this release carries it into the package record.

## 1.16.6 (2026-12-09)

- `withPreflight` with `continuity`: when CrawlCheck's decision refuses the connection, the `decision_refused` event's `detail` now carries why, taken from the signed receipt: its `reason_codes` and, for a connect scoped to an approved tool list, the tool count and `tools_sha256` CrawlCheck read next to the approved one, with the read time. Before, the record said only "decision is block", so a block could not be traced to the list that caused it without the receipt. Prompted by Alex (HISTOR).

## 1.16.5 (2026-12-09)

- `withPreflight`: when the wrapper's own `tools/list` read fails during connect (it throws, or the answer is not a list), it is read once more before the result is classified. Set the wait with `listRetryMs` (default 1000). If the second read succeeds, the check compares that list, so a server that was mid-deploy is judged on the list it actually serves rather than recorded as unavailable. If both reads fail, the class is unchanged (`server_unavailable` or `response_malformed`), and `detail` keeps both errors. Suggested by Alex (HISTOR).

## 1.16.4 (2026-12-06)

- First release published from this public repository with npm provenance: the package now carries a signed statement of the source commit and the build that produced it (`npm audit signatures` checks it). No code change from 1.16.3.

## 1.16.3 (2026-12-06)

- `withPreflight` with `continuity`: when the wrapper's own `tools/list` throws during connect (the server answered 502, the connection dropped), the record now says `server_unavailable` and keeps the error text in the event's `detail`. Earlier releases recorded `response_malformed` ("the tool list could not be parsed") and dropped the error, so a check during an outage read as a server sending something unreadable. A `tools/list` answer that is not a list is still `response_malformed`. Both classes pause by default, so the connect decision is unchanged. `continuityCheck` takes a new `listError` option. Reported by Alex (HISTOR).

## 1.16.2 (2026-12-02)

- The package now ships `examples/` (`mcp-preflight-demo.mjs`, `receipt-roundtrip.mjs`). The README pointed to the MCP demo, but earlier packages held only `dist/`, `README.md` and `CHANGELOG.md`. No code change.

## 1.16.1 (2026-12-02)

- Every CrawlCheck request now has a time limit (`timeoutMs`, default 30000, 0 turns it off). Before this release the JavaScript client set none, so a service that accepted the connection and never answered left `guard()` waiting for ever; it now returns `proceed: false` with `failure_class: "check_timeout"`. The Python client already had a 30 second limit.

## 1.16.0 (2026-11-25)

- Security: verification now fails closed, so forged signed answers that earlier releases could report as accepted are rejected; upgrading is advised.
- The signing policy is read at the latest time a document states inside its signed body; `signature.signed_at` can move that time later, never earlier. `created_at` and `approved_at` count as body times.
- The client keeps a log head only when a key CrawlCheck publishes for log heads signed it (`resolve`, `resolveBatch`, `logGossip`, `logCheck`). Other heads are ignored and listed in `client.logIgnored`. New: `logPrune`, the `keyPolicy` option of `logObserve` / `logGossip`, and `issuer_checked` on stored heads and forks. `guard()` re-checks forks a saved store holds before it refuses on them.
- A document whose signed body states no time is refused when the signing policy does not accept its key for that object now (a retired key, a key of another purpose): `signature.signed_at` alone never places a document at an earlier time, whether it is present or left out.
- With key ids alone (`publishedKids`), a listed id this release does not ship gives `key_policy_code: "purpose_unknown"`: accepted, partial, never `accepted_strict`. `logObserve` does not keep a head under such a key and `guard()` does not act on a decision under one; pass `keyPolicy`.
- `issuer_pinned` is true only when the signature verifies under a key id this release ships. New: `pinnedKeyPolicy()`; with `publishedKids` alone, the purposes of the ids this release knows still apply.
- The command-line verifier exits 0 only when it prints ACCEPTED (1: a check failed or the key is unknown to this release; 3: intact, issuer not checked).
- Every own member of a signed document, lockfile or tool definition is hashed, whatever its name; tools named like built-in object members are compared like any other tool.
- API types regenerated from the current API description.
- The package ships the built code, README and changelog only; tests, fixtures and examples stay in the source repository.
