# Changelog

## 1.19.3 (2026-12-30)

- No code change. The version number follows the JavaScript SDK, which was republished with npm provenance.

## 1.19.2 (2026-12-21)

- `tool_set_digest` reads all three input forms of mcp-tool-set-digest/1 section 3: the tools array, a `tools/list` result object, and a JSON-RPC response. Before this only the array was read and the other two gave `TSD-TOOL`.
- A result object with a `nextCursor` member, an empty string included, gives `TSD-PAGE`. An object with both a `tools` and a `result` member gives `TSD-TOOL`. Digests of a bare array are unchanged.
- Tests: the specification's current 94 vectors (73 before), plus the wrapper cases.

## 1.19.1 (2026-12-16)

- `log_check` summary names the witness job, not a vendor, and reports "up to the head the witness job co-signed" when the record passed (`witnessed.ok`), not on the token alone. Docstrings reworded the same way. No change to what is checked.

## 1.19.0 (2026-12-16)

- The witness job now co-signs each head with its own Ed25519 key, pinned in this release and published, signed, at `https://crawlcheck.io/api/v1/log/witness/key`. `log_check` verifies that co-signature (`witnessed.cosig`) and compares the published key with the pinned one.
- `log_check`: a record without the earlier identity token passes on the co-signature alone; a record without a co-signature (an older server) is checked on the token as before; when both are present both must hold (`witnessed.ok`). `witnessed.warning` is set only when one of them fails.
- New: `WITNESS_KEY`, `witness_message(batch, sth, time)`, `verify_witness_cosig(cosig, batch, sth, key=, published=)`.
- The witness is described as what it is: CrawlCheck's own separately keyed scheduled job, run outside the serving system, not an independent party.

## 1.18.1 (2026-12-16)

- `agent` client option: the agent name every `preflight()` and `guard()` sends when a call passes none, so `with_preflight` connect guards are named too. Default: `CRAWLCHECK_AGENT`, else the running script's name, else `unnamed-sdk-client` with one warning. The client already sends `User-Agent: crawlcheck-python/<version>`. Same change as @crawlcheck/sdk 1.17.1.

## 1.18.0 (2026-12-16)

- `observer_identity(checks)`: reads `checks["observer_identity"]`, falling back to the deprecated `checks["github_identity"]` (served until 2027-06-16).
- `WITNESS_TOKEN_ISSUER`: the witness token's expected issuer.
- Witness-token verdict texts name "the token issuer" instead of a vendor. The checks are unchanged.

## 1.17.3 (2026-12-09)

- `with_preflight` with `continuity`: a refused connect decision's `decision_refused` event now carries the receipt's `reason_codes` and, for a scoped connect, the tool count and `tools_sha256` CrawlCheck read next to the approved one. Same change as @crawlcheck/sdk 1.16.6.

## 1.17.2 (2026-12-09)

- `with_preflight`: when the wrapper's own `list_tools` read fails during `initialize` (it raises, or the answer is not a list), it is read once more before the result is classified. Set the wait with `list_retry_s` (default 1.0). If the second read succeeds, the check compares that list. If both reads fail, the class is unchanged (`server_unavailable` or `response_malformed`), and `detail` keeps both errors. Same change as @crawlcheck/sdk 1.16.5.

## 1.17.1 (2026-12-06)

- `with_preflight` with `continuity`: when the wrapper's own `list_tools` raises during `initialize` (the server answered 502, the connection dropped), the record now says `server_unavailable` and keeps the error text in the event's `detail`. Earlier releases recorded `response_malformed` ("the tool list could not be parsed") and dropped the error. A `list_tools` answer that is not a list is still `response_malformed`. Both classes pause by default, so the connect decision is unchanged. `continuity_check` takes a new `list_error` argument.

## 1.17.0 (2026-11-25)

- Security: verification now fails closed, so forged signed answers that earlier releases could report as accepted are rejected; upgrading is advised.
- The signing policy is read at the latest time a document states inside its signed body; `signature.signed_at` can move that time later, never earlier. `created_at` and `approved_at` count as body times.
- The client keeps a log head only when a key CrawlCheck publishes for log heads signed it (`resolve`, `resolve_batch`, `log_gossip`, `log_check`). Other heads are ignored and listed in `client.log_ignored`. New: `log_prune`, the `key_policy` argument of `log_observe` / `log_gossip` / `log_check`, and `issuer_checked` on stored heads and forks. `guard()` re-checks forks a saved store holds before it refuses on them.
- A document whose signed body states no time is refused when the signing policy does not accept its key for that object now (a retired key, a key of another purpose): `signature.signed_at` alone never places a document at an earlier time, whether it is present or left out.
- With key ids alone, a listed id this release does not ship gives `key_policy_code: "purpose_unknown"`: accepted, partial, never `accepted_strict`. `log_observe` does not keep a head under such a key; pass `key_policy`.
- `canon` orders member names by UTF-16 code unit, as the service does (it differed only for names mixing U+E000..U+FFFF with characters above U+FFFF).
- `issuer_pinned` is true only when the signature verifies under a key id this release ships. New: `pinned_key_policy()`; with key ids alone, the purposes of the ids this release knows still apply.
- `python -m crawlcheck preflight` verifies the receipt and exits 1 when it is not accepted, as `verify` does.
- The source distribution ships the package, README and changelog only; tests and examples stay in the source repository.
