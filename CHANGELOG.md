# Changelog

crawlcheck-core. Dates are release dates. The SDKs keep their own changelogs in `sdk/` and `sdk-python/`.

## 0.6.6 (2026-12-16)

- **robots: a named group is now compared with `*` in both directions.** New `driftedGroups(groups)` reports named groups that refuse a path the `*` group keeps open with an `Allow` exception, the case where a group copies the `*` `Disallow` lines but not the `Allow` lines (for example `*` has `Allow: /wp-content/*.css` and `Disallow: /wp-content/`, and a Googlebot group repeats only `Disallow: /wp-content/`, so Googlebot alone is refused the site's CSS). Each finding lists the paths closed, the rule that closes each, and the `Allow` lines to add. A group that refuses the whole site is not reported.
- `crawlerPolicy()` returns `drift` and `drift_groups`, and each agent gains `rules_drifted`.
- `shadowedGroups()` now judges by decision instead of rule text: a group whose own `Allow` reopens a path that its `Disallow` covers is reported (before, `Disallow: /` plus `Allow: /wp` hid a lost `Disallow: /wp-admin/`).
- Both checks combine every group that names the same crawler before comparing (RFC 9309 2.2.1), so an `Allow` or `Disallow` placed in a second group for that crawler counts, and a crawler named in two groups is reported once.
- Tests for both directions, the `/wp-content/*.css` pattern, combined groups, and an anonymised real-world file.

## 0.6.5 (2026-12-16)

- Documentation release: README and source comments rewritten for users. No code change.

## 0.6.4 (2026-12-16)

- robots: an `Allow` for exactly the same path as a `*` `Disallow` is a stated exception, not shadowing. `Allow: /` still excuses nothing.
