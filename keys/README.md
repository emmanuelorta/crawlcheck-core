# CrawlCheck public signing keys (mirror)

This folder mirrors the public keys CrawlCheck signs with, so a signature can be checked without asking crawlcheck.io.

- `directory.json`: the public key directory, as served at https://crawlcheck.io/.well-known/http-message-signatures-directory
- `rotation.json`: the rotation record, as served at https://crawlcheck.io/.well-known/security-key-rotation.json
- The same key ids are published in DNS as TXT records at `_crawlcheck-keys.crawlcheck.io` (the zone is DNSSEC-signed).

Kept in step daily by the keys-mirror workflow. If a key id here, in DNS and on the site ever disagree, trust none of them until they agree again.
Public keys only. No private key is ever stored in this repository.
