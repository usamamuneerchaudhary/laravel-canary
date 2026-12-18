# Changelog

All notable changes to Laravel Canary are documented here.

## 1.0.2 -  2026-12-18

- Fixed trips being lost when a scanner sends invalid UTF-8 in the user agent, headers, path, or body: the JSON `headers` cast threw and strict MySQL or Postgres rejected the row. Invalid bytes are now replaced before storage.
- Fixed canary tokens sent as a Basic auth username or password (for example `curl -u cnr_...:`) not being detected; Basic credentials are now decoded and each part is checked.
- Fixed the Filament resources checking the default auth guard instead of the panel's guard, which hid them on panels that use `->authGuard(...)`.
- Fixed the `cmd_injection` and `sqli_tautology` rules matching ordinary prose such as `thanks; id love to` and `"hello" and true friends`.
- Fixed canary tokens and matched secrets in the User-Agent being stored unmasked in the `user_agent` column and sent in webhook payloads; they were only masked in `headers`.
- Changed the stored `Referer` header to its origin (scheme, host, and port) so reset tokens and signed URL signatures in the path or query are never stored or sent to webhooks. A relative or malformed `Referer` is dropped.
- Changed trip recording to write the trip and token counter in one transaction, which runs as a savepoint inside an open application transaction, so a failed Canary insert no longer leaves a Postgres transaction aborted.
- Added `.gitattributes` so tests and CI files are not shipped in the Composer archive, and Dependabot for GitHub Actions.

## 1.0.1 - 2026-12-02

- Fixed canary tokens sent to decoy routes (for example `Authorization: Bearer cnr_...` against `/.env`) recording only a decoy trip; they now also record a critical credential trip and increment the token's trip count.
- Fixed custom-format token secrets being stored and sent to webhooks in clear; the matched secret is now redacted from paths, excerpts, and headers, including URL-encoded forms. `TokenStore::matchValue()` now also returns the matched `value`.
- Fixed `cnr_` tokens in allow-listed headers such as `Referer` being stored unmasked.
- Fixed one HTTP request recording duplicate critical trips when a token is both sent and looked up in SQL; each token or identity now records once per request. A successful login with a canary identity is always recorded, and queue workers and console commands are not deduplicated.
- Fixed webhook target checks missing decimal, hex, octal, and short-form IPv4 loopback hosts, IPv4-mapped IPv6, and `fe80::/10`; the check now also runs before the payload is encoded and signed.
- Changed the prune schedule to register when the scheduler is resolved instead of on every console boot.
- Changed `canary:prune` to delete in batches of 1,000 rows.
- Changed the requirement from individual `illuminate/*` packages to `laravel/framework` `^11.0|^12.0|^13.0`.
- Documented that trips recorded inside a rolled-back application transaction are lost unless `canary.storage.connection` points at a dedicated connection.

## 1.0.0 - 2026-11-15

- Added decoy route registration after application routes, skipping existing app URIs, returning standard `404` responses without starting a session, and throttling repeat decoy captures per IP.
- Added credential canaries via `canary:token`, configured canary identities, auth attempt and forced-logout listeners, request header/input inspection, and SQL query binding inspection.
- Added high-confidence payload fingerprinting for path traversal, SQL injection, and command injection in alert-only mode.
- Added strict header allow-listing, token masking, cooldown-controlled log and queued `afterCommit` webhook alerts, and `canary:prune`.
- Added optional Filament v5 `CanaryPlugin` with read-only `CanaryTripResource` and `CanaryTokenResource` gated fail-closed behind `canary.view`.
