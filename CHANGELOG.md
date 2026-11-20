# Changelog

All notable changes to Laravel Canary are documented here.

## 1.0.1 - Unreleased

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
