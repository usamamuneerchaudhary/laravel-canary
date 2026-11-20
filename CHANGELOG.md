# Changelog

All notable changes to Laravel Canary are documented here.

## 1.0.0 - 2026-11-15

- Added decoy route registration after application routes, skipping existing app URIs, returning standard `404` responses without starting a session, and throttling repeat decoy captures per IP.
- Added credential canaries via `canary:token`, configured canary identities, auth attempt and forced-logout listeners, request header/input inspection, and SQL query binding inspection.
- Added high-confidence payload fingerprinting for path traversal, SQL injection, and command injection in alert-only mode.
- Added strict header allow-listing, token masking, cooldown-controlled log and queued `afterCommit` webhook alerts, and `canary:prune`.
- Added optional Filament v5 `CanaryPlugin` with read-only `CanaryTripResource` and `CanaryTokenResource` gated fail-closed behind `canary.view`.
