<p align="center">
  <a href="https://github.com/usamamuneerchaudhary/laravel-canary">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/usamamuneerchaudhary/laravel-canary/main/art/banner/readme-banner-dark.png">
      <img alt="Laravel Canary. Honeypots, honey tokens and probe detection for Laravel." src="https://raw.githubusercontent.com/usamamuneerchaudhary/laravel-canary/main/art/banner/readme-banner-light.png" width="100%">
    </picture>
  </a>
</p>

# Laravel Canary

Application-layer honeypots, credential canaries, and threat payload detection for Laravel.

Laravel Canary catches scanners, reconnaissance bots, and leaked-credential probes in production without altering normal traffic or putting sensitive headers in logs.

Pair it with [Gatekeeper Audit](https://github.com/usamamuneerchaudhary/gatekeeper-audit) for defense in depth: Gatekeeper flags missing object-level authorization before deploy, while Canary alerts when attackers probe production.

## The Problem It Solves

Most Laravel applications focus on static prevention: authentication middleware, policies, and validation. When automated scanners probe production, they leave behind scattered `404`s or `500`s that look like noise. If an API key leaks from a staging doc, a backup, or a developer machine, or if someone probes an endpoint with SQL injection payloads, you often have no early warning before real data is touched.

Traditional fixes carry their own tradeoffs:

- **Noisy WAF rules**: Aggressive regex blocking on normal routes can lock out legitimate users who type apostrophes, SQL keywords, or technical terms.
- **Dangerous auto-bans**: Blacklisting an IP on a single probe can block entire offices, mobile carriers (CGNAT), or Cloudflare edge nodes if proxies are misconfigured.
- **Leaky logs**: Dumping raw request headers into logs or Slack alerts often leaks `Cookie`, `Authorization`, and session tokens.

Laravel Canary solves this with high-signal, low-risk tripwires built specifically for Laravel's request, auth, and query lifecycle.

## What Is a Canary?

Like a canary in a coal mine, a security canary is a decoy asset or tripwire placed where legitimate users and normal application code have no reason to go.

Because real users never request `/wp-login.php` on a custom SaaS app, never authenticate with a retired honey token, and never send `UNION ALL SELECT ... FROM` in a URL parameter, any contact with a canary is a high-confidence signal of reconnaissance or misuse.

## How It Protects Your Application

1. **Decoy Routes (Application Honeypots)**
   Registers unadvertised bait endpoints such as `/.env`, `/.env.backup`, `/.git/config`, `/wp-login.php`, `/wp-admin`, `/xmlrpc.php`, `/phpinfo.php`, `/adminer.php`, `/actuator/health`, `/api/v1/debug`, and `/server-status`. Any path your application already defines is skipped automatically. Every hit returns your app's standard `404` without revealing that a trap exists.

2. **Credential Canaries (Honey Tokens and Identities)**
   Generates non-loginable `cnr_...` tokens via `php artisan canary:token` that you can plant in decoy `.env` files, internal runbooks, or honey configs, alongside optional canary identities (such as `canary-admin@localhost`). Canary watches authentication attempts, `Authorization` headers (Bearer and both parts of Basic credentials), request inputs, and SQL query bindings. If a canary identity ever authenticates, Canary immediately logs the session out and raises a critical alert.

3. **Payload Fingerprinting (Reconnaissance Detection)**
   Inspects request paths, query and form keys and values, and bounded text/JSON/XML bodies for high-confidence path traversal, SQL injection (`UNION SELECT`, tautologies, time-based blind payloads, stacked DDL), and command injection patterns. Fingerprints record and alert only, never blocking or throttling real routes.

4. **Strict Redaction and Cooldown Alerting**
   Stores only allow-listed headers (`User-Agent`, `Accept`, `Host`, `Referer`, `X-Forwarded-For`, etc.) and strips `Cookie`, `Authorization`, `X-Api-Key`, CSRF headers, and any matched `cnr_...` secrets from excerpts and webhook payloads. `Referer` is reduced to its origin so reset tokens in its path or query are never stored. Alerts go to your Laravel log, dispatch the `CanaryTripped` event for custom workflows, and queue Slack-compatible JSON webhooks with optional HMAC signatures (`X-Canary-Signature`). Repeat alerts for the same IP, kind, and signal collapse for 15 minutes by default.

5. **Filament v5 Visibility**
   Includes an optional `CanaryPlugin` with read-only `Canary Trips` and `Canary Tokens` resources, gated fail-closed behind the `canary.view` ability.

## How It Affects Your Laravel App

Laravel Canary is designed to observe without getting in the way of normal users or degrading availability:

- **Zero impact on normal responses**: Decoy routes return your standard `404` with no `sleep()` calls that could tie up PHP-FPM or Octane workers. Fingerprint and token middleware runs in a `finally` block after the response is built and never modifies status codes or bodies.
- **No accidental lockouts**: Fingerprints never trigger IP bans or rate limits. Decoy throttling only stops Canary from recording repeat hits and firing repeat alerts past `max_attempts` (default `5` per `15` minutes) for that IP, while still returning `404`.
- **No session or cookie overhead on probes**: Decoy routes do not use the `web` middleware group, so bot sweeps never create sessions or set cookies.
- **Fail-open storage**: Trip recording, rate limiting, and cooldown checks run inside `try/catch` guards. If your database or cache backend is temporarily unavailable, Canary logs a warning and lets the request complete normally.
- **Bounded inspection**: Raw body inspection skips `GET`/`HEAD`/`OPTIONS` requests and binary uploads (such as multipart files), reading at most `8192` bytes (`canary.fingerprints.max_body_bytes`) for text, JSON, or XML payloads. URL-encoded form fields are inspected individually rather than as one raw string.
- **Lightweight query watching**: The `DB::listen` hook skips queries with empty bindings, ignores `canary_trips` and `canary_tokens`, returns immediately when no tokens or identities are configured, caches SHA-256 token hashes in memory and cache without decrypting secrets, and compares values with `hash_equals`.
- **Route caching compatible**: Decoy routes register inside `booted()` after application routes load. Running `php artisan route:cache` compiles them cleanly; when routes are already cached, Canary skips duplicate registration at runtime.
- **Catch-all routes win**: Laravel matches routes in registration order, so an application catch-all such as `Route::get('/{any}', ...)->where('any', '.*')` answers bait paths before the decoys see them. `Route::fallback()` is matched last and does not interfere.
- **Never reads disk files**: Decoy handlers for `/.env` or `/.git/config` never touch the filesystem; they immediately record metadata and call `abort(404)`.

## Installation

```bash
composer require usamamuneerchaudhary/laravel-canary
```

Run the migrations:

```bash
php artisan migrate
```

Publish the configuration if you want to customize decoy paths, fingerprint rules, or retention:

```bash
php artisan vendor:publish --tag=canary-config
```

## Configuration and Production Notes

- **Web server forwarding**: Nginx and Apache often block dotfiles such as `/.env` or `/.git/config` before requests reach PHP. Forward bait paths you want to observe to `index.php`. Canary handlers never read `.env` or any file from disk.
- **Trusted proxies**: Configure Laravel's trusted proxies (`bootstrap/app.php`) when running behind Cloudflare, a load balancer, or Nginx so `$request->ip()` reflects the client rather than the proxy.
- **Webhooks and Slack**: Set `CANARY_WEBHOOK_URL` to receive redacted JSON POST alerts after database transactions commit. Payloads include a top-level `text` summary compatible with Slack incoming webhooks alongside structured fields, and an optional `X-Canary-Signature` HMAC header when `CANARY_WEBHOOK_SECRET` is set. Ensure a queue worker is running if your queue connection is not `sync`. On the `sync` queue the webhook is sent inside the request that tripped it (bounded by `webhook_timeout_seconds`), so a real queue is recommended in production.
- **Transactions**: Credential canaries can trip on a query inside one of your application's database transactions. If that transaction rolls back, a trip written on the same connection rolls back with it and its webhook is discarded. Set `canary.storage.connection` to a dedicated connection (a second connection entry pointing at the same database works) to keep those trips.

## Credential Canaries

Issue a decoy token to place in a honey document or decoy config:

```bash
php artisan canary:token deploy-env-bait
```

The plaintext token (`cnr_...`) is printed once. The database stores an encrypted copy and a SHA-256 hash; runtime checks compare hashes without decrypting secrets.

List or revoke tokens without exposing secrets:

```bash
php artisan canary:token --list
php artisan canary:token --revoke=deploy-env-bait
```

Configure non-loginable canary identities in `config/canary.php`:

```php
'credentials' => [
    'enabled' => true,
    'identities' => [
        'canary-admin@localhost',
    ],
],
```

## Filament Panel Integration

Mount `CanaryPlugin::make()` in your panel provider:

```php
use Usamamuneerchaudhary\Canary\CanaryPlugin;

public function panel(Panel $panel): Panel
{
    return $panel
        ->plugin(CanaryPlugin::make());
}
```

Access is fail-closed through the `canary.view` gate. Define the gate in your `AppServiceProvider`:

```php
use Illuminate\Support\Facades\Gate;

Gate::define('canary.view', fn ($user): bool => $user->is_security_admin);
```

## Pruning

Trips older than `canary.storage.retention_days` (30 days by default) are pruned daily by the scheduler, or on demand:

```bash
php artisan canary:prune --days=30
```

## Testing

```bash
composer test
```

## Security

See [SECURITY.md](SECURITY.md) for reporting vulnerabilities.

## License

MIT. See [LICENSE.md](LICENSE.md).
