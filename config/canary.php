<?php

declare(strict_types=1);

return [
    /*
    |--------------------------------------------------------------------------
    | Master switch
    |--------------------------------------------------------------------------
    | Turn Canary off completely without removing routes or config.
    */
    'enabled' => env('CANARY_ENABLED', true),

    /*
    |--------------------------------------------------------------------------
    | Decoy routes
    |--------------------------------------------------------------------------
    | Unadvertised bait endpoints registered after the application's own routes.
    | Any path already owned by the application is skipped automatically. Every
    | hit returns a standard 404. Past max_attempts, further hits from the same
    | IP still return 404 without capturing bodies or sending repeat alerts.
    */
    'decoys' => [
        'enabled' => true,
        'paths' => [
            '/.env',
            '/.env.backup',
            '/.git/config',
            '/wp-login.php',
            '/wp-admin',
            '/xmlrpc.php',
            '/phpinfo.php',
            '/adminer.php',
            '/actuator/health',
            '/api/v1/debug',
            '/server-status',
        ],
        'throttle' => [
            'enabled' => true,
            'max_attempts' => 5,
            'decay_seconds' => 900,
        ],
    ],

    /*
    |--------------------------------------------------------------------------
    | Credential canaries
    |--------------------------------------------------------------------------
    | Non-loginable identities and generated tokens. Any auth attempt, bearer
    | token, request input, or SQL query binding matching a registered marker
    | records a critical trip without exposing the secret.
    */
    'credentials' => [
        'enabled' => true,
        'identities' => [],
        'watch_queries' => true,
        'watch_requests' => true,
        'logout_if_authenticated' => true,
    ],

    /*
    |--------------------------------------------------------------------------
    | Payload fingerprints
    |--------------------------------------------------------------------------
    | High-confidence patterns inspected on real requests. Matches record a
    | trip and alert only: responses are never throttled or blocked.
    */
    'fingerprints' => [
        'enabled' => true,
        'max_body_bytes' => 8192,
        'exclude_paths' => [],
        'rules' => [
            'path_traversal' => '/(?:\.\.[\/\\\\]|%2e%2e(?:%2f|%5c|\/|\\\\)|\/etc\/(?:passwd|shadow)|boot\.ini|win\.ini)/i',
            'sqli_union_select' => '/\bunion\s+(?:all\s+)?select\s+(?:null\b|\d+|[\'"\*]|\b[a-z_][a-z0-9_]*\s*(?:,\s*[a-z_][a-z0-9_]*\s*)*\bfrom\b)/i',
            'sqli_tautology' => '/(?:\'|")\s*(?:or|and)\s+(?:\d+\s*=\s*\d+|true\s*(?:--|#|\/\*|\)|;|$)|\'[^\']*\'=\'[^\']*\'|"[^"]*"="[^"]*")/i',
            'sqli_time_blind' => '/\b(?:sleep\s*\(\s*\d+\s*\)|pg_sleep\s*\(\s*\d+\s*\)|benchmark\s*\(\s*\d+|waitfor\s+delay\s+[\'"]\d)/i',
            'sqli_stacked_ddl' => '/;\s*(?:drop|truncate|alter)\s+(?:table|database)\b/i',
            'cmd_injection' => '/(?:[;&|`]\s*(?:\/bin\/(?:ba)?sh|whoami\b|id\s*(?:$|[;&|#`)])|uname\s+-a|cat\s+\/etc\/|curl\s+https?:\/\/|wget\s+https?:\/\/)|\$\(\s*(?:whoami|id|uname|cat|curl|wget)\b)/i',
        ],
    ],

    /*
    |--------------------------------------------------------------------------
    | Redaction
    |--------------------------------------------------------------------------
    | Only allow-listed headers are persisted or sent to webhooks. Cookie,
    | Authorization, and proxy secrets are always dropped.
    */
    'redaction' => [
        'allowed_headers' => [
            'accept',
            'accept-language',
            'content-type',
            'host',
            'origin',
            'referer',
            'user-agent',
            'x-forwarded-for',
            'x-forwarded-proto',
            'x-real-ip',
        ],
        'max_excerpt_length' => 256,
        'max_user_agent_length' => 512,
    ],

    /*
    |--------------------------------------------------------------------------
    | Alerts and cooldown
    |--------------------------------------------------------------------------
    | Repeat alerts for the same IP, kind, and signal collapse for the
    | cooldown window. Webhook payloads are dispatched after commit.
    */
    'alerts' => [
        'log' => true,
        'log_channel' => null,
        'webhook_url' => env('CANARY_WEBHOOK_URL'),
        'webhook_secret' => env('CANARY_WEBHOOK_SECRET'),
        'webhook_timeout_seconds' => 2,
        'cooldown_seconds' => 900,
    ],

    /*
    |--------------------------------------------------------------------------
    | Storage and retention
    |--------------------------------------------------------------------------
    | Trips are written on the default connection unless one is set here. A trip
    | recorded inside an application transaction that rolls back is lost, along
    | with its after-commit webhook. Point this at a dedicated connection (for
    | example a second connection to the same database) to keep trips durable.
    */
    'storage' => [
        'connection' => null,
        'retention_days' => 30,
    ],

    /*
    |--------------------------------------------------------------------------
    | Scheduled pruning
    |--------------------------------------------------------------------------
    */
    'schedule' => [
        'prune' => true,
        'prune_at' => '03:30',
    ],

    /*
    |--------------------------------------------------------------------------
    | Filament panel integration
    |--------------------------------------------------------------------------
    | Access is fail-closed through the configured gate ability.
    */
    'filament' => [
        'navigation_group' => 'Security',
        'navigation_label' => 'Canary Trips',
        'navigation_sort' => 20,
        'gate' => 'canary.view',
    ],
];
