<?php

declare(strict_types=1);

/*
|--------------------------------------------------------------------------
| Slipway: CI pipeline for the laravel-canary package
|--------------------------------------------------------------------------
|
| .github/workflows/slipway.yml is GENERATED from this file. Never edit it by hand.
| After changing this file run:
|
|   composer slipway:compile
|
| and commit both files. The slipway-guard job fails if they disagree.
|
*/

return [
    'name' => 'CI',

    'drivers' => [
        'github' => [
            'enabled' => true,
            'options' => [
                'pins' => [
                    'actions/cache' => '55cc8345863c7cc4c66a329aec7e433d2d1c52a9', // v6.1.0
                    'actions/checkout' => '3d3c42e5aac5ba805825da76410c181273ba90b1', // v7.0.1
                    'shivammathur/setup-php' => 'c91f2a269170e088f7ac26baf75b2ed61772ce8a', // v2.41.0
                ],
            ],
        ],
    ],

    'strict' => false,
    'guard' => true,

    'lockfile' => false,
    'artisan' => 'vendor/bin/testbench',

    'php' => ['8.3', '8.4', '8.5'],
    'node' => null,

    'triggers' => [
        'push' => ['main'],
        'tags' => [],
        'pull_request' => true,
        'schedule' => ['0 3 * * 1'],
        'manual' => true,
        'paths_ignore' => [],
    ],

    'concurrency' => ['cancel_superseded' => true],
    'timeouts' => ['default' => 15],
    'cache' => true,
    'env' => [],

    'stages' => [
        'quality' => ['pint', 'larastan', 'composer-audit', 'secret-scan'],

        'test' => [
            'matrix' => true,
            'steps' => ['pest' => ['prepare_env' => false]],
        ],
    ],

    'environments' => [],
    'policies' => [],
    'secrets' => [],
];
