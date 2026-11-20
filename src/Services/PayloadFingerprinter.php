<?php

declare(strict_types=1);

namespace Usamamuneerchaudhary\Canary\Services;

use Illuminate\Http\Request;
use Usamamuneerchaudhary\Canary\Enums\TripKind;
use Usamamuneerchaudhary\Canary\Enums\TripSeverity;
use Usamamuneerchaudhary\Canary\Support\Redactor;

class PayloadFingerprinter
{
    /**
     * Create the payload fingerprinting service.
     */
    public function __construct(
        private readonly TripRecorder $recorder,
        private readonly Redactor $redactor,
    ) {}

    /**
     * Inspect request URI, query, and bounded text body for high-confidence attack payloads.
     *
     * Returns early when disabled, excluded by path, or when no rule matches.
     */
    public function inspect(Request $request): void
    {
        if (! (bool) config('canary.enabled', true) || ! (bool) config('canary.fingerprints.enabled', true)) {
            return;
        }

        if ($this->isExcludedPath($request)) {
            return;
        }

        $rules = config('canary.fingerprints.rules', []);

        if (! is_array($rules) || $rules === []) {
            return;
        }

        $candidates = $this->extractCandidates($request);

        foreach ($rules as $ruleName => $pattern) {
            if (! is_string($ruleName) || ! is_string($pattern) || $pattern === '') {
                continue;
            }

            foreach ($candidates as $candidate) {
                if ($candidate === '') {
                    continue;
                }

                $matched = @preg_match($pattern, $candidate, $matches);

                if ($matched !== 1) {
                    continue;
                }

                $excerpt = $this->redactor->redactText($matches[0] ?? $candidate);

                $this->recorder->record(
                    kind: TripKind::Fingerprint,
                    severity: TripSeverity::High,
                    signal: $ruleName,
                    request: $request,
                    excerpt: $excerpt,
                    meta: ['rule' => $ruleName],
                );

                return;
            }
        }
    }

    /**
     * Determine whether the request path matches a configured exclusion pattern.
     */
    private function isExcludedPath(Request $request): bool
    {
        $excluded = config('canary.fingerprints.exclude_paths', []);

        if (! is_array($excluded)) {
            return false;
        }

        foreach ($excluded as $pattern) {
            if (is_string($pattern) && $pattern !== '' && $request->is(ltrim($pattern, '/'))) {
                return true;
            }
        }

        return false;
    }

    /**
     * Extract bounded textual candidates from the path, query, form fields, and request body.
     *
     * The query string is inspected as parsed keys and values rather than raw, so `&`
     * separators (for example `?page=2&id=5`) are never mistaken for shell operators.
     *
     * @return list<string>
     */
    private function extractCandidates(Request $request): array
    {
        $maxBytes = max(256, (int) config('canary.fingerprints.max_body_bytes', 8192));
        $candidates = [];

        $path = explode('?', $request->getRequestUri(), 2)[0];

        if ($path !== '') {
            $candidates[] = $path;
            $decodedPath = rawurldecode($path);

            if ($decodedPath !== $path) {
                $candidates[] = $decodedPath;
            }
        }

        $query = $request->query->all();

        if ($query !== []) {
            $this->collectStrings($query, $candidates);
        }

        $post = $request->request->all();

        if ($post !== []) {
            $this->collectStrings($post, $candidates);
        }

        if ($this->hasInspectableBody($request)) {
            $raw = $request->getContent();

            if (is_string($raw) && $raw !== '') {
                $candidates[] = substr($raw, 0, $maxBytes);
            }
        }

        return $candidates;
    }

    /**
     * Only inspect raw body bytes for text, JSON, or XML content types.
     *
     * URL-encoded bodies are skipped because their fields are already inspected
     * individually, and the raw `a=1&id=2` form would read `&` as a shell operator.
     */
    private function hasInspectableBody(Request $request): bool
    {
        if (in_array($request->method(), ['GET', 'HEAD', 'OPTIONS'], true)) {
            return false;
        }

        $contentType = strtolower((string) $request->header('Content-Type', ''));

        if ($contentType === '') {
            return true;
        }

        if (str_contains($contentType, 'x-www-form-urlencoded')) {
            return false;
        }

        return str_starts_with($contentType, 'text/')
            || str_contains($contentType, 'json')
            || str_contains($contentType, 'xml');
    }

    /**
     * Recursively collect string keys and scalar string values from nested request arrays.
     *
     * @param  array<mixed>  $values
     * @param  list<string>  $out
     */
    private function collectStrings(array $values, array &$out): void
    {
        foreach ($values as $key => $value) {
            if (is_string($key) && $key !== '') {
                $out[] = mb_substr($key, 0, 2048);
            }

            if (is_string($value) && $value !== '') {
                $out[] = mb_substr($value, 0, 2048);
            } elseif (is_array($value)) {
                $this->collectStrings($value, $out);
            }
        }
    }
}
