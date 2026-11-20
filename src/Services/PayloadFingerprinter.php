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
     * Extract bounded textual candidates from URI, query, form fields, and request body.
     *
     * @return list<string>
     */
    private function extractCandidates(Request $request): array
    {
        $maxBytes = max(256, (int) config('canary.fingerprints.max_body_bytes', 8192));
        $candidates = [];

        $uri = $request->getRequestUri();

        if ($uri !== '') {
            $candidates[] = $uri;
            $decodedUri = rawurldecode($uri);

            if ($decodedUri !== $uri) {
                $candidates[] = $decodedUri;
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
                $candidates[] = mb_substr($raw, 0, $maxBytes);
            }
        }

        return $candidates;
    }

    /**
     * Only inspect raw body bytes for text, JSON, XML, or URL-encoded content types.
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

        return str_starts_with($contentType, 'text/')
            || str_contains($contentType, 'json')
            || str_contains($contentType, 'xml')
            || str_contains($contentType, 'x-www-form-urlencoded');
    }

    /**
     * Recursively collect scalar string values from nested request arrays.
     *
     * @param  array<mixed>  $values
     * @param  list<string>  $out
     */
    private function collectStrings(array $values, array &$out): void
    {
        foreach ($values as $value) {
            if (is_string($value) && $value !== '') {
                $out[] = mb_substr($value, 0, 2048);
            } elseif (is_array($value)) {
                $this->collectStrings($value, $out);
            }
        }
    }
}
