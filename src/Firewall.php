<?php

declare(strict_types=1);

namespace Medel\Waf;

/**
 * Unified zero-dependency WAF combining IP rules, SQLite WAL rate limiting,
 * payload inspection, and strict HTTP security headers.
 */
final class Firewall
{
    private RateLimiter $limiter;
    private RequestInspector $inspector;
    private SecurityHeaders $headers;

    /** @var array<int,string> */
    private array $blockedIps;

    /** @var array<int,string> */
    private array $excludedPaths;

    private int $maxRequests;
    private int $windowSeconds;

    /**
     * @param array<string,mixed> $options
     */
    public function __construct(array $options = [])
    {
        $this->limiter = new RateLimiter(isset($options['sqlite_path']) ? (string) $options['sqlite_path'] : null);
        $this->inspector = new RequestInspector();
        $this->headers = new SecurityHeaders(isset($options['headers']) && is_array($options['headers']) ? $options['headers'] : []);
        $this->blockedIps = isset($options['blocked_ips']) && is_array($options['blocked_ips']) ? array_map('strval', $options['blocked_ips']) : [];
        $this->excludedPaths = isset($options['excluded_paths']) && is_array($options['excluded_paths']) ? array_map('strval', $options['excluded_paths']) : [];
        $this->maxRequests = (int) ($options['max_requests'] ?? 60);
        $this->windowSeconds = (int) ($options['window_seconds'] ?? 60);
    }

    /**
     * @param array<string,mixed> $request ['ip'=>string, 'path'=>string, 'query'=>array, 'body'=>array]
     *
     * @return array{allowed:bool,status:int,reason:string,remaining:int,matches:array<int,array{rule:string,field:string}>,headers:array<string,string>}
     */
    public function evaluate(array $request): array
    {
        $ip = (string) ($request['ip'] ?? '0.0.0.0');
        $path = (string) ($request['path'] ?? '/');

        if (in_array($ip, $this->blockedIps, true)) {
            return $this->deny(403, 'ip_blocked', 0, []);
        }

        foreach ($this->excludedPaths as $prefix) {
            if ($prefix !== '' && str_starts_with($path, $prefix)) {
                return [
                    'allowed' => true,
                    'status' => 200,
                    'reason' => 'excluded',
                    'remaining' => $this->maxRequests,
                    'matches' => [],
                    'headers' => $this->headers->all(),
                ];
            }
        }

        $rate = $this->limiter->attempt($ip . '|' . $path, $this->maxRequests, $this->windowSeconds);
        if (!$rate['allowed']) {
            return $this->deny(429, 'rate_limited', 0, []);
        }

        $payload = [
            'path' => $path,
            'query' => $request['query'] ?? [],
            'body' => $request['body'] ?? [],
        ];

        $inspection = $this->inspector->inspect($payload);
        if ($inspection['blocked']) {
            return $this->deny(403, 'malicious_payload', $rate['remaining'], $inspection['matches']);
        }

        return [
            'allowed' => true,
            'status' => 200,
            'reason' => 'ok',
            'remaining' => $rate['remaining'],
            'matches' => [],
            'headers' => $this->headers->all(),
        ];
    }

    public function headers(): SecurityHeaders
    {
        return $this->headers;
    }

    /**
     * @param array<int,array{rule:string,field:string}> $matches
     *
     * @return array{allowed:bool,status:int,reason:string,remaining:int,matches:array<int,array{rule:string,field:string}>,headers:array<string,string>}
     */
    private function deny(int $status, string $reason, int $remaining, array $matches): array
    {
        return [
            'allowed' => false,
            'status' => $status,
            'reason' => $reason,
            'remaining' => $remaining,
            'matches' => $matches,
            'headers' => $this->headers->all(),
        ];
    }
}
