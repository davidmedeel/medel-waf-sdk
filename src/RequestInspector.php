<?php

declare(strict_types=1);

namespace Medel\Waf;

/**
 * Inspects HTTP request inputs for SQLi, XSS, path traversal, SSRF, and command injection.
 */
final class RequestInspector
{
    /** @var array<string,array<int,string>> */
    private const RULES = [
        'sqli' => [
            '/(?:\bunion\b\s+(?:all\s+)?\bselect\b|\bselect\b.+?\bfrom\b|\binsert\b\s+\binto\b|\bdrop\b\s+\btable\b)/i',
            '/(?:\bor\b|\band\b)\s+[\'"]?\d+[\'"]?\s*=\s*[\'"]?\d+[\'"]?/i',
            '/(?:--|#|\/\*)\s*$/m',
            '/\bsleep\s*\(\s*\d+\s*\)|\bbenchmark\s*\(/i',
        ],
        'xss' => [
            '/<\s*script\b[^>]*>/i',
            '/on(?:load|error|click|mouseover|focus|submit)\s*=/i',
            '/javascript\s*:/i',
            '/<\s*(?:iframe|object|embed|svg)\b[^>]*>/i',
        ],
        'path_traversal' => [
            '/(?:\.\.\/|\.\.\\\\|%2e%2e%2f|%2e%2e\/|%2e%2e%5c)/i',
            '/\/etc\/(?:passwd|shadow|hosts)/i',
        ],
        'ssrf' => [
            '/https?:\/\/(?:169\.254\.169\.254|127\.0\.0\.1|localhost|0\.0\.0\.0|\[::1\])/i',
            '/^(?:file|gopher|dict|php):\/\//i',
        ],
        'cmd_injection' => [
            '/(?:;|\|\||&&|`)\s*(?:cat|ls|id|whoami|uname|curl|wget|bash|sh|nc|powershell)\b/i',
        ],
    ];

    /**
     * @param array<string,mixed> $inputs
     *
     * @return array{blocked:bool,matches:array<int,array{rule:string,field:string}>}
     */
    public function inspect(array $inputs): array
    {
        $matches = [];
        $this->scanRecursive($inputs, '', $matches);

        return [
            'blocked' => $matches !== [],
            'matches' => $matches,
        ];
    }

    /**
     * @param array<mixed>                                        $data
     * @param array<int,array{rule:string,field:string}>          $matches
     */
    private function scanRecursive(array $data, string $prefix, array &$matches): void
    {
        foreach ($data as $key => $value) {
            $field = $prefix === '' ? (string) $key : $prefix . '.' . $key;
            if (is_array($value)) {
                $this->scanRecursive($value, $field, $matches);
                continue;
            }

            if (!is_string($value) && !is_numeric($value)) {
                continue;
            }

            $str = (string) $value;
            if ($str === '') {
                continue;
            }

            foreach (self::RULES as $rule => $patterns) {
                foreach ($patterns as $pattern) {
                    if (preg_match($pattern, $str) === 1) {
                        $matches[] = ['rule' => $rule, 'field' => $field];
                        break;
                    }
                }
            }
        }
    }
}
