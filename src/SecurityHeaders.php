<?php

declare(strict_types=1);

namespace Medel\Waf;

/**
 * Generates and applies strict HTTP security headers without external dependencies.
 */
final class SecurityHeaders
{
    /** @var array<string,string> */
    private array $headers;

    /**
     * @param array<string,string> $overrides
     */
    public function __construct(array $overrides = [])
    {
        $defaults = [
            'X-Frame-Options' => 'DENY',
            'X-Content-Type-Options' => 'nosniff',
            'Referrer-Policy' => 'strict-origin-when-cross-origin',
            'Permissions-Policy' => 'camera=(), microphone=(), geolocation=()',
            'Strict-Transport-Security' => 'max-age=31536000; includeSubDomains',
            'Content-Security-Policy' => "default-src 'self'; frame-ancestors 'none'; base-uri 'self'",
        ];

        foreach ($overrides as $name => $value) {
            if ($value === '') {
                unset($defaults[$name]);
            } else {
                $defaults[$name] = $value;
            }
        }

        $this->headers = $defaults;
    }

    /**
     * @return array<string,string>
     */
    public function all(): array
    {
        return $this->headers;
    }

    public function apply(): void
    {
        if (headers_sent()) {
            return;
        }

        foreach ($this->headers as $name => $value) {
            header($name . ': ' . $value);
        }
    }
}
