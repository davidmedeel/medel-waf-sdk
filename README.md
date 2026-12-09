<div align="center">

# 🛡️ medel/waf-sdk

**Zero-dependency PHP 8.1+ Micro-WAF, SQLite WAL Rate Limiter & Strict Security Headers.**

Lightweight application-layer protection for SaaS APIs, WordPress plugins, and PHP backends — no Redis, no Nginx Lua, no external services.

[![CI](https://github.com/davidmedeel/medel-waf-sdk/actions/workflows/ci.yml/badge.svg)](https://github.com/davidmedeel/medel-waf-sdk/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![PHP](https://img.shields.io/badge/PHP-8.1%2B-777BB4.svg)](https://www.php.net/)
[![Zero Dependencies](https://img.shields.io/badge/Dependencies-0-10b981.svg)](#)

</div>

---

## ✨ Features

| Capability | Description |
| --- | --- |
| **Payload Inspection** | Detects SQLi, XSS, Path Traversal, SSRF (`169.254.169.254`, `localhost`, `file://`), and Command Injection across query, body, and nested arrays. |
| **SQLite WAL Rate Limiter** | Persistent per-IP/route fixed-window rate limiting with automatic in-memory fallback when `pdo_sqlite` is unavailable. |
| **Security Headers** | Out-of-the-box `CSP`, `HSTS`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, and `Permissions-Policy`. |
| **IP Allow/Block & Exclusions** | Block abusive IPs or exclude healthcheck/webhook routes cleanly. |

---

## 📦 Installation

```bash
composer require medel/waf-sdk
```

---

## 🚀 Quick Start

```php
use Medel\Waf\Firewall;

$firewall = new Firewall([
    'sqlite_path' => __DIR__ . '/storage/waf.sqlite',
    'max_requests' => 100,
    'window_seconds' => 60,
    'blocked_ips' => ['203.0.113.10'],
    'excluded_paths' => ['/health'],
]);

$result = $firewall->evaluate([
    'ip' => $_SERVER['REMOTE_ADDR'] ?? '0.0.0.0',
    'path' => parse_url($_SERVER['REQUEST_URI'] ?? '/', PHP_URL_PATH),
    'query' => $_GET,
    'body' => $_POST,
]);

$firewall->headers()->apply();

if (!$result['allowed']) {
    http_response_code($result['status']);
    exit(json_encode(['error' => $result['reason']]));
}
```

### Standalone Components

- `Medel\Waf\RequestInspector` — inspect arbitrary payloads without HTTP globals.
- `Medel\Waf\RateLimiter` — persistent rate limiting by API key, user ID, or IP.
- `Medel\Waf\SecurityHeaders` — apply headers or retrieve them as an associative array for PSR-7 responses.

---

## 🧪 Running Tests

```bash
php tests/smoke.php
```

---

## 📄 License

MIT License — Built by [David Medel](https://davidmedel.es) ([Medel Platforms](https://medel.es)).
