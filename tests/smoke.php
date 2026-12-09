<?php

declare(strict_types=1);

require __DIR__ . '/../src/SecurityHeaders.php';
require __DIR__ . '/../src/RateLimiter.php';
require __DIR__ . '/../src/RequestInspector.php';
require __DIR__ . '/../src/Firewall.php';

use Medel\Waf\Firewall;
use Medel\Waf\RateLimiter;
use Medel\Waf\RequestInspector;
use Medel\Waf\SecurityHeaders;

$pass = 0;
$fail = 0;

$check = static function (string $name, bool $cond) use (&$pass, &$fail): void {
    if ($cond) {
        $pass++;
        echo "  [ok] $name\n";
    } else {
        $fail++;
        echo "  [FAIL] $name\n";
    }
};

$headers = new SecurityHeaders(['X-Frame-Options' => 'SAMEORIGIN']);
$check('security headers defaults & overrides', ($headers->all()['X-Frame-Options'] ?? '') === 'SAMEORIGIN' && isset($headers->all()['Content-Security-Policy']));

$inspector = new RequestInspector();
$check('detects SQLi', $inspector->inspect(['q' => "' UNION SELECT password FROM users --"])['blocked'] === true);
$check('detects XSS', $inspector->inspect(['comment' => '<script>alert(1)</script>'])['blocked'] === true);
$check('detects SSRF metadata', $inspector->inspect(['url' => 'http://169.254.169.254/latest/meta-data/'])['blocked'] === true);
$check('detects path traversal', $inspector->inspect(['file' => '../../etc/passwd'])['blocked'] === true);
$check('allows benign input', $inspector->inspect(['name' => 'David Medel', 'page' => 2])['blocked'] === false);

$limiter = new RateLimiter(':memory:');
$r1 = $limiter->attempt('1.2.3.4', 2, 60, 1000);
$r2 = $limiter->attempt('1.2.3.4', 2, 60, 1005);
$r3 = $limiter->attempt('1.2.3.4', 2, 60, 1010);
$check('rate limiter allows up to limit', $r1['allowed'] && $r2['allowed'] && !$r3['allowed']);

$fw = new Firewall(['sqlite_path' => ':memory:', 'max_requests' => 3, 'blocked_ips' => ['9.9.9.9']]);
$check('firewall blocks listed IP', $fw->evaluate(['ip' => '9.9.9.9', 'path' => '/'])['status'] === 403);
$check('firewall allows clean request', $fw->evaluate(['ip' => '8.8.8.8', 'path' => '/api/ping', 'query' => ['v' => '1']])['allowed'] === true);
$check('firewall blocks SQLi request', $fw->evaluate(['ip' => '8.8.8.8', 'path' => '/search', 'query' => ['q' => '1 OR 1=1']])['reason'] === 'malicious_payload');

echo "\nPassed: $pass, Failed: $fail\n";
exit($fail > 0 ? 1 : 0);
