<?php

namespace Tests\Controllers;

use PhpAuth\Controllers\SecurityHeaders;
use PHPUnit\Framework\TestCase;

class SecurityHeadersTest extends TestCase
{
    /** @var array<string, mixed> */
    private array $backupServer;

    protected function setUp(): void
    {
        $this->backupServer = $_SERVER;
    }

    protected function tearDown(): void
    {
        $_SERVER = $this->backupServer;
    }

    public function testIsHttpsDetectsDirectHttpsAndPort443(): void
    {
        $_SERVER = [];
        $this->assertFalse(SecurityHeaders::isHttps([]));

        $_SERVER['HTTPS'] = 'on';
        $this->assertTrue(SecurityHeaders::isHttps([]));

        $_SERVER = ['HTTPS' => 'off', 'SERVER_PORT' => 443];
        $this->assertTrue(SecurityHeaders::isHttps([]));
    }

    public function testIsHttpsTrustsForwardedProtoOnlyFromTrustedProxy(): void
    {
        $_SERVER = [
            'HTTPS' => 'off',
            'SERVER_PORT' => 80,
            'REMOTE_ADDR' => '10.0.0.5',
            'HTTP_X_FORWARDED_PROTO' => 'https',
        ];

        $this->assertFalse(SecurityHeaders::isHttps([]));
        $this->assertFalse(SecurityHeaders::isHttps(['10.0.0.1']));
        $this->assertTrue(SecurityHeaders::isHttps(['10.0.0.5']));
    }
}
