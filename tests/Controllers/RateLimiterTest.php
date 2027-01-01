<?php

namespace Tests\Controllers;

use PhpAuth\Controllers\RateLimiter;
use PhpAuth\Models\LoginAttempt;
use PHPUnit\Framework\TestCase;
use Tests\Support\InMemoryLogger;

class RateLimiterTest extends TestCase
{
    public function testIsLockedOutReturnsFalseWhenBelowMaxAttempts(): void
    {
        $loginAttemptMock = $this->createMock(LoginAttempt::class);
        $loginAttemptMock->expects($this->once())
            ->method('countFailedByIp')
            ->with('192.168.1.1', 900)
            ->willReturn(2);

        $rateLimiter = new RateLimiter(3, 900, $loginAttemptMock);

        $this->assertFalse($rateLimiter->isLockedOut('192.168.1.1'));
    }

    public function testIsLockedOutReturnsTrueWhenAtMaxAttempts(): void
    {
        $loginAttemptMock = $this->createMock(LoginAttempt::class);
        $loginAttemptMock->expects($this->once())
            ->method('countFailedByIp')
            ->with('192.168.1.1', 900)
            ->willReturn(3);

        $rateLimiter = new RateLimiter(3, 900, $loginAttemptMock);

        $this->assertTrue($rateLimiter->isLockedOut('192.168.1.1'));
    }

    public function testIsLockedOutReturnsTrueWhenAboveMaxAttempts(): void
    {
        $loginAttemptMock = $this->createMock(LoginAttempt::class);
        $loginAttemptMock->expects($this->once())
            ->method('countFailedByIp')
            ->with('10.0.0.1', 900)
            ->willReturn(5);

        $rateLimiter = new RateLimiter(3, 900, $loginAttemptMock);

        $this->assertTrue($rateLimiter->isLockedOut('10.0.0.1'));
    }

    public function testIsUserLockedOutReturnsFalseWhenBelowMaxAttempts(): void
    {
        $loginAttemptMock = $this->createMock(LoginAttempt::class);
        $loginAttemptMock->expects($this->once())
            ->method('countFailedByUsername')
            ->with('juan', 900)
            ->willReturn(2);

        $rateLimiter = new RateLimiter(3, 900, $loginAttemptMock);

        $this->assertFalse($rateLimiter->isUserLockedOut('juan'));
    }

    public function testIsUserLockedOutReturnsTrueWhenAtMaxAttempts(): void
    {
        $loginAttemptMock = $this->createMock(LoginAttempt::class);
        $loginAttemptMock->expects($this->once())
            ->method('countFailedByUsername')
            ->with('juan', 900)
            ->willReturn(3);

        $rateLimiter = new RateLimiter(3, 900, $loginAttemptMock);

        $this->assertTrue($rateLimiter->isUserLockedOut('juan'));
    }

    public function testIsUserLockedOutReturnsTrueWhenAboveMaxAttempts(): void
    {
        $loginAttemptMock = $this->createMock(LoginAttempt::class);
        $loginAttemptMock->expects($this->once())
            ->method('countFailedByUsername')
            ->with('juan', 900)
            ->willReturn(6);

        $rateLimiter = new RateLimiter(3, 900, $loginAttemptMock);

        $this->assertTrue($rateLimiter->isUserLockedOut('juan'));
    }

    public function testRecordAttemptDelegatesToLoginAttempt(): void
    {
        $loginAttemptMock = $this->createMock(LoginAttempt::class);
        $loginAttemptMock->expects($this->once())
            ->method('record')
            ->with('testuser', '192.168.1.1', true)
            ->willReturn(true);

        $rateLimiter = new RateLimiter(3, 900, $loginAttemptMock);

        $this->assertTrue($rateLimiter->recordAttempt('testuser', '192.168.1.1', true));
    }

    public function testRecordAttemptDelegatesFailedAttempt(): void
    {
        $loginAttemptMock = $this->createMock(LoginAttempt::class);
        $loginAttemptMock->expects($this->once())
            ->method('record')
            ->with('testuser', '192.168.1.1', false)
            ->willReturn(false);

        $rateLimiter = new RateLimiter(3, 900, $loginAttemptMock);

        $this->assertFalse($rateLimiter->recordAttempt('testuser', '192.168.1.1', false));
    }

    public function testConstructorUsesDefaultValues(): void
    {
        $loginAttemptMock = $this->createMock(LoginAttempt::class);
        $loginAttemptMock->expects($this->once())
            ->method('countFailedByIp')
            ->with('127.0.0.1', 900)
            ->willReturn(4);

        $defaultLimiter = new RateLimiter(loginAttempt: $loginAttemptMock);

        $this->assertFalse($defaultLimiter->isLockedOut('127.0.0.1'));
    }

    public function testConstructorUsesCustomValues(): void
    {
        $loginAttemptMock = $this->createMock(LoginAttempt::class);
        $loginAttemptMock->expects($this->once())
            ->method('countFailedByIp')
            ->with('127.0.0.1', 1800)
            ->willReturn(9);

        $customLimiter = new RateLimiter(10, 1800, $loginAttemptMock);

        $this->assertFalse($customLimiter->isLockedOut('127.0.0.1'));
    }

    public function testLogsLockoutsAndAttemptResults(): void
    {
        $logger = new InMemoryLogger();
        $loginAttemptMock = $this->createMock(LoginAttempt::class);
        $loginAttemptMock->method('countFailedByIp')->willReturn(3);
        $loginAttemptMock->method('countFailedByUsername')->willReturn(3);
        $loginAttemptMock->method('record')->willReturnOnConsecutiveCalls(true, false);

        $rateLimiter = new RateLimiter(3, 900, $loginAttemptMock, $logger);

        $this->assertTrue($rateLimiter->isLockedOut('10.0.0.5'));
        $this->assertTrue($rateLimiter->isUserLockedOut('carlos'));
        $this->assertTrue($rateLimiter->recordAttempt('carlos', '10.0.0.5', false));
        $this->assertFalse($rateLimiter->recordAttempt('carlos', '10.0.0.5', false));

        $this->assertTrue($logger->hasRecord('warning', 'rate_limit.ip_locked'));
        $this->assertTrue($logger->hasRecord('warning', 'rate_limit.user_locked'));
        $this->assertTrue($logger->hasRecord('debug', 'rate_limit.attempt_recorded'));
        $this->assertTrue($logger->hasRecord('error', 'rate_limit.attempt_record_failed'));
    }

    public function testSupportsActionRetryAfterAndPurge(): void
    {
        $loginAttemptMock = $this->createMock(LoginAttempt::class);
        $loginAttemptMock->expects($this->once())
            ->method('record')
            ->with('alice', '10.0.0.9', false, 'register')
            ->willReturn(true);
        $loginAttemptMock->expects($this->once())
            ->method('getRetryAfterByIp')
            ->with('10.0.0.9', 3, 900, 'register')
            ->willReturn(42);
        $loginAttemptMock->expects($this->once())
            ->method('purgeOlderThan')
            ->with(3600)
            ->willReturn(12);

        $rateLimiter = new RateLimiter(3, 900, $loginAttemptMock, new InMemoryLogger());

        $this->assertTrue($rateLimiter->recordAttempt('alice', '10.0.0.9', false, 'register'));
        $this->assertSame(42, $rateLimiter->remainingLockoutSeconds('10.0.0.9', 'register'));
        $this->assertSame(12, $rateLimiter->purgeOldAttempts(3600));
    }

    public function testResolveClientIpRespectsTrustedProxies(): void
    {
        $_SERVER['REMOTE_ADDR'] = '10.0.0.1';
        $_SERVER['HTTP_X_FORWARDED_FOR'] = '203.0.113.5, 10.0.0.1';

        $this->assertSame('10.0.0.1', RateLimiter::resolveClientIp([]));
        $this->assertSame('203.0.113.5', RateLimiter::resolveClientIp(['10.0.0.1']));

        unset($_SERVER['HTTP_X_FORWARDED_FOR']);
    }

    public function testResolveClientIpIgnoresSpoofedLeftmostForwardedIp(): void
    {
        $_SERVER['REMOTE_ADDR'] = '10.0.0.1';
        $_SERVER['HTTP_X_FORWARDED_FOR'] = '1.2.3.4, 203.0.113.5, 10.0.0.1';

        $this->assertSame('203.0.113.5', RateLimiter::resolveClientIp(['10.0.0.1']));

        unset($_SERVER['HTTP_X_FORWARDED_FOR']);
    }
}
