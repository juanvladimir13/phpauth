<?php

namespace Tests\Controllers;

use PhpAuth\Controllers\RateLimiter;
use PhpAuth\Models\LoginAttempt;
use PHPUnit\Framework\TestCase;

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
}
