<?php

namespace PhpAuth\Controllers;

use PhpAuth\Models\LoginAttempt;

class RateLimiter
{
    private LoginAttempt $loginAttempt;
    private int $maxAttempts;
    private int $lockoutTime;

    public function __construct(int $maxAttempts = 5, int $lockoutTime = 900, ?LoginAttempt $loginAttempt = null)
    {
        $this->loginAttempt = $loginAttempt ?? new LoginAttempt();
        $this->maxAttempts = max(1, $maxAttempts);
        $this->lockoutTime = max(1, $lockoutTime);
    }

    public function recordAttempt(string $username, string $ip, bool $success): bool
    {
        return $this->loginAttempt->record($username, $ip, $success);
    }

    public function isLockedOut(string $ip): bool
    {
        $attempts = $this->loginAttempt->countFailedByIp($ip, $this->lockoutTime);
        return $attempts >= $this->maxAttempts;
    }

    public function isUserLockedOut(string $username): bool
    {
        $attempts = $this->loginAttempt->countFailedByUsername($username, $this->lockoutTime);
        return $attempts >= $this->maxAttempts;
    }
}
