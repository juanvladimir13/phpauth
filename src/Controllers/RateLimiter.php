<?php

namespace PhpAuth\Controllers;

use PhpAuth\Logging\LoggerInterface;
use PhpAuth\Logging\NullLogger;
use PhpAuth\Models\LoginAttempt;

class RateLimiter
{
    private LoginAttempt $loginAttempt;
    private int $maxAttempts;
    private int $lockoutTime;
    private LoggerInterface $logger;

    public function __construct(
        int $maxAttempts = 5,
        int $lockoutTime = 900,
        ?LoginAttempt $loginAttempt = null,
        ?LoggerInterface $logger = null
    ) {
        $this->loginAttempt = $loginAttempt ?? new LoginAttempt();
        $this->maxAttempts = max(1, $maxAttempts);
        $this->lockoutTime = max(1, $lockoutTime);
        $this->logger = $logger ?? new NullLogger();
    }

    public function setLogger(LoggerInterface $logger): void
    {
        $this->logger = $logger;
    }

    public function recordAttempt(string $username, string $ip, bool $success): bool
    {
        $recorded = $this->loginAttempt->record($username, $ip, $success);
        if ($recorded) {
            $this->logger->debug('rate_limit.attempt_recorded', [
                'username' => $username,
                'ip' => $ip,
                'success' => $success,
            ]);
        } else {
            $this->logger->error('rate_limit.attempt_record_failed', [
                'username' => $username,
                'ip' => $ip,
                'success' => $success,
            ]);
        }

        return $recorded;
    }

    public function isLockedOut(string $ip): bool
    {
        $attempts = $this->loginAttempt->countFailedByIp($ip, $this->lockoutTime);
        $locked = $attempts >= $this->maxAttempts;
        if ($locked) {
            $this->logger->warning('rate_limit.ip_locked', [
                'ip' => $ip,
                'attempts' => $attempts,
                'max_attempts' => $this->maxAttempts,
                'lockout_time' => $this->lockoutTime,
            ]);
        }

        return $locked;
    }

    public function isUserLockedOut(string $username): bool
    {
        $attempts = $this->loginAttempt->countFailedByUsername($username, $this->lockoutTime);
        $locked = $attempts >= $this->maxAttempts;
        if ($locked) {
            $this->logger->warning('rate_limit.user_locked', [
                'username' => $username,
                'attempts' => $attempts,
                'max_attempts' => $this->maxAttempts,
                'lockout_time' => $this->lockoutTime,
            ]);
        }

        return $locked;
    }
}
