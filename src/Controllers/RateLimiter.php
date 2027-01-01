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

    public function recordAttempt(string $username, string $ip, bool $success, string $action = 'login'): bool
    {
        $recorded = $this->loginAttempt->record($username, $ip, $success, $action);
        if ($recorded) {
            $this->logger->debug('rate_limit.attempt_recorded', [
                'username' => $username,
                'ip' => $ip,
                'action' => $action,
                'success' => $success,
            ]);
        } else {
            $this->logger->error('rate_limit.attempt_record_failed', [
                'username' => $username,
                'ip' => $ip,
                'action' => $action,
                'success' => $success,
            ]);
        }

        return $recorded;
    }

    public function isLockedOut(string $ip, string $action = 'login'): bool
    {
        $attempts = $this->loginAttempt->countFailedByIp($ip, $this->lockoutTime, $action);
        $locked = $attempts >= $this->maxAttempts;
        if ($locked) {
            $this->logger->warning('rate_limit.ip_locked', [
                'ip' => $ip,
                'action' => $action,
                'attempts' => $attempts,
                'max_attempts' => $this->maxAttempts,
                'lockout_time' => $this->lockoutTime,
            ]);
        }

        return $locked;
    }

    public function isUserLockedOut(string $username, string $action = 'login'): bool
    {
        $attempts = $this->loginAttempt->countFailedByUsername($username, $this->lockoutTime, $action);
        $locked = $attempts >= $this->maxAttempts;
        if ($locked) {
            $this->logger->warning('rate_limit.user_locked', [
                'username' => $username,
                'action' => $action,
                'attempts' => $attempts,
                'max_attempts' => $this->maxAttempts,
                'lockout_time' => $this->lockoutTime,
            ]);
        }

        return $locked;
    }

    public function remainingLockoutSeconds(string $ip, string $action = 'login'): int
    {
        return $this->loginAttempt->getRetryAfterByIp($ip, $this->maxAttempts, $this->lockoutTime, $action);
    }

    public function remainingUserLockoutSeconds(string $username, string $action = 'login'): int
    {
        return $this->loginAttempt->getRetryAfterByUsername(
            $username,
            $this->maxAttempts,
            $this->lockoutTime,
            $action
        );
    }

    public function purgeOldAttempts(int $retentionSeconds = 2592000): int
    {
        $deleted = $this->loginAttempt->purgeOlderThan($retentionSeconds);
        $this->logger->info('rate_limit.attempts_purged', [
            'deleted' => $deleted,
            'retention_seconds' => $retentionSeconds,
        ]);
        return $deleted;
    }

    /**
     * Resuelve la IP del cliente confiando en X-Forwarded-For únicamente si REMOTE_ADDR
     * está en la lista de proxies confiables.
     *
     * @param array<int, string>|null $trustedProxies
     */
    public static function resolveClientIp(?array $trustedProxies = null): string
    {
        $remoteAddr = is_string($_SERVER['REMOTE_ADDR'] ?? null) ? trim($_SERVER['REMOTE_ADDR']) : '0.0.0.0';
        if ($remoteAddr === '') {
            $remoteAddr = '0.0.0.0';
        }

        if ($trustedProxies === null) {
            $envProxies = getenv('TRUSTED_PROXIES');
            $trustedProxies = ($envProxies !== false && trim($envProxies) !== '')
                ? array_values(array_filter(array_map('trim', explode(',', $envProxies))))
                : [];
        }

        if ($trustedProxies === [] || !in_array($remoteAddr, $trustedProxies, true)) {
            return $remoteAddr;
        }

        $forwardedFor = is_string($_SERVER['HTTP_X_FORWARDED_FOR'] ?? null)
            ? $_SERVER['HTTP_X_FORWARDED_FOR']
            : '';
        if ($forwardedFor === '') {
            return $remoteAddr;
        }

        $parts = array_reverse(array_map('trim', explode(',', $forwardedFor)));
        foreach ($parts as $candidate) {
            if (
                filter_var($candidate, FILTER_VALIDATE_IP) !== false
                && !in_array($candidate, $trustedProxies, true)
            ) {
                return $candidate;
            }
        }

        return $remoteAddr;
    }
}
