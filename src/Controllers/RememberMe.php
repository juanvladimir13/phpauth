<?php

namespace PhpAuth\Controllers;

use PhpAuth\Logging\LoggerInterface;
use PhpAuth\Logging\NullLogger;
use PhpAuth\Models\RememberToken;
use PhpAuth\Models\User;

class RememberMe
{
    public const COOKIE_NAME = 'phpauth_remember';
    public const DEFAULT_TTL = 2592000; // 30 días

    private RememberToken $rememberToken;
    private User $user;
    private LoggerInterface $logger;
    private int $ttlSeconds;

    public function __construct(
        ?RememberToken $rememberToken = null,
        ?User $user = null,
        ?LoggerInterface $logger = null,
        ?int $ttlSeconds = null
    ) {
        $this->rememberToken = $rememberToken ?? new RememberToken();
        $this->user = $user ?? new User();
        $this->logger = $logger ?? new NullLogger();
        $this->ttlSeconds = $ttlSeconds !== null ? max(60, $ttlSeconds) : self::resolveTtlFromEnv();
    }

    public function setLogger(LoggerInterface $logger): void
    {
        $this->logger = $logger;
    }

    public function getTtlSeconds(): int
    {
        return $this->ttlSeconds;
    }

    public function issue(int $userId): ?string
    {
        $selector = bin2hex(random_bytes(16));
        $validator = bin2hex(random_bytes(32));
        $validatorHash = hash('sha256', $validator);

        $id = $this->rememberToken->create($userId, $selector, $validatorHash, $this->ttlSeconds);
        if ($id === 0) {
            $this->logger->error('remember_me.issue_failed', ['user_id' => $userId]);
            return null;
        }

        $cookieValue = $selector . ':' . $validator;
        $this->setCookie($cookieValue, time() + $this->ttlSeconds);

        $this->logger->info('remember_me.issued', ['user_id' => $userId]);
        return $cookieValue;
    }

    /**
     * Valida la cookie Remember Me y rota el token si es válido.
     *
     * @return array<string, mixed>|null Usuario autenticado o null
     */
    public function consume(?string $cookieValue = null): ?array
    {
        $raw = $cookieValue ?? (is_string($_COOKIE[self::COOKIE_NAME] ?? null) ? $_COOKIE[self::COOKIE_NAME] : '');
        if ($raw === '' || !str_contains($raw, ':')) {
            return null;
        }

        [$selector, $validator] = explode(':', $raw, 2);
        if ($selector === '' || $validator === '' || !ctype_xdigit($selector) || !ctype_xdigit($validator)) {
            $this->clearCookie();
            return null;
        }

        $record = $this->rememberToken->findValidBySelector($selector);
        if ($record === null) {
            $this->clearCookie();
            $this->logger->warning('remember_me.invalid_selector', []);
            return null;
        }

        $storedHash = is_string($record['validator_hash'] ?? null) ? $record['validator_hash'] : '';
        $computedHash = hash('sha256', $validator);
        if ($storedHash === '' || !hash_equals($storedHash, $computedHash)) {
            $userId = (int)($record['user_id'] ?? 0);
            if ($userId > 0) {
                $this->rememberToken->deleteAllForUser($userId);
            } else {
                $this->rememberToken->deleteBySelector($selector);
            }
            $this->clearCookie();
            $this->logger->alert('remember_me.token_theft_suspected', [
                'user_id' => $userId,
            ]);
            return null;
        }

        $userId = (int)($record['user_id'] ?? 0);
        $user = $this->user->find($userId);
        if (empty($user) || !User::isActiveValue($user['activo'] ?? false)) {
            $this->rememberToken->deleteBySelector($selector);
            $this->clearCookie();
            return null;
        }

        // Rotación de un solo uso
        $this->rememberToken->deleteBySelector($selector);
        $this->issue($userId);

        $this->logger->info('remember_me.authenticated', ['user_id' => $userId]);
        return $user;
    }

    public function forget(?string $cookieValue = null): void
    {
        $raw = $cookieValue ?? (is_string($_COOKIE[self::COOKIE_NAME] ?? null) ? $_COOKIE[self::COOKIE_NAME] : '');
        if ($raw !== '' && str_contains($raw, ':')) {
            [$selector] = explode(':', $raw, 2);
            if ($selector !== '' && ctype_xdigit($selector)) {
                $this->rememberToken->deleteBySelector($selector);
            }
        }

        $this->clearCookie();
    }

    public function forgetAllForUser(int $userId, bool $clearCurrentCookie = false): int
    {
        $deleted = $this->rememberToken->deleteAllForUser($userId);
        if ($clearCurrentCookie || (isset($_SESSION['user_id']) && (int)$_SESSION['user_id'] === $userId)) {
            $this->clearCookie();
        }
        return $deleted;
    }

    public function purgeExpired(): int
    {
        return $this->rememberToken->purgeExpired();
    }

    private function setCookie(string $value, int $expires): void
    {
        if (headers_sent()) {
            return;
        }

        $isHttps = SecurityHeaders::isHttps();

        setcookie(self::COOKIE_NAME, $value, [
            'expires' => $expires,
            'path' => '/',
            'domain' => '',
            'secure' => $isHttps,
            'httponly' => true,
            'samesite' => 'Lax',
        ]);
    }

    private function clearCookie(): void
    {
        unset($_COOKIE[self::COOKIE_NAME]);

        if (headers_sent()) {
            return;
        }

        $this->setCookie('', time() - 42000);
    }

    private static function resolveTtlFromEnv(): int
    {
        $raw = getenv('REMEMBER_ME_TTL');
        if ($raw !== false && is_numeric($raw) && (int)$raw >= 60) {
            return (int)$raw;
        }

        return self::DEFAULT_TTL;
    }
}
