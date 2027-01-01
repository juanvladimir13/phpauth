<?php

namespace PhpAuth\Controllers;

use PhpAuth\Logging\LoggerInterface;

class Csrf
{
    public const MAX_TOKENS = 10;
    public const DEFAULT_TTL = 7200;

    public static function generateToken(bool $reuseLast = true): string
    {
        $now = time();
        $pool = self::prunePool(self::readPool(), $now);

        if ($reuseLast && $pool !== []) {
            $lastToken = array_key_last($pool);
            if ($lastToken !== '') {
                self::writePool($pool);
                return $lastToken;
            }
        }

        $token = bin2hex(random_bytes(32));
        $pool[$token] = $now;
        $pool = self::capPool($pool);
        self::writePool($pool);

        return $token;
    }

    public static function verifyToken(
        ?string $token,
        ?LoggerInterface $logger = null,
        bool $singleUse = true
    ): bool {
        $now = time();
        $pool = self::prunePool(self::readPool(), $now);
        self::writePool($pool);

        $uri = is_string($_SERVER['REQUEST_URI'] ?? null) ? $_SERVER['REQUEST_URI'] : null;
        $ip = isset($_SERVER['REMOTE_ADDR']) && is_string($_SERVER['REMOTE_ADDR'])
            ? RateLimiter::resolveClientIp()
            : null;

        if ($pool === []) {
            $logger?->warning('csrf.verification_failed', [
                'reason' => 'missing_session_token',
                'uri' => $uri,
                'ip' => $ip,
            ]);
            return false;
        }

        if ($token === null || $token === '') {
            $logger?->warning('csrf.verification_failed', [
                'reason' => 'missing_input_token',
                'uri' => $uri,
                'ip' => $ip,
            ]);
            return false;
        }

        $matchedToken = null;
        foreach (array_keys($pool) as $storedToken) {
            if (hash_equals($storedToken, $token)) {
                $matchedToken = $storedToken;
            }
        }

        if ($matchedToken !== null) {
            if ($singleUse) {
                unset($pool[$matchedToken]);
                self::writePool($pool);
            }
            $logger?->debug('csrf.verified', [
                'uri' => $uri,
                'ip' => $ip,
            ]);
            return true;
        }

        $logger?->warning('csrf.verification_failed', [
            'reason' => 'token_mismatch',
            'uri' => $uri,
            'ip' => $ip,
        ]);
        return false;
    }

    /**
     * Limpia todos los tokens CSRF de la sesión actual.
     */
    public static function reset(): void
    {
        unset($_SESSION['csrf_tokens'], $_SESSION['csrf_token']);
    }

    /**
     * @return array<string, int>
     */
    private static function readPool(): array
    {
        if (is_array($_SESSION['csrf_tokens'] ?? null)) {
            $pool = [];
            foreach ($_SESSION['csrf_tokens'] as $storedToken => $createdAt) {
                if (is_string($storedToken) && $storedToken !== '' && is_int($createdAt)) {
                    $pool[$storedToken] = $createdAt;
                }
            }
            return $pool;
        }

        // Compatibilidad únicamente al migrar sesiones legacy sin pool csrf_tokens
        $legacyToken = $_SESSION['csrf_token'] ?? null;
        if (is_string($legacyToken) && $legacyToken !== '') {
            return [$legacyToken => time()];
        }

        return [];
    }

    /**
     * @param array<string, int> $pool
     * @return array<string, int>
     */
    private static function prunePool(array $pool, int $now): array
    {
        $result = [];
        foreach ($pool as $token => $createdAt) {
            if (($now - $createdAt) <= self::DEFAULT_TTL) {
                $result[$token] = $createdAt;
            }
        }
        return $result;
    }

    /**
     * @param array<string, int> $pool
     * @return array<string, int>
     */
    private static function capPool(array $pool): array
    {
        if (count($pool) <= self::MAX_TOKENS) {
            return $pool;
        }

        return array_slice($pool, -self::MAX_TOKENS, null, true);
    }

    /**
     * @param array<string, int> $pool
     */
    private static function writePool(array $pool): void
    {
        if ($pool === []) {
            unset($_SESSION['csrf_tokens'], $_SESSION['csrf_token']);
            return;
        }

        $_SESSION['csrf_tokens'] = $pool;
        $last = array_key_last($pool);
        $_SESSION['csrf_token'] = $last;
    }
}
