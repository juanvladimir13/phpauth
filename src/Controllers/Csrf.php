<?php

namespace PhpAuth\Controllers;

use PhpAuth\Logging\LoggerInterface;

class Csrf
{
    public static function generateToken(): string
    {
        if (!is_string($_SESSION['csrf_token'] ?? null) || $_SESSION['csrf_token'] === '') {
            $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
        }
        return $_SESSION['csrf_token'];
    }

    public static function verifyToken(?string $token, ?LoggerInterface $logger = null): bool
    {
        $sessionToken = $_SESSION['csrf_token'] ?? null;
        $uri = is_string($_SERVER['REQUEST_URI'] ?? null) ? $_SERVER['REQUEST_URI'] : null;
        $ip = is_string($_SERVER['REMOTE_ADDR'] ?? null) ? $_SERVER['REMOTE_ADDR'] : null;

        if (!is_string($sessionToken) || $sessionToken === '') {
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

        $isValid = hash_equals($sessionToken, $token);
        if ($isValid) {
            unset($_SESSION['csrf_token']);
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
}
