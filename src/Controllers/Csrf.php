<?php

namespace PhpAuth\Controllers;

class Csrf
{
    public static function generateToken(): string
    {
        if (!is_string($_SESSION['csrf_token'] ?? null) || $_SESSION['csrf_token'] === '') {
            $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
        }
        return $_SESSION['csrf_token'];
    }

    public static function verifyToken(?string $token): bool
    {
        $sessionToken = $_SESSION['csrf_token'] ?? null;
        if (!is_string($sessionToken) || $sessionToken === '' || $token === null || $token === '') {
            return false;
        }

        $isValid = hash_equals($sessionToken, $token);
        if ($isValid) {
            unset($_SESSION['csrf_token']);
        }
        return $isValid;
    }
}
