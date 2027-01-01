<?php

// auth/session.php

(static function (): void {
    $envVars = [];
    $envFile = __DIR__ . '/../.env';
    if (is_readable($envFile)) {
        $lines = file($envFile, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
        if ($lines !== false) {
            foreach ($lines as $line) {
                $line = trim($line);
                if ($line === '' || str_starts_with($line, '#') || !str_contains($line, '=')) {
                    continue;
                }
                [$key, $value] = explode('=', $line, 2);
                $envVars[trim($key)] = trim($value, " \t\n\r\0\x0B\"'");
            }
        }
    }

    $resolveEnv = static function (string $key) use ($envVars): string|false {
        $value = getenv($key);
        if ($value !== false && $value !== '') {
            return $value;
        }
        return $envVars[$key] ?? false;
    };

    $rawTimeout = $resolveEnv('SESSION_TIMEOUT');
    $timeout = (is_numeric($rawTimeout) && (int)$rawTimeout > 0) ? (int)$rawTimeout : 3600;

    $rawAbsoluteTimeout = $resolveEnv('SESSION_ABSOLUTE_TIMEOUT');
    $absoluteTimeout = (is_numeric($rawAbsoluteTimeout) && (int)$rawAbsoluteTimeout > 0)
        ? (int)$rawAbsoluteTimeout
        : 86400;

    if (PHP_SAPI !== 'cli' && class_exists(\PhpAuth\Controllers\SecurityHeaders::class)) {
        \PhpAuth\Controllers\SecurityHeaders::apply(noStore: true);
    }

    $clientIp = class_exists(\PhpAuth\Controllers\RateLimiter::class)
        ? \PhpAuth\Controllers\RateLimiter::resolveClientIp()
        : (is_string($_SERVER['REMOTE_ADDR'] ?? null) ? $_SERVER['REMOTE_ADDR'] : null);

    if (session_status() === PHP_SESSION_NONE) {
        ini_set('session.use_only_cookies', '1');
        ini_set('session.use_strict_mode', '1');
        ini_set('session.gc_maxlifetime', (string)$timeout);

        $isHttps = class_exists(\PhpAuth\Controllers\SecurityHeaders::class)
            ? \PhpAuth\Controllers\SecurityHeaders::isHttps()
            : ((!empty($_SERVER['HTTPS']) && strtolower((string)$_SERVER['HTTPS']) !== 'off')
                || (($_SERVER['SERVER_PORT'] ?? null) == 443));

        session_set_cookie_params([
            'lifetime' => 0,
            'path' => '/',
            'domain' => '',
            'secure' => $isHttps,
            'httponly' => true,
            'samesite' => 'Lax',
        ]);

        session_start();
    }

    $now = time();

    // Expiración absoluta de sesión (OWASP ASVS V3.3.2)
    if (
        session_status() === PHP_SESSION_ACTIVE
        && isset($_SESSION['session_created_at'])
        && ($now - (int)$_SESSION['session_created_at'] > $absoluteTimeout)
    ) {
        if (class_exists(\PhpAuth\AuthRbac::class)) {
            \PhpAuth\AuthRbac::getInstance()->logger()->info('session.expired', [
                'reason' => 'absolute_timeout',
                'user_id' => $_SESSION['user_id'] ?? null,
                'absolute_timeout' => $absoluteTimeout,
                'ip' => $clientIp,
            ]);
        }
        session_unset();
        session_destroy();
        session_start();
    }

    // Inactividad
    if (
        session_status() === PHP_SESSION_ACTIVE
        && isset($_SESSION['last_activity'])
        && ($now - (int)$_SESSION['last_activity'] > $timeout)
    ) {
        if (class_exists(\PhpAuth\AuthRbac::class)) {
            \PhpAuth\AuthRbac::getInstance()->logger()->info('session.expired', [
                'reason' => 'idle_timeout',
                'user_id' => $_SESSION['user_id'] ?? null,
                'timeout' => $timeout,
                'ip' => $clientIp,
            ]);
        }
        session_unset();
        session_destroy();
        session_start();
    }

    if (session_status() !== PHP_SESSION_ACTIVE) {
        return;
    }

    if (!isset($_SESSION['session_created_at'])) {
        $_SESSION['session_created_at'] = $now;
    }

    // Auto-login mediante cookie "Recordarme" si no hay sesión activa
    if (
        session_status() === PHP_SESSION_ACTIVE
        && !isset($_SESSION['user_id'])
        && isset($_COOKIE[\PhpAuth\Controllers\RememberMe::COOKIE_NAME])
        && class_exists(\PhpAuth\AuthRbac::class)
        && \PGDatabase\Postgres::isConnected()
    ) {
        $manager = \PhpAuth\AuthRbac::getInstance();
        $rememberedUser = $manager->rememberMe()->consume();
        if ($rememberedUser !== null) {
            session_regenerate_id(true);
            $_SESSION['last_regeneration'] = time();
            $_SESSION['session_created_at'] = time();
            \PhpAuth\Controllers\Csrf::reset();
            $userId = (int)($rememberedUser['id'] ?? 0);
            $_SESSION['user_id'] = $userId;
            $_SESSION['username'] = (string)($rememberedUser['username'] ?? '');
            $withRole = $manager->rbac()->getUserModel()->findByUsername($_SESSION['username']);
            $_SESSION['role'] = $withRole['role_name'] ?? null;
            $userAgent = is_string($_SERVER['HTTP_USER_AGENT'] ?? null) ? $_SERVER['HTTP_USER_AGENT'] : null;
            if (session_id() !== '') {
                $manager->userSessions()->create($userId, hash('sha256', session_id()), $clientIp, $userAgent);
            }
        }
    }

    // Verificar si la sesión actual fue revocada en BD
    if (
        session_status() === PHP_SESSION_ACTIVE
        && isset($_SESSION['user_id'])
        && session_id() !== ''
        && class_exists(\PhpAuth\AuthRbac::class)
        && \PGDatabase\Postgres::isConnected()
    ) {
        $manager = \PhpAuth\AuthRbac::getInstance();
        $tokenHash = hash('sha256', session_id());
        $activeSession = $manager->userSessions()->findActiveByTokenHash($tokenHash);
        if ($activeSession === null) {
            $manager->logger()->info('session.revoked', [
                'user_id' => $_SESSION['user_id'] ?? null,
            ]);
            $manager->rememberMe()->forget();
            session_unset();
            session_destroy();
            session_start();
        } else {
            $manager->userSessions()->touch($tokenHash);
        }
    }

    $_SESSION['last_activity'] = time();

    // Session fixation mitigation: regenerar ID y rotar hash en BD si está autenticado
    $rotateSessionHash = static function (string $oldSessionId): void {
        $newSessionId = session_id();
        if (
            $oldSessionId !== ''
            && $newSessionId !== ''
            && $newSessionId !== $oldSessionId
            && isset($_SESSION['user_id'])
            && class_exists(\PhpAuth\AuthRbac::class)
            && \PGDatabase\Postgres::isConnected()
        ) {
            \PhpAuth\AuthRbac::getInstance()->userSessions()->rotateTokenHash(
                hash('sha256', $oldSessionId),
                hash('sha256', $newSessionId)
            );
        }
    };

    if (!isset($_SESSION['last_regeneration'])) {
        $oldSessionId = session_id();
        session_regenerate_id(true);
        $rotateSessionHash($oldSessionId);
        $_SESSION['last_regeneration'] = time();
        if (class_exists(\PhpAuth\AuthRbac::class)) {
            \PhpAuth\AuthRbac::getInstance()->logger()->debug('session.regenerated', [
                'reason' => 'initial',
                'user_id' => $_SESSION['user_id'] ?? null,
            ]);
        }
    } elseif (time() - (int)$_SESSION['last_regeneration'] > 300) { // Cada 5 min
        $oldSessionId = session_id();
        session_regenerate_id(false);
        $rotateSessionHash($oldSessionId);
        $_SESSION['last_regeneration'] = time();
        if (class_exists(\PhpAuth\AuthRbac::class)) {
            \PhpAuth\AuthRbac::getInstance()->logger()->debug('session.regenerated', [
                'reason' => 'periodic',
                'user_id' => $_SESSION['user_id'] ?? null,
            ]);
        }
    }
})();
