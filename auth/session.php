<?php

// auth/session.php

(static function (): void {
    $rawTimeout = getenv('SESSION_TIMEOUT');
    if ($rawTimeout === false || $rawTimeout === '') {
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
                    if (trim($key) === 'SESSION_TIMEOUT') {
                        $rawTimeout = trim($value, " \t\n\r\0\x0B\"'");
                        break;
                    }
                }
            }
        }
    }

    $timeout = (is_numeric($rawTimeout) && (int)$rawTimeout > 0) ? (int)$rawTimeout : 3600;

    if (session_status() === PHP_SESSION_NONE) {
        ini_set('session.use_only_cookies', '1');
        ini_set('session.use_strict_mode', '1');
        ini_set('session.gc_maxlifetime', (string)$timeout);

        $isHttps = (!empty($_SERVER['HTTPS']) && strtolower((string)$_SERVER['HTTPS']) !== 'off')
            || (($_SERVER['SERVER_PORT'] ?? null) == 443);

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

    // Inactividad
    if (
        session_status() === PHP_SESSION_ACTIVE
        && isset($_SESSION['last_activity'])
        && (time() - (int)$_SESSION['last_activity'] > $timeout)
    ) {
        if (class_exists(\PhpAuth\AuthRbac::class)) {
            \PhpAuth\AuthRbac::getInstance()->logger()->info('session.expired', [
                'user_id' => $_SESSION['user_id'] ?? null,
                'timeout' => $timeout,
                'ip' => is_string($_SERVER['REMOTE_ADDR'] ?? null) ? $_SERVER['REMOTE_ADDR'] : null,
            ]);
        }
        session_unset();
        session_destroy();
        session_start();
    }

    if (session_status() !== PHP_SESSION_ACTIVE) {
        return;
    }

    $_SESSION['last_activity'] = time();

    // Session fixation mitigation: regenerar ID
    if (!isset($_SESSION['last_regeneration'])) {
        session_regenerate_id(true);
        $_SESSION['last_regeneration'] = time();
        if (class_exists(\PhpAuth\AuthRbac::class)) {
            \PhpAuth\AuthRbac::getInstance()->logger()->debug('session.regenerated', [
                'reason' => 'initial',
                'user_id' => $_SESSION['user_id'] ?? null,
            ]);
        }
    } elseif (time() - (int)$_SESSION['last_regeneration'] > 300) { // Cada 5 min
        session_regenerate_id(false);
        $_SESSION['last_regeneration'] = time();
        if (class_exists(\PhpAuth\AuthRbac::class)) {
            \PhpAuth\AuthRbac::getInstance()->logger()->debug('session.regenerated', [
                'reason' => 'periodic',
                'user_id' => $_SESSION['user_id'] ?? null,
            ]);
        }
    }
})();
