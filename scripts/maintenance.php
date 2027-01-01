<?php

declare(strict_types=1);

require_once __DIR__ . '/../vendor/autoload.php';

use PGDatabase\Postgres;
use PhpAuth\AuthRbac;
use PhpAuth\Logging\FileLogger;

$retentionDays = 30;
foreach (array_slice($argv, 1) as $arg) {
    if (str_starts_with($arg, '--days=')) {
        $raw = substr($arg, 7);
        if (is_numeric($raw) && (int)$raw > 0) {
            $retentionDays = (int)$raw;
        }
    }
}
$retentionSeconds = $retentionDays * 86400;

$manager = AuthRbac::getInstance();

if (Postgres::isConnected()) {
    $purgedAttempts = $manager->rateLimiter()->purgeOldAttempts($retentionSeconds);
    $purgedSessions = $manager->userSessions()->purgeExpired($retentionSeconds);
    $purgedRemember = $manager->rememberMe()->purgeExpired();

    echo "Intentos de login eliminados: {$purgedAttempts}\n";
    echo "Sesiones expiradas eliminadas: {$purgedSessions}\n";
    echo "Tokens Remember Me expirados eliminados: {$purgedRemember}\n";
} else {
    echo "Aviso: Sin conexión a PostgreSQL; se omite limpieza de BD.\n";
}

$logger = $manager->logger();
if ($logger instanceof FileLogger) {
    $purgedLogs = $logger->pruneOldLogs();
    echo "Archivos de log eliminados: {$purgedLogs}\n";
} else {
    echo "Logger actual no es FileLogger; se omite rotación de logs.\n";
}
