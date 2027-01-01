<?php

declare(strict_types=1);

require_once __DIR__ . '/../vendor/autoload.php';

use PGDatabase\Postgres;
use PhpAuth\AuthRbac;
use PhpAuth\Logging\FileLogger;

$manager = AuthRbac::getInstance();

if (Postgres::isConnected()) {
    $purgedAttempts = $manager->rateLimiter()->purgeOldAttempts();
    $purgedSessions = $manager->userSessions()->purgeExpired();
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
