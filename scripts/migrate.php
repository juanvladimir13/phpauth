<?php

declare(strict_types=1);

require_once __DIR__ . '/../vendor/autoload.php';

use PGDatabase\Postgres;

$args = array_slice($argv, 1);
$dryRun = in_array('--dry-run', $args, true);
$statusOnly = in_array('--status', $args, true);

if (!Postgres::isConnected()) {
    fwrite(STDERR, "Error: No se pudo conectar a PostgreSQL.\n");
    exit(1);
}

$migrationsDir = dirname(__DIR__) . '/auth/migrations';
if (!is_dir($migrationsDir)) {
    fwrite(STDERR, "Error: No existe el directorio {$migrationsDir}.\n");
    exit(1);
}

$files = glob($migrationsDir . '/*.sql');
if ($files === false || $files === []) {
    echo "No se encontraron archivos de migración.\n";
    exit(0);
}
sort($files, SORT_STRING);

Postgres::fetchAll('CREATE SCHEMA IF NOT EXISTS phpauth;');
Postgres::fetchAll(
    'CREATE TABLE IF NOT EXISTS phpauth.schema_migrations (
        version VARCHAR(100) PRIMARY KEY,
        applied_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
    );'
);

$appliedRows = Postgres::fetchAll('SELECT version FROM phpauth.schema_migrations ORDER BY version;');
$applied = [];
foreach ($appliedRows as $row) {
    if (isset($row['version']) && is_string($row['version'])) {
        $applied[$row['version']] = true;
    }
}

$pending = 0;
foreach ($files as $file) {
    $version = basename($file, '.sql');
    $isApplied = isset($applied[$version]);

    if ($statusOnly) {
        echo sprintf("[%s] %s\n", $isApplied ? 'APLICADA' : 'PENDIENTE', $version);
        continue;
    }

    if ($isApplied) {
        echo "[SKIP] {$version} ya fue aplicada.\n";
        continue;
    }

    $pending++;
    if ($dryRun) {
        echo "[DRY-RUN] Se aplicaría {$version}\n";
        continue;
    }

    $sql = file_get_contents($file);
    if ($sql === false || trim($sql) === '') {
        fwrite(STDERR, "Error: No se pudo leer {$file}.\n");
        exit(1);
    }

    Postgres::fetchAll('BEGIN;');
    Postgres::fetchAll($sql);
    $error = Postgres::getError();
    if ($error !== '') {
        Postgres::fetchAll('ROLLBACK;');
        fwrite(STDERR, "Error aplicando {$version}: {$error}\n");
        exit(1);
    }

    Postgres::fetchAllParams(
        'INSERT INTO phpauth.schema_migrations (version) VALUES ($1) ON CONFLICT (version) DO NOTHING;',
        [$version]
    );
    Postgres::fetchAll('COMMIT;');
    echo "[APLICADA] {$version}\n";
}

if (!$statusOnly && $pending === 0) {
    echo "Esquema actualizado. No hay migraciones pendientes.\n";
}
