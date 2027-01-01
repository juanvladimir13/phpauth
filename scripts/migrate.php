<?php

declare(strict_types=1);

require_once __DIR__ . '/../vendor/autoload.php';

use PGDatabase\Dotenv;

$args = array_slice($argv, 1);
$dryRun = in_array('--dry-run', $args, true);
$statusOnly = in_array('--status', $args, true);

$conn = @\pg_connect(Dotenv::connectionStringPg());
if (!$conn instanceof \PgSql\Connection) {
    fwrite(STDERR, "Error: No se pudo conectar a PostgreSQL.\n");
    exit(1);
}

$migrationsDir = dirname(__DIR__) . '/auth/migrations';
if (!is_dir($migrationsDir)) {
    \pg_close($conn);
    fwrite(STDERR, "Error: No existe el directorio {$migrationsDir}.\n");
    exit(1);
}

$files = glob($migrationsDir . '/*.sql');
if ($files === false || $files === []) {
    \pg_close($conn);
    echo "No se encontraron archivos de migración.\n";
    exit(0);
}
sort($files, SORT_STRING);

$bootstrapSql = 'CREATE SCHEMA IF NOT EXISTS phpauth;
CREATE TABLE IF NOT EXISTS phpauth.schema_migrations (
    version VARCHAR(100) PRIMARY KEY,
    applied_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);';
$bootstrapResult = \pg_query($conn, $bootstrapSql);
if (!$bootstrapResult instanceof \PgSql\Result) {
    $error = \pg_last_error($conn);
    \pg_close($conn);
    fwrite(STDERR, "Error inicializando phpauth.schema_migrations: {$error}\n");
    exit(1);
}
\pg_free_result($bootstrapResult);

$appliedResult = \pg_query($conn, 'SELECT version FROM phpauth.schema_migrations ORDER BY version;');
if (!$appliedResult instanceof \PgSql\Result) {
    $error = \pg_last_error($conn);
    \pg_close($conn);
    fwrite(STDERR, "Error consultando phpauth.schema_migrations: {$error}\n");
    exit(1);
}
$appliedRows = \pg_fetch_all($appliedResult, PGSQL_ASSOC);
\pg_free_result($appliedResult);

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
        \pg_close($conn);
        fwrite(STDERR, "Error: No se pudo leer {$file}.\n");
        exit(1);
    }

    $beginResult = \pg_query($conn, 'BEGIN;');
    if (!$beginResult instanceof \PgSql\Result) {
        $error = \pg_last_error($conn);
        \pg_close($conn);
        fwrite(STDERR, "Error iniciando transacción para {$version}: {$error}\n");
        exit(1);
    }
    \pg_free_result($beginResult);

    $migrationResult = \pg_query($conn, $sql);
    if (!$migrationResult instanceof \PgSql\Result) {
        $error = \pg_last_error($conn);
        @\pg_query($conn, 'ROLLBACK;');
        \pg_close($conn);
        fwrite(STDERR, "Error aplicando {$version}: {$error}\n");
        exit(1);
    }
    \pg_free_result($migrationResult);

    $recordResult = \pg_query_params(
        $conn,
        'INSERT INTO phpauth.schema_migrations (version) VALUES ($1) ON CONFLICT (version) DO NOTHING;',
        [$version]
    );
    if (!$recordResult instanceof \PgSql\Result) {
        $error = \pg_last_error($conn);
        @\pg_query($conn, 'ROLLBACK;');
        \pg_close($conn);
        fwrite(STDERR, "Error registrando {$version}: {$error}\n");
        exit(1);
    }
    \pg_free_result($recordResult);

    $commitResult = \pg_query($conn, 'COMMIT;');
    if (!$commitResult instanceof \PgSql\Result) {
        $error = \pg_last_error($conn);
        @\pg_query($conn, 'ROLLBACK;');
        \pg_close($conn);
        fwrite(STDERR, "Error confirmando {$version}: {$error}\n");
        exit(1);
    }
    \pg_free_result($commitResult);

    echo "[APLICADA] {$version}\n";
}

\pg_close($conn);

if (!$statusOnly && $pending === 0) {
    echo "Esquema actualizado. No hay migraciones pendientes.\n";
}
