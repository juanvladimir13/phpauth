# 1. Instalación y Configuración

[← Volver al índice](README.md)

## Requisitos

- **PHP >= 8.4**
- Extensiones: `ext-mbstring`, `ext-pgsql`, `ext-yaml`
- Servidor **PostgreSQL**
- Composer

## Instalación vía Composer

```bash
composer require juanvladimir13/phpauth
```

En este repositorio (desarrollo local):

```bash
composer install
```

## Base de datos

### Instalación nueva (esquema completo idempotente)

```bash
psql -U postgres -d auth_db -f auth/schema.sql
```

Esto crea el esquema `phpauth` con las tablas:

- `roles`, `permissions`, `role_permissions`
- `users`, `user_roles`, `user_permissions`
- `login_attempts` (incluye columna `action`)
- `user_sessions`
- `remember_tokens`
- `schema_migrations`
- Trigger `update_users_updated_at` y sus índices.

### Actualización de una instalación existente (migraciones versionadas)

```bash
# Ver estado de migraciones
php scripts/migrate.php --status

# Simular sin modificar la base
php scripts/migrate.php --dry-run

# Aplicar migraciones pendientes
php scripts/migrate.php
```

Archivos incluidos en `auth/migrations/`:

1. `001_initial_schema.sql` — Esquema base inicial.
2. `002_rate_limit_action.sql` — Columna `action` e índices compuestos en `login_attempts`.
3. `003_sessions_and_remember_tokens.sql` — Tablas `user_sessions` y `remember_tokens`.
4. `004_extended_rbac.sql` — Tablas `user_roles` y `user_permissions`.

> `scripts/migrate.php` usa `\pg_connect(Dotenv::connectionStringPg())` + `\pg_query()` para soportar DDL multi-sentencia y bloques PL/pgSQL (`$$ ... $$`), ya que `Postgres::fetchAll()` en `juanvladimir13/postgres-database v0.2.0` ejecuta `pg_query_params()` (una sola sentencia por llamada).

## Variables de entorno (`.env`)

Copia `.env.example` a `.env`:

```bash
cp .env.example .env
```

### Referencia completa

| Variable | Por defecto | Descripción |
|---|---|---|
| `DB_HOST` | `127.0.0.1` | Host de PostgreSQL |
| `DB_PORT` | `5432` | Puerto de PostgreSQL |
| `DB_DATABASE` | `auth_db` | Nombre de la base de datos |
| `DB_USERNAME` | `postgres` | Usuario de PostgreSQL |
| `DB_PASSWORD` | `postgres` | Contraseña de PostgreSQL |
| `DB_SSLMODE` | `prefer` (opcional) | Modo SSL soportado por `postgres-database v0.2.0` |
| `DB_CONNECT_TIMEOUT` | `5` (opcional) | Timeout de conexión en segundos |
| `DB_STATEMENT_TIMEOUT` | vacío (opcional) | `statement_timeout` en ms |
| `DB_STRICT_ENV` | `false` (opcional) | Exige variables `DB_*` obligatorias |
| `DB_SECURITY_ENVIRONMENT` | `false` (opcional) | Si es `true`, lee `DB_*` desde variables del sistema en vez de `.env` |
| `SESSION_TIMEOUT` | `3600` | Inactividad máxima de sesión (en segundos) |
| `REMEMBER_ME_TTL` | `2592000` | Vigencia de cookie Remember Me (30 días) |
| `TRUSTED_PROXIES` | vacío | IPs de proxies confiables separadas por comas para leer `X-Forwarded-For` |
| `PASSWORD_MIN_LENGTH` | `8` | Longitud mínima de contraseña |
| `PASSWORD_MAX_LENGTH` | `128` | Longitud máxima de contraseña (mitigación DoS para Argon2id) |
| `PASSWORD_REQUIRE_UPPER` | `false` | Exige al menos una mayúscula |
| `PASSWORD_REQUIRE_LOWER` | `false` | Exige al menos una minúscula |
| `PASSWORD_REQUIRE_DIGIT` | `false` | Exige al menos un dígito |
| `PASSWORD_REQUIRE_SYMBOL` | `false` | Exige al menos un símbolo |
| `LOG_ENABLED` | `true` | `false`, `0`, `off` o `no` desactivan logging (`NullLogger`) |
| `LOG_PATH` | `logs` | Directorio de archivos diarios (relativo a raíz o absoluto) |
| `LOG_CHANNEL` | `phpauth` | Nombre de canal y prefijo del archivo |
| `LOG_LEVEL` | `info` | Nivel mínimo (`debug` .. `emergency`) |
| `LOG_FORMAT` | `line` | Formato de salida: `line` o `json` (NDJSON) |
| `LOG_RETENTION_DAYS` | `30` (`0` en constructor) | Días de retención para `FileLogger::pruneOldLogs()` |

## Arranque de sesión (`auth/session.php`)

Incluye `vendor/autoload.php` y `auth/session.php` al inicio de cada punto de entrada:

```php
<?php

require_once __DIR__ . '/../vendor/autoload.php';
require_once __DIR__ . '/../auth/session.php';

use PhpAuth\AuthRbac;

$manager = AuthRbac::getInstance();
```

`auth/session.php` realiza automáticamente:

1. Carga `SESSION_TIMEOUT` desde el entorno o `.env` (por defecto `3600` s).
2. Configura cookies con `httponly: true`, `samesite: 'Lax'`, `use_only_cookies: 1`, `use_strict_mode: 1` y `secure: true` bajo HTTPS.
3. Expira la sesión por inactividad y registra `session.expired`.
4. Si no hay sesión activa pero existe cookie `phpauth_remember`, ejecuta auto-login mediante `RememberMe::consume()`, regenera `session_id`, registra la sesión en `phpauth.user_sessions` y asigna `$_SESSION['last_regeneration'] = time()`.
5. Si existe `$_SESSION['user_id']`, comprueba en BD que la sesión no esté revocada y actualiza `last_activity_at` con `touch()`.
6. Regenera el `session_id` al inicio y cada 300 segundos (5 min), rotando también el `token_hash` en `phpauth.user_sessions` para no expulsar sesiones activas.
