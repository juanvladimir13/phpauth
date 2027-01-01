# juanvladimir13-phpauth

## Analysis & test tools

- phpstan: `composer phpstan` — level 6 (PHPStan ^2.1), PHP 8.4 minimum target, scans `src` + `tests`
- psalm: `composer psalm` — level 8 (Psalm ^6.15), PHP 8.4 minimum target, scans `src` only
- phpcs: `composer phpcs` (summary) / `composer phpcs-detail` (full) — PSR12, 4-space indent
- php-cs-fixer: `composer phpcs-fixer` — PSR12 auto-fix on `src`
- phpunit: `composer test` — runs 137 unit tests (PHPUnit ^11.5)

## Dev server

`composer start` — serves `./public` on port 8013 via PHP built-in server.

## Conventions

- Namespace `PhpAuth\` maps to `src/`, `Tests\` maps to `tests/`
- EditorConfig: 4-space indent, LF, 120-char line limit (2-space for JS/HTML)
- `composer.lock` is gitignored (lock intentionally excluded)
- Requires **PHP >= 8.4** (`composer.json require.php`), `ext-mbstring`, `ext-pgsql`, and `ext-yaml`
- Logging uses a self-contained PSR-3-styled contract in `PhpAuth\Logging\*` (no `psr/log` dependency) to avoid runtime conflicts with `ext-psr 1.2.0` (`Psr\Log\LoggerInterface` v1.0)

## Project structure

- `src/` — 15 files:
  - `AuthRbac.php` — Singleton facade: `auth()`, `guard()`, `rateLimiter()` (keyed by `maxAttempts:lockoutTime`), `rbac()`, `logger()`/`setLogger()`, `csrfToken()`/`csrfVerify()`, `__wakeup()`/`__unserialize()` guards
  - `Controllers/Auth.php` — Login (timing-attack dummy hash, `activo` check, `last_access_at` update, CSRF reset), logout (`samesite` cookie clear), register (input validation), `updateUser()` (field whitelist, `editable` check, real `bool` return) & `updatePassword()`
  - `Controllers/Csrf.php` — CSRF token generation (`random_bytes`) and single-use verification (`hash_equals`) with optional logger (never logs raw tokens)
  - `Controllers/Guard.php` — Middleware: `requireLogin`, `requireRole`, `requireCan` (RBAC and active status verified in DB), `isJsonRequest` (case-insensitive), open-redirect protection (`//evil.com`, `..`), injectable `$responseHandler` for testing without `exit;`
  - `Controllers/RateLimiter.php` — Rate limiting by IP and username (default 5 attempts / 15 min lockout); `recordAttempt()` returns `bool`
  - `Logging/` — Zero-dependency PSR-3-styled logging (`LoggerInterface`, `AbstractLogger`, `NullLogger`, `LogLevel`, `FileLogger`) with daily files (`{channel}-{YYYY-MM-DD}.log`), `line`/`json` formats, recursive secret redaction, `\Throwable` formatting, and CRLF sanitization
  - `Models/User.php` (`hasPermission`, `hasRole`, `isActive`, `updateLastAccess`, `isActiveValue`), `Role.php` (`assignPermission(): bool`), `Permission.php`, `LoginAttempt.php` (`record(): bool` with safe truncation, username failure reset after successful login)
  - `Rbac/AuthManager.php` — YAML-based RBAC seeder: `seed(?string $yamlFilePath = null, bool $verbose = false)` (defaults to `auth/rbac.yml` relative to `__DIR__`)
- `auth/` — `session.php` (httponly, samesite=Lax, `SESSION_TIMEOUT` from env/`.env`, periodic non-destructive regeneration, session event logging), `schema.sql` (idempotent, `TIMESTAMPTZ`, `NOT NULL` on `role_permissions`, IP & username indexes), `rbac.yml` (includes unprivileged `cliente` role)
- `public/` — 4 entry points: `login.php`, `register.php` (dynamic `cliente` role lookup, rate limiting), `logout.php` (CSRF-protected), `dashboard.php`
- `scripts/` — 2 entry points (CLI): `rbac_demo.php`, `rbac_yaml_demo.php`
- `tests/` — 137 unit tests (phpunit ^11.5):
  - `AuthRbacTest.php` — singleton, lazy loading, keyed rate limiters, logger propagation, delegation
  - `Controllers/AuthTest.php`, `CsrfTest.php`, `GuardTest.php`, `RateLimiterTest.php`
  - `Logging/FileLoggerTest.php`, `Support/InMemoryLogger.php`
  - `Models/UserTest.php`, `RoleTest.php`, `PermissionTest.php`, `LoginAttemptTest.php`
  - `Rbac/AuthManagerTest.php`

## Notes

- Test framework: phpunit ^11.5 installed, config at `phpunit.xml.dist` (cache at `.phpunit.cache`)
- Test bootstrap: `tests/bootstrap.php` — sets `LOG_ENABLED=false` (prevents creating `./logs/` during tests) and suppresses pg_connect/header/session warnings in CLI
- No CI workflows present
- External dependency: `juanvladimir13/postgres-database ^0.2.0` (`ext-pgsql`, `pg_query_params`, `psr/log ^3.0`)
- Static analysis: phpstan level 6 (src + tests), psalm level 8 (src only)
