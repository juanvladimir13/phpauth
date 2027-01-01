# juanvladimir13-phpauth

## Analysis & test tools

- phpstan: `composer phpstan` — level 6 (PHPStan ^2.1), PHP 8.4 minimum target, scans `src` + `tests`
- psalm: `composer psalm` — level 8 (Psalm ^6.15), PHP 8.4 minimum target, scans `src` only
- phpcs: `composer phpcs` (summary) / `composer phpcs-detail` (full) — PSR12, 4-space indent
- php-cs-fixer: `composer phpcs-fixer` — PSR12 auto-fix on `src`
- phpunit: `composer test` — runs 161 unit tests, 509 assertions (PHPUnit ^11.5)

## Dev server

`composer start` — serves `./public` on port 8013 via PHP built-in server.

## Conventions

- Namespace `PhpAuth\` maps to `src/`, `Tests\` maps to `tests/`
- EditorConfig: 4-space indent, LF, 120-char line limit (2-space for JS/HTML)
- Requires **PHP >= 8.4** (`composer.json require.php`), `ext-mbstring`, `ext-pgsql`, and `ext-yaml`
- Logging uses a self-contained PSR-3-styled contract in `PhpAuth\Logging\*` (no direct `psr/log` usage in `src/`) to avoid runtime conflicts when `ext-psr 1.2.0` (`Psr\Log\LoggerInterface` v1.0) is loaded

## Project structure

- `src/` — 19 files:
  - `AuthRbac.php` — Singleton facade: `auth()`, `guard()`, `rateLimiter()` (keyed by `maxAttempts:lockoutTime`), `userSessions()`, `rememberMe()`, `rbac()`, `logger()`/`setLogger()`, `csrfToken()`/`csrfVerify()`, `__wakeup()`/`__unserialize()` guards
  - `Controllers/Auth.php` — Login (timing-attack dummy hash, `activo` check, `password_needs_rehash()`, `last_access_at` update, `user_sessions` creation, optional `rememberMe`, CSRF reset), logout (revokes DB session, clears remember cookie & `samesite` session cookie), `logoutAllDevices()`, register (validated with `PasswordPolicy`), `updateUser()` (`username`, `email`, `celular` whitelist, `editable` check), `adminUpdateUser()` (adds `activo`, `editable`, `role_id`), `setUserActive()` (revokes sessions on deactivation), `updatePassword()` (validates policy, uses `findByIdWithPassword()`, regenerates session ID + `last_regeneration`, revokes other sessions & remember tokens), `refreshSessionUser()`
  - `Controllers/Csrf.php` — Multi-tab CSRF token pool (`$_SESSION['csrf_tokens']`, max 10, 7200s TTL, FIFO, constant-time `hash_equals`, `reset()`, legacy `$_SESSION['csrf_token']` migration only when pool absent)
  - `Controllers/Guard.php` — Middleware & helpers: non-blocking (`check`, `hasRole`, `hasAnyRole`, `can`, `canAny`, `canAll`), blocking (`requireLogin`, `requireRole`, `requireAnyRole`, `requireCan`, `requireAnyPermission`, `requireAllPermissions`), `refreshSession()`, `isJsonRequest()` (case-insensitive), open-redirect protection (`//evil.com`, `..`), `clientIp()` via `RateLimiter::resolveClientIp()`, injectable `$responseHandler`
  - `Controllers/PasswordPolicy.php` — Centralized password policy (`minLength`, `maxLength`, optional upper/lower/digit/symbol) with `fromEnvironment()`
  - `Controllers/RateLimiter.php` — Action-aware rate limiting by IP and username (default 5 attempts / 15 min lockout); `recordAttempt()`, `isLockedOut()`, `isUserLockedOut()`, `remainingLockoutSeconds()`, `remainingUserLockoutSeconds()`, `purgeOldAttempts()`, `resolveClientIp()` (`TRUSTED_PROXIES`)
  - `Controllers/RememberMe.php` — Selector + validator persistent tokens (`hash_equals`, single-use rotation, `httponly`/`samesite=Lax`/HTTPS `secure`, always unsets `$_COOKIE` in `clearCookie()`, `forgetAllForUser()` only clears current cookie when targeting the active session user or `$clearCurrentCookie = true`)
  - `Logging/` — Zero-dependency PSR-3-styled logging (`LoggerInterface`, `AbstractLogger`, `NullLogger`, `LogLevel`, `FileLogger`) with daily files (`{channel}-{YYYY-MM-DD}.log`), `line`/`json` formats, recursive secret redaction, `\Throwable` formatting, CRLF sanitization, and `LOG_RETENTION_DAYS` / `pruneOldLogs()`
  - `Models/User.php` — `$HIDDEN_COLUMNS = ['password_hash']`, `findByIdWithPassword()`, `findByUsername()`, `findByEmail()` (excludes `password_hash`), extended RBAC (`hasPermission`, `hasRole`, `getRoles`, `addRole`, `removeRole`, `grantPermission`, `denyPermission`, `revokeDirectPermission`, `getDirectPermissions`), `assignRole()`, `setActive()`, `listUsers()`, `countUsers()`, `isActive()`, `updateLastAccess()`, `isActiveValue()`, `passwordNeedsRehash()`
  - `Models/Role.php` — `findByName()`, `create()`, `updateRole()`, `deleteRole()`, `listRoles()`, `assignPermission()`, `revokePermission()`, `getPermissions()`
  - `Models/Permission.php` — `findByName()`, `create()`, `updatePermission()`, `deletePermission()`, `listPermissions()`
  - `Models/LoginAttempt.php` — `record()`, `countFailedByIp()`, `countFailedByUsername()`, `getRetryAfterByIp()`, `getRetryAfterByUsername()`, `purgeOlderThan()` with `action` support
  - `Models/UserSession.php` — `create()`, `findActiveByTokenHash()`, `touch()` (active-only `revoked_at => null`), `rotateTokenHash()`, `revoke()`, `revokeAllForUser()`, `revokeOtherSessions()`, `listActiveForUser()`, `purgeExpired()`
  - `Models/RememberToken.php` — `create()`, `findValidBySelector()`, `deleteBySelector()`, `deleteAllForUser()`, `purgeExpired()`
  - `Rbac/AuthManager.php` — YAML-based RBAC seeder: `seed(?string $yamlFilePath = null, bool $verbose = false, bool $sync = false)` (supports revoking removed role permissions in sync mode and assigning optional extra `roles` on new and existing users)
- `auth/` — `session.php` (httponly, samesite=Lax, `SESSION_TIMEOUT` from env/`.env`, Remember Me auto-login, DB session revocation check, periodic regeneration with `rotateTokenHash()`), `schema.sql` (full idempotent schema), `migrations/001..004_*.sql` (versioned migrations), `rbac.yml` (includes unprivileged `cliente` role)
- `public/` — 8 entry points (HTML + JSON via `Accept: application/json`): `login.php` (`remember`, `Retry-After`), `register.php` (dynamic `cliente` lookup, `action='register'` rate limiting, dynamic `PasswordPolicy` `minlength`), `logout.php` (CSRF-protected), `dashboard.php` (`refreshSession()`, conditional nav links), `profile.php` (profile edit, password change, logout all devices), `forbidden.php`, `admin/users.php` (`manage_users`: primary & extra roles, active toggle, revoke sessions), `admin/roles.php` (`manage_roles`: create/rename/delete roles, create permissions, assign/revoke permissions)
- `scripts/` — 4 CLI entry points: `migrate.php` (`--status`, `--dry-run`, uses `\pg_connect(Dotenv::connectionStringPg())` + `\pg_query()` for multi-statement DDL), `maintenance.php` (`--days=N`, purges old login attempts, expired sessions/remember tokens, and old logs), `rbac_yaml_demo.php` (supports `--sync`), `rbac_demo.php`
- `tests/` — 161 unit tests (phpunit ^11.5):
  - `AuthRbacTest.php`
  - `Controllers/AuthTest.php`, `CsrfTest.php`, `GuardTest.php`, `PasswordPolicyTest.php`, `RateLimiterTest.php`, `RememberMeTest.php`
  - `Logging/FileLoggerTest.php`, `Support/InMemoryLogger.php`
  - `Models/UserTest.php`, `RoleTest.php`, `PermissionTest.php`, `LoginAttemptTest.php`
  - `Rbac/AuthManagerTest.php`

## Notes

- Test framework: phpunit ^11.5 installed, config at `phpunit.xml.dist` (cache at `.phpunit.cache`)
- Test bootstrap: `tests/bootstrap.php` — sets `LOG_ENABLED=false` (prevents creating `./logs/` during tests) and suppresses pg_connect/header/session warnings in CLI
- No CI workflows present
- External dependency: `juanvladimir13/postgres-database ^0.2.0` (`ext-mbstring`, `ext-pgsql`, `pg_query_params`, `psr/log ^3.0`)
- Static analysis: phpstan level 6 (`src` + `tests`), psalm level 8 (`src` only)
