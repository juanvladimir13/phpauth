# juanvladimir13-phpauth

## Analysis & test tools

- phpstan: `composer phpstan` — level 6 (PHPStan ^2.1), PHP 8.4 minimum target, scans `src` + `tests`
- psalm: `composer psalm` — level 8 (Psalm ^6.15), PHP 8.4 minimum target, scans `src` only
- phpcs: `composer phpcs` (summary) / `composer phpcs-detail` (full) — PSR12, 4-space indent
- php-cs-fixer: `composer phpcs-fixer` — PSR12 auto-fix on `src`
- phpunit: `composer test` — runs 171 unit tests, 544 assertions (PHPUnit ^11.5)

## Dev server

`composer start` — serves `./public` on port 8013 via PHP built-in server.

## Conventions

- Namespace `PhpAuth\` maps to `src/`, `Tests\` maps to `tests/`
- EditorConfig: 4-space indent, LF, 120-char line limit (2-space for JS/HTML)
- Requires **PHP >= 8.4** (`composer.json require.php`), `ext-mbstring`, `ext-pgsql`, and `ext-yaml`
- Logging uses a self-contained PSR-3-styled contract in `PhpAuth\Logging\*` (no direct `psr/log` usage in `src/`) to avoid runtime conflicts when `ext-psr 1.2.0` (`Psr\Log\LoggerInterface` v1.0) is loaded

## Project structure

- `src/` — 20 files:
  - `AuthRbac.php` — Singleton facade: `auth()`, `guard()`, `rateLimiter()` (keyed by `maxAttempts:lockoutTime`), `userSessions()`, `rememberMe()`, `rbac()`, `logger()`/`setLogger()`, `csrfToken()`/`csrfVerify()`, `__wakeup()`/`__unserialize()` guards
  - `Controllers/Auth.php` — Login (timing-attack dummy hash, 1024-byte max password DoS guard, `activo` check, `password_needs_rehash()`, `last_access_at` update, `user_sessions` creation, `session_created_at`/`last_regeneration`, optional `rememberMe`, CSRF reset), logout (revokes DB session, clears remember cookie & `samesite` session cookie), `logoutAllDevices()`, register (validated with `PasswordPolicy`), `updateUser()` (`username`, `email`, `celular` whitelist, enforces `editable`), `adminUpdateUser()` (adds `activo`, `editable`, `role_id`, bypasses `editable` restriction), `setUserActive()` (revokes sessions on deactivation), `updatePassword()` (validates policy, rejects `same_password` & inactive users, uses `findByIdWithPassword()`, regenerates session ID + `rotateTokenHash()` with `create()` fallback, revokes other sessions & remember tokens), `refreshSessionUser()` (strips `password_hash`)
  - `Controllers/Csrf.php` — Multi-tab CSRF token pool (`$_SESSION['csrf_tokens']`, max 10, 7200s TTL, FIFO, constant-time `hash_equals`, `reset()`, legacy `$_SESSION['csrf_token']` migration only when pool absent, logs client IP via `RateLimiter::resolveClientIp()`)
  - `Controllers/Guard.php` — Middleware & helpers: non-blocking (`check`, `hasRole`, `hasAnyRole`, `can`, `canAny`, `canAll`), blocking (`requireLogin`, `requireRole`, `requireAnyRole`, `requireCan`, `requireAnyPermission`, `requireAllPermissions`), `refreshSession()`, `isJsonRequest()` (case-insensitive), JSON `charset=utf-8`, open-redirect protection (`//evil.com`, `..`), `clientIp()` via `RateLimiter::resolveClientIp()`, injectable `$responseHandler`
  - `Controllers/PasswordPolicy.php` — Centralized strict password policy (defaults: `minLength=12`, `maxLength=128`, upper/lower/digit/symbol required, common password rejection via `isCommonPassword()` / `PASSWORD_REJECT_COMMON`) with `fromEnvironment()`
  - `Controllers/RateLimiter.php` — Action-aware rate limiting by IP and username (default 5 attempts / 15 min lockout); `recordAttempt()`, `isLockedOut()`, `isUserLockedOut()`, `remainingLockoutSeconds()`, `remainingUserLockoutSeconds()`, `purgeOldAttempts()`, `resolveClientIp()` (`TRUSTED_PROXIES`, parses `X-Forwarded-For` right-to-left ignoring trusted proxies)
  - `Controllers/RememberMe.php` — Selector + validator persistent tokens (`hash_equals`, single-use rotation, `httponly`/`samesite=Lax`/HTTPS `secure` via `SecurityHeaders::isHttps()`, revokes all user tokens + `alert` log `remember_me.token_theft_suspected` on `token_mismatch`, always unsets `$_COOKIE` in `clearCookie()`, `forgetAllForUser()` only clears current cookie when targeting the active session user or `$clearCurrentCookie = true`)
  - `Controllers/SecurityHeaders.php` — OWASP HTTP security headers helper (`X-Content-Type-Options`, `X-Frame-Options: DENY`, `Referrer-Policy`, `Permissions-Policy`, `Content-Security-Policy`, `Strict-Transport-Security` on HTTPS, `Cache-Control: no-store`) and proxy-aware `isHttps()` (`TRUSTED_PROXIES` + `X-Forwarded-Proto`)
  - `Logging/` — Zero-dependency PSR-3-styled logging (`LoggerInterface`, `AbstractLogger`, `NullLogger`, `LogLevel`, `FileLogger`) with daily files (`{channel}-{YYYY-MM-DD}.log`, `0640` permissions), `error_log()` fallback on write errors, `line`/`json` formats, recursive secret redaction (includes `session_id`, `validator`, `selector`, `remember`), `\Throwable` formatting, CRLF sanitization, and `LOG_RETENTION_DAYS` / `pruneOldLogs()`
  - `Models/User.php` — `$HIDDEN_COLUMNS = ['password_hash']`, `findByIdWithPassword()`, `findByUsername()`, `findByEmail()` (excludes `password_hash`), extended RBAC (`hasPermission`, `hasRole`, `getRoles`, `addRole`, `removeRole`, `grantPermission`, `denyPermission`, `revokeDirectPermission`, `getDirectPermissions`), `assignRole()`, `setActive()`, `listUsers()`, `countUsers()`, `isActive()`, `updateLastAccess()`, `isActiveValue()`, `passwordNeedsRehash()`
  - `Models/Role.php` — `findByName()`, `create()`, `updateRole()`, `deleteRole()`, `listRoles()`, `assignPermission()`, `revokePermission()`, `getPermissions()`
  - `Models/Permission.php` — `findByName()`, `create()`, `updatePermission()`, `deletePermission()`, `listPermissions()`
  - `Models/LoginAttempt.php` — `record()`, `countFailedByIp()`, `countFailedByUsername()`, `getRetryAfterByIp()`, `getRetryAfterByUsername()`, `purgeOlderThan()` with `action` support
  - `Models/UserSession.php` — `create()`, `findActiveByTokenHash()`, `touch()` (active-only `revoked_at => null`), `rotateTokenHash()`, `revoke()`, `revokeAllForUser()`, `revokeOtherSessions()`, `listActiveForUser()`, `purgeExpired()`
  - `Models/RememberToken.php` — `create()`, `findValidBySelector()`, `deleteBySelector()`, `deleteAllForUser()`, `purgeExpired()`
  - `Rbac/AuthManager.php` — YAML-based RBAC seeder: `seed(?string $yamlFilePath = null, bool $verbose = false, bool $sync = false)` and `static parseYamlSafe(string $yamlFilePath, ?LoggerInterface $logger = null)` (blocks `!php/object` / `!php/const`, disables `yaml.decode_php`, warns on weak seed passwords, supports revoking removed role permissions in sync mode and assigning optional extra `roles` on new and existing users)
- `auth/` — `session.php` (`SecurityHeaders::apply()`, `httponly`, `samesite=Lax`, proxy-aware `secure`, `SESSION_TIMEOUT` & `SESSION_ABSOLUTE_TIMEOUT=86400` from env/`.env`, Remember Me auto-login with `Csrf::reset()`, DB session revocation check clearing Remember Me cookie, periodic regeneration with `rotateTokenHash()`), `schema.sql` (full idempotent schema), `migrations/001..004_*.sql` (versioned migrations), `rbac.yml` (includes unprivileged `cliente` role and policy-compliant demo passwords)
- `public/` — 8 entry points (HTML + JSON `charset=utf-8` via `Accept: application/json`): `login.php` (`remember`, 1024-byte password guard, HTML `maxlength`, `Retry-After`), `register.php` (dynamic `cliente` lookup, `action='register'` rate limiting before policy validation, audits successful registrations, dynamic `PasswordPolicy` `minlength`/`maxlength`), `logout.php` (CSRF-protected), `dashboard.php` (`refreshSession()`, conditional nav links), `profile.php` (profile edit, password change with `action='change_password'` rate limiting before policy validation and HTML `maxlength`, logout all devices), `forbidden.php`, `admin/users.php` (`manage_users`: pagination `perPage=50`, primary & extra roles bypassing `editable` for admins with audit logs, active toggle blocking self-deactivation, revoke sessions blocking self-revoke), `admin/roles.php` (`manage_roles`: create/rename/delete roles protecting `admin`/`cliente` from rename & delete, create permissions, assign/revoke permissions protecting `manage_roles`/`manage_users` on `admin`, audit logs)
- `scripts/` — 4 CLI entry points: `migrate.php` (`--status`, `--dry-run`, uses `\pg_connect(Dotenv::connectionStringPg())` + `\pg_query()` for multi-statement DDL), `maintenance.php` (`--days=N`, purges old login attempts, expired sessions/remember tokens, and old logs), `rbac_yaml_demo.php` (supports `--sync`, uses `AuthManager::parseYamlSafe()`), `rbac_demo.php`
- `tests/` — 171 unit tests (phpunit ^11.5):
  - `AuthRbacTest.php`
  - `Controllers/AuthTest.php`, `CsrfTest.php`, `GuardTest.php`, `PasswordPolicyTest.php`, `RateLimiterTest.php`, `RememberMeTest.php`, `SecurityHeadersTest.php`
  - `Logging/FileLoggerTest.php`, `Support/InMemoryLogger.php`
  - `Models/UserTest.php`, `RoleTest.php`, `PermissionTest.php`, `LoginAttemptTest.php`
  - `Rbac/AuthManagerTest.php`

## Notes

- Test framework: phpunit ^11.5 installed, config at `phpunit.xml.dist` (cache at `.phpunit.cache`)
- Test bootstrap: `tests/bootstrap.php` — sets `LOG_ENABLED=false` (prevents creating `./logs/` during tests) and suppresses pg_connect/header/session warnings in CLI
- No CI workflows present
- External dependency: `juanvladimir13/postgres-database ^0.2.0` (`ext-mbstring`, `ext-pgsql`, `pg_query_params`, `psr/log ^3.0`)
- Static analysis: phpstan level 6 (`src` + `tests`), psalm level 8 (`src` only)
