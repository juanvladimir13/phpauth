# 5. Logging y Operación

[← Volver al índice](README.md)

## Contrato de logging y `ext-psr`

El paquete define su propio contrato estilo PSR-3 en `PhpAuth\Logging\*`:

- `LoggerInterface`
- `AbstractLogger`
- `NullLogger`
- `LogLevel`
- `FileLogger`

Esto evita errores fatales de incompatibilidad de firma cuando **`ext-psr 1.2.0`** está cargado en PHP 8.4 (sobrescribe `Psr\Log\LoggerInterface` con PSR-3 v1.0, incompatible con `psr/log ^3.0` requerido por `juanvladimir13/postgres-database v0.2.0`).

## `FileLogger`

Escribe archivos diarios en `{LOG_PATH}/{LOG_CHANNEL}-{YYYY-MM-DD}.log`:

- Formatos: `line` o `json` (NDJSON).
- Enmascarado recursivo automático de claves sensibles (`password`, `password_hash`, `secret`, `token`, `csrf_token`, `authorization`, `cookie`, `api_key`, `session_id`, `validator`, `selector`, `remember`, etc.) con `[REDACTED]`.
- Permisos restrictivos `0640` en archivos de log recién creados (directorio `0750`).
- Fallback a `error_log()` si falla `mkdir()` o `file_put_contents()`, evitando pérdida silenciosa de auditoría.
- Formateo seguro de excepciones `\Throwable`.
- Sanitización de saltos de línea (`\r`, `\n`) para prevenir *log injection*.
- Retención configurable vía `LOG_RETENTION_DAYS` y `pruneOldLogs()`.

```php
use PhpAuth\Logging\FileLogger;
use PhpAuth\Logging\LogLevel;

$logger = new FileLogger(
    directory: __DIR__ . '/logs',
    channel: 'phpauth',
    minLevel: LogLevel::INFO,
    format: 'json',
    retentionDays: 30
);

$manager->setLogger($logger); // Propaga a Auth, Guard, RateLimiter, AuthManager y RememberMe
$deletedFiles = $logger->pruneOldLogs();
```

## Catálogo de eventos

| Prefijo | Eventos principales |
|---|---|
| `auth.*` | `auth.login.success`, `auth.login.failed`, `auth.logout`, `auth.logout_all_devices`, `auth.register.*`, `auth.user.*`, `auth.password.updated`, `auth.password.rehashed`, `auth.password.update_rejected` |
| `guard.*` | `guard.access_denied`, `guard.open_redirect_blocked` |
| `csrf.*` | `csrf.verified`, `csrf.verification_failed` |
| `rate_limit.*` | `rate_limit.ip_locked`, `rate_limit.user_locked`, `rate_limit.attempt_recorded`, `rate_limit.attempt_record_failed`, `rate_limit.attempts_purged` |
| `remember_me.*` | `remember_me.issued`, `remember_me.authenticated`, `remember_me.invalid_selector`, `remember_me.token_theft_suspected` (`alert`), `remember_me.issue_failed` |
| `rbac.*` | `rbac.seed.started`, `rbac.seed.completed`, `rbac.seed.error`, `rbac.seed.unsafe_yaml_blocked` (`alert`), `rbac.permission.created`, `rbac.role.created`, `rbac.role_permission.assigned`, `rbac.role_permission.revoked`, `rbac.user.created`, `rbac.user.weak_password`, `rbac.user.extra_role_assigned` |
| `admin.*` | `admin.user.extra_role_added`, `admin.user.extra_role_removed`, `admin.role.created`, `admin.role.updated`, `admin.role.deleted`, `admin.permission.created`, `admin.role.permission_assigned`, `admin.role.permission_revoked` |
| `session.*` | `session.expired`, `session.revoked`, `session.regenerated` |

## Scripts CLI y cron

| Script | Uso | Función |
|---|---|---|
| `scripts/migrate.php` | `php scripts/migrate.php [--status\|--dry-run]` | Aplica migraciones SQL versionadas (`auth/migrations/*.sql`) |
| `scripts/maintenance.php` | `php scripts/maintenance.php [--days=30]` | Purga intentos de login antiguos, sesiones expiradas, tokens Remember Me vencidos y logs antiguos |
| `scripts/rbac_yaml_demo.php` | `php scripts/rbac_yaml_demo.php [--sync]` | Siembra permisos, roles y usuarios desde `auth/rbac.yml` (usa `AuthManager::parseYamlSafe()`) |
| `scripts/rbac_demo.php` | `php scripts/rbac_demo.php` | Demo programático de creación de roles/permisos/usuarios |

Ejemplo de entrada cron diaria (03:00):

```cron
0 3 * * * cd /ruta/al/proyecto && php scripts/maintenance.php --days=30 >> /var/log/phpauth-maintenance.log 2>&1
```
