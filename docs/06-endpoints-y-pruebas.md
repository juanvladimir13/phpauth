# 6. Endpoints Públicos y Pruebas

[← Volver al índice](README.md)

## Endpoints en `public/`

Todos los endpoints aceptan respuestas JSON (`Content-Type: application/json; charset=utf-8`) si la petición envía la cabecera `Accept: application/json`.

| Ruta | Método | Protección | Descripción |
|---|---|---|---|
| `/login.php` | GET, POST | CSRF + RateLimit (`login`) | Inicio de sesión; soporta `remember=1`, tope de `1024` bytes en password, `maxlength` HTML (`50`/`1024`) y `Retry-After` en `429` |
| `/register.php` | GET, POST | CSRF + RateLimit (`register`) | Rate limit antes de validar política; audita registros exitosos (`successful = true`), rol dinámico `cliente` y `minlength`/`maxlength` dinámicos de `PasswordPolicy` |
| `/logout.php` | POST (GET redirige) | CSRF | Cierra sesión actual, revoca en BD y limpia cookie Remember Me |
| `/dashboard.php` | GET | `requireLogin` + `requireCan('view_dashboard')` | Panel protegido; ejecuta `refreshSession()` y muestra enlaces según permisos |
| `/profile.php` | GET, POST | `requireLogin` + CSRF + RateLimit (`change_password`) | `action=update_profile`, `update_password` (rate limit antes de policy, rechazo `same_password` y `maxlength` dinámico), `logout_all` |
| `/forbidden.php` | GET | Pública (403) | Página 403; enlaza a `/dashboard.php` si hay sesión o a `/login.php` |
| `/admin/users.php` | GET, POST | `requireCan('manage_users')` + CSRF | Paginación (`?page=N`, `perPage=50`, `pagination` en JSON), `assign_role`, `add_extra_role`/`remove_extra_role` (omiten `editable` para admins, con auditoría), `toggle_active` (bloquea auto-desactivación), `revoke_sessions` (bloquea auto-revocación) |
| `/admin/roles.php` | GET, POST | `requireCan('manage_roles')` + CSRF | `create_role`, `update_role`/`delete_role` (protegen `admin` y `cliente`), `create_permission`, `assign_permission`, `revoke_permission` (protege `manage_roles`/`manage_users` en `admin`, todos auditados en `FileLogger`) |

## Pruebas unitarias y de integración

### Suite unitaria (no requiere PostgreSQL)

```bash
composer test
```

Ejecuta `Auth Test Suite` (`171` tests, `544` assertions, incluyendo `SecurityHeadersTest.php`) con `LOG_ENABLED=false` en `tests/bootstrap.php`.

### Suite de integración (PostgreSQL real)

`tests/Integration/PostgresIntegrationTest.php` valida `auth/schema.sql`, CRUD de `Role`/`Permission`, `$HIDDEN_COLUMNS`, `findByIdWithPassword()`, `findByEmail()` sin `password_hash`, RBAC extendido (precedencia `deny` > `grant` > roles), aislamiento por `action` en `LoginAttempt`, y ciclo completo de `UserSession`/`RememberToken`.

Si PostgreSQL no está disponible, los tests se omiten (`skipped`) limpiamente.

```bash
DB_SECURITY_ENVIRONMENT=true \
DB_HOST=127.0.0.1 \
DB_PORT=5432 \
DB_DATABASE=auth_db \
DB_USERNAME=postgres \
DB_PASSWORD=postgres \
composer test-integration
```

## Análisis estático y estilo de código

```bash
composer phpstan       # Nivel 6 en src/ y tests/ (PHPStan ^2.1)
composer psalm         # Nivel 8 en src/ (Psalm ^6.15)
composer phpcs-detail  # Verificación PSR-12 en src/
composer phpcs-fixer   # Auto-corrección PSR-12 en src/
```

## Solución de problemas frecuentes

- **`cannot insert multiple commands into a prepared statement` al migrar**: usa `php scripts/migrate.php` (no `Postgres::fetchAll()` con archivos `.sql` multi-sentencia).
- **Conflicto con `ext-psr 1.2.0`**: mantén el logger propio en `PhpAuth\Logging\*`, o deshabilita `ext-psr` con `sudo phpdismod -v 8.4 psr` si no usas Phalcon u otra extensión que dependa de él.
- **Error 403 CSRF en múltiples pestañas**: el pool CSRF almacena hasta `10` tokens vigentes durante `2` horas. Verifica que `auth/session.php` esté incluido antes de cualquier salida y que las cookies estén habilitadas.
- **Cookies `secure` en desarrollo local**: en `http://localhost:8013` la cookie se emite con `secure: false` automáticamente; en HTTPS se activa `secure: true`.
- **IP incorrecta detrás de proxy inverso**: configura `TRUSTED_PROXIES` en `.env` con las IPs exactas del proxy.
- **Error `El archivo YAML contiene tags PHP no permitidos`**: elimina `!php/object` o `!php/const` del archivo YAML de roles/usuarios.
- **Error `429` al cambiar contraseña en `profile.php`**: el rate limiter usa `action='change_password'` por IP y `user:<id>` (máx. 5 intentos fallidos / 15 min por defecto).
- **Error `403` al renombrar o eliminar `admin` o `cliente`**: ambos roles base están protegidos en `public/admin/roles.php` para evitar lockout administrativo o romper el registro público.
