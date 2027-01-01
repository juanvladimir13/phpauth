# 7. Seguridad OWASP, Cabeceras HTTP y Despliegue

[← Volver al índice](README.md)

## `SecurityHeaders` (`PhpAuth\Controllers\SecurityHeaders`)

`auth/session.php` invoca `SecurityHeaders::apply(noStore: true)` automáticamente en peticiones web (`PHP_SAPI !== 'cli'`).

### Cabeceras emitidas

| Cabecera | Valor | Propósito |
|---|---|---|
| `X-Content-Type-Options` | `nosniff` | Evita *MIME sniffing* |
| `X-Frame-Options` | `DENY` | Previene *clickjacking* |
| `Referrer-Policy` | `strict-origin-when-cross-origin` | Limita fuga de información en `Referer` |
| `Permissions-Policy` | `geolocation=(), microphone=(), camera=()` | Deshabilita APIs sensibles del navegador |
| `Content-Security-Policy` | `default-src 'self'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'; style-src 'self' 'unsafe-inline'` | Restringe orígenes de recursos y formularios |
| `Strict-Transport-Security` | `max-age=31536000; includeSubDomains` | Solo se emite cuando `SecurityHeaders::isHttps()` es `true` |
| `Cache-Control` / `Pragma` | `no-store, no-cache, must-revalidate, max-age=0` / `no-cache` | Evita caché de vistas autenticadas y tokens CSRF |

### Detección de HTTPS detrás de proxy

```php
use PhpAuth\Controllers\SecurityHeaders;

$isHttps = SecurityHeaders::isHttps(); // Usa TRUSTED_PROXIES + X-Forwarded-Proto
```

`isHttps()` solo confía en `HTTP_X_FORWARDED_PROTO` cuando `$_SERVER['REMOTE_ADDR']` coincide con una IP definida en `TRUSTED_PROXIES`.

## Matriz de cumplimiento OWASP Top 10:2021

| Categoría | Implementación principal |
|---|---|
| **A01 Broken Access Control** | `Guard` verifica en BD; `admin/users.php` bloquea auto-desactivación/auto-revocación y permite a admins gestionar usuarios `editable = false` de forma consistente; `admin/roles.php` protege `admin`/`cliente` y bloquea revocar `manage_roles`/`manage_users` en `admin`; `refreshSessionUser()` elimina `password_hash`. |
| **A02 Cryptographic Failures** | Argon2id (`PASSWORD_ARGON2ID`), `password_needs_rehash()`, `random_bytes()`, `hash_equals()`, SHA-256 para tokens en BD, cookies `HttpOnly`/`SameSite=Lax`/`Secure` (proxy-aware). |
| **A03 Injection** | Consultas parametrizadas (`pg_query_params`) en todos los modelos; `htmlspecialchars()` en vistas; sanitización CRLF en `FileLogger`. |
| **A04 Insecure Design** | Rate limiting por acción (`login`, `register`, `change_password`), IP y usuario con `Retry-After`; hash dummy Argon2id; tope de `1024` bytes en login. |
| **A05 Security Misconfiguration** | `SecurityHeaders::apply()`, `session.use_only_cookies=1`, `session.use_strict_mode=1`, `Content-Type: application/json; charset=utf-8` unificado en `Guard` y `public/`. |
| **A06 Vulnerable Components** | `composer audit` limpio; PHP >= 8.4. |
| **A07 Identification & Auth Failures** | `SESSION_TIMEOUT` (3600 s) + `SESSION_ABSOLUTE_TIMEOUT` (86400 s); rotación de `session_id` y `token_hash`; `Csrf::reset()` en login y Remember Me; detección de robo en `RememberMe` (`deleteAllForUser()` + `alert`); `PasswordPolicy` estricta + contraseñas comunes. |
| **A08 Software & Data Integrity** | `__wakeup()`/`__unserialize()` bloqueados en `AuthRbac`; `AuthManager::parseYamlSafe()` (usado por `seed()` y `rbac_yaml_demo.php`) bloquea `!php/object` / `!php/const` y deshabilita `yaml.decode_php`. |
| **A09 Security Logging & Monitoring** | `FileLogger` con archivos diarios (`0640`), fallback a `error_log()`, redacción recursiva de secretos (`session_id`, `selector`, `validator`, `remember`, etc.) y auditoría en `admin/users.php` y `admin/roles.php`. |
| **A10 SSRF** | No aplica (el paquete no realiza peticiones HTTP salientes). |

## Configuración de proxy inverso (Nginx)

Ejemplo mínimo cuando PHP se ejecuta detrás de Nginx con terminación TLS:

```nginx
location / {
    proxy_pass http://127.0.0.1:8013;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
}
```

Y en `.env`:

```dotenv
TRUSTED_PROXIES=127.0.0.1
```

Con esta configuración:
- `SecurityHeaders::isHttps()` detecta HTTPS vía `X-Forwarded-Proto` (activando `Secure` en cookies y HSTS).
- `RateLimiter::resolveClientIp()` recorre `X-Forwarded-For` de derecha a izquierda e ignora `127.0.0.1`, evitando spoofing.

## Checklist de producción

- [ ] Servir exclusivamente bajo **HTTPS** y configurar `TRUSTED_PROXIES` si existe proxy inverso.
- [ ] Reemplazar o no ejecutar en producción las contraseñas de demo de `auth/rbac.yml` y `scripts/rbac_demo.php`.
- [ ] Verificar `display_errors = Off` y `log_errors = On` en `php.ini`.
- [ ] Mantener `PASSWORD_MIN_LENGTH >= 12` y requisitos de complejidad/contraseñas comunes activos.
- [ ] Programar `php scripts/maintenance.php --days=30` en cron.
- [ ] Ejecutar periódicamente `composer audit`.
