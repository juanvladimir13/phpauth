# PHP Authentication & Authorization System

Un sistema completo de control de acceso seguro para PHP vanilla (sin frameworks) con PostgreSQL (`ext-pgsql` y `juanvladimir13/postgres-database ^0.2.0`).

## Requisitos
- **PHP >= 8.4**
- Extensiones: `ext-mbstring`, `ext-pgsql`, `ext-yaml`
- PostgreSQL

## Funcionalidades
- **Autenticación y política de contraseñas**:
  - Registro, Login, Logout, actualización de perfil y cambio de contraseña.
  - `PasswordPolicy` centralizada de alta seguridad por defecto (`minLength=12`, `maxLength=128`, mayúscula, minúscula, número, símbolo y rechazo de contraseñas comunes vía `PASSWORD_REJECT_COMMON`).
  - Hash con **ARGON2ID**, tope de 1024 bytes en login (anti-DoS), rechazo de contraseña repetida y de usuarios inactivos en `updatePassword()`, y re-hash automático con `password_needs_rehash()` al iniciar sesión.
  - `User::$HIDDEN_COLUMNS = ['password_hash']` (aprovecha `Model` v0.2.0) con `User::findByIdWithPassword()` para verificación interna; `Auth::refreshSessionUser()` elimina `password_hash` del retorno.
- **Sesiones activas y "Recordarme"**:
  - Registro y revocación de sesiones en `phpauth.user_sessions` (rotación segura de `token_hash` al regenerar `session_id` y al cambiar contraseña).
  - Invalidación de otras sesiones al cambiar contraseña y opción de **cerrar sesión en todos los dispositivos** (`logoutAllDevices()`).
  - Expiración por inactividad (`SESSION_TIMEOUT=3600`) y **expiración absoluta** (`SESSION_ABSOLUTE_TIMEOUT=86400`).
  - Tokens persistentes **Remember Me** (`selector:validator` con `hash_equals`, rotación de un solo uso, reset de CSRF en auto-login y detección de robo: ante `token_mismatch` revoca todos los tokens del usuario y emite alerta). Al revocar una sesión en BD también limpia la cookie `phpauth_remember`.
- **Autorización (RBAC extendido + Permisos)**:
  - Soporte de rol principal (`users.role_id`), múltiples roles adicionales (`phpauth.user_roles`) y permisos directos con grant/deny explícito (`phpauth.user_permissions`).
  - CRUD completo en `User`, `Role` y `Permission`.
  - Middleware `Guard` bloqueante (`requireLogin`, `requireRole`, `requireAnyRole`, `requireCan`, `requireAnyPermission`, `requireAllPermissions`) y helpers booleanos no bloqueantes (`check`, `hasRole`, `hasAnyRole`, `can`, `canAny`, `canAll`), además de `refreshSession()`.
  - Seeder YAML (`AuthManager::seed` / `AuthManager::parseYamlSafe`) con bloqueo de tags PHP inseguros (`!php/object` / `!php/const`), `yaml.decode_php=0`, advertencia ante contraseñas débiles, modo `--sync` (revoca permisos quitados del YAML) y asignación de roles adicionales (`roles: [...]`).
- **Seguridad Integrada (OWASP)**:
  - **Cabeceras HTTP de seguridad** (`PhpAuth\Controllers\SecurityHeaders`): `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy`, `Permissions-Policy`, `Content-Security-Policy`, `Strict-Transport-Security` (bajo HTTPS) y `Cache-Control: no-store`.
  - Detección de HTTPS detrás de proxy inverso (`X-Forwarded-Proto`) únicamente si `REMOTE_ADDR` está en `TRUSTED_PROXIES`.
  - Prevención de **SQL Injection** mediante consultas parametrizadas (`pg_query_params`).
  - Prevención de **Session Fixation** (`session_regenerate_id` con rotación de hash en BD).
  - Mitigación de **XSS y CSRF** con sesiones `httponly` y `samesite=Lax`.
  - Pool **CSRF multi-pestaña** (`$_SESSION['csrf_tokens']`, máx. 10 tokens, TTL 2h, FIFO, `hash_equals`).
  - **Rate Limiting** por acción (`login`, `register`, `change_password`), IP y usuario, cabecera `Retry-After` en respuestas `429`, limpieza de registros antiguos y resolución segura de `X-Forwarded-For` (de derecha a izquierda ignorando `TRUSTED_PROXIES`).
  - Protección administrativa: impide auto-desactivación/auto-revocación en `admin/users.php` (con paginación y administración consistente de usuarios `editable = false`), e impide renombrar/eliminar los roles críticos `admin` y `cliente` o revocar `manage_roles`/`manage_users` del rol `admin` en `admin/roles.php`.
  - Sistema de **logging estructurado** (`PhpAuth\Logging\FileLogger`, estilo PSR-3, sin conflictos con `ext-psr`), con archivos diarios (`0640`), fallback a `error_log()` ante fallos de escritura, retención (`LOG_RETENTION_DAYS`), niveles configurables, formato `line`/`json`, sanitización CRLF, auditoría administrativa y enmascarado automático de credenciales, `session_id`, `selector`, `validator`, `remember` y tokens.
- **Migraciones y mantenimiento**:
  - Migraciones SQL versionadas en `auth/migrations/` con runner CLI (`scripts/migrate.php`).
  - Script CLI `scripts/maintenance.php` para purga de intentos antiguos, sesiones/tokens expirados y logs vencidos.

## Casos de Uso Soportados
- Paneles de administración y portales HTML:
  - `/login.php`, `/register.php`, `/logout.php`, `/dashboard.php`, `/forbidden.php`
  - `/profile.php` (edición de perfil, cambio de contraseña y cierre de todas las sesiones)
  - `/admin/users.php` (`manage_users`: roles principal/adicionales, activar/desactivar, revocar sesiones)
  - `/admin/roles.php` (`manage_roles`: crear/renombrar/eliminar roles, crear permisos, asignar/revocar permisos)
- Endpoints JSON si se envía la cabecera `Accept: application/json`.

## Documentación

El manual completo para desarrolladores está disponible en **[docs/README.md](docs/README.md)**:

1. [Instalación y Configuración](docs/01-instalacion-y-configuracion.md)
2. [Autenticación, Sesiones y Contraseñas](docs/02-autenticacion-sesiones-y-contrasenas.md)
3. [Autorización y RBAC Extendido](docs/03-autorizacion-rbac.md)
4. [Guard, CSRF y Rate Limiting](docs/04-guard-csrf-rate-limiting.md)
5. [Logging y Operación](docs/05-logging-y-operacion.md)
6. [Endpoints Públicos y Pruebas](docs/06-endpoints-y-pruebas.md)

## Instalación

1. **Base de Datos**
   - Asegúrate de tener PostgreSQL ejecutándose y crea tu base de datos (ej. `auth_db`).
   - **Instalación nueva** (esquema completo idempotente):
     ```bash
     psql -U postgres -d auth_db -f auth/schema.sql
     ```
   - **Actualización de una base existente** (migraciones versionadas):
     ```bash
     php scripts/migrate.php --status
     php scripts/migrate.php
     ```

2. **Variables de Entorno**
   - Copia `.env.example` a `.env` y ajusta la conexión PostgreSQL, `SESSION_TIMEOUT`, `LOG_*`, `REMEMBER_ME_TTL`, `TRUSTED_PROXIES` y `PASSWORD_*`:
     ```bash
     cp .env.example .env
     ```

3. **Datos Iniciales (Seeder RBAC)**
   ```bash
   php scripts/rbac_yaml_demo.php
   # O en modo sincronización (revoca permisos quitados del YAML):
   php scripts/rbac_yaml_demo.php --sync
   ```
   - *(Opcional)* Demo programático:
     ```bash
     php scripts/rbac_demo.php
     ```

4. **Ejecución Local (Servidor de Desarrollo)**
   ```bash
   composer start
   # o bien:
   php -S localhost:8013 -t public/
   ```

5. **Mantenimiento Programado (cron)**
   ```bash
   php scripts/maintenance.php
   # O indicando retención en días para intentos de login y sesiones:
   php scripts/maintenance.php --days=30
   ```

## Configuración de Variables de Entorno

| Variable | Por defecto | Descripción |
|---|---|---|
| `DB_HOST`, `DB_PORT`, `DB_DATABASE`, `DB_USERNAME`, `DB_PASSWORD` | — | Credenciales PostgreSQL |
| `DB_SSLMODE`, `DB_CONNECT_TIMEOUT`, `DB_STATEMENT_TIMEOUT`, `DB_STRICT_ENV` | opcionales | Parámetros adicionales soportados por `juanvladimir13/postgres-database v0.2.0` |
| `SESSION_TIMEOUT` | `3600` | Segundos de inactividad antes de expirar la sesión |
| `SESSION_ABSOLUTE_TIMEOUT` | `86400` | Duración absoluta máxima de la sesión en segundos (24 h) |
| `REMEMBER_ME_TTL` | `2592000` | Duración en segundos de la cookie "Recordarme" (30 días) |
| `TRUSTED_PROXIES` | vacío | Lista separada por comas de proxies confiables para `X-Forwarded-For` y `X-Forwarded-Proto` |
| `PASSWORD_MIN_LENGTH` / `PASSWORD_MAX_LENGTH` | `12` / `128` | Longitud mínima y máxima de contraseña |
| `PASSWORD_REQUIRE_UPPER` / `LOWER` / `DIGIT` / `SYMBOL` | `true` | Reglas de complejidad de contraseña |
| `PASSWORD_REJECT_COMMON` | `true` | Rechaza contraseñas comunes o fáciles de adivinar |
| `LOG_ENABLED` | `true` | Activa/desactiva logging (`false`, `0`, `off`, `no` usan `NullLogger`) |
| `LOG_PATH` | `logs` | Directorio de salida |
| `LOG_CHANNEL` | `phpauth` | Prefijo del archivo y nombre del canal |
| `LOG_LEVEL` | `info` | Nivel mínimo (`debug` .. `emergency`) |
| `LOG_FORMAT` | `line` | Formato (`line` o `json` / NDJSON) |
| `LOG_RETENTION_DAYS` | `30` (`0` en constructor) | Días de retención para `FileLogger::pruneOldLogs()` |

## Verificación y Calidad de Código

```bash
composer test          # Ejecuta las 171 pruebas unitarias (544 assertions)
composer phpstan       # Análisis estático nivel 6 en src/ y tests/ (PHPStan ^2.1)
composer psalm         # Análisis estático nivel 8 en src/ (Psalm ^6.15)
composer phpcs-detail  # Verificación de estilo PSR-12 en src/
composer phpcs-fixer   # Auto-corrección PSR-12 en src/
```

## Nota sobre `ext-psr`

El sistema usa `PhpAuth\Logging\*` (sin implementar `Psr\Log\LoggerInterface` directamente en `src/`) para evitar conflictos en entornos donde `ext-psr 1.2.0` está cargado (sobrescribe `Psr\Log\LoggerInterface` con PSR-3 v1.0 frente a `psr/log ^3.0` traído por `juanvladimir13/postgres-database v0.2.0`).
