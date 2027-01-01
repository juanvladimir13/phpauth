# PHP Authentication & Authorization System

Un sistema completo de control de acceso seguro para PHP vanilla (sin frameworks) con PostgreSQL (`ext-pgsql` y `juanvladimir13/postgres-database ^0.2.0`).

## Requisitos
- **PHP >= 8.4**
- Extensiones: `ext-mbstring`, `ext-pgsql`, `ext-yaml`
- PostgreSQL

## Funcionalidades
- **Autenticación y política de contraseñas**:
  - Registro, Login, Logout, actualización de perfil y cambio de contraseña.
  - `PasswordPolicy` centralizada (`minLength`, `maxLength` y complejidad opcional vía `.env`).
  - Hash con **ARGON2ID** y re-hash automático con `password_needs_rehash()` al iniciar sesión.
  - `User::$HIDDEN_COLUMNS = ['password_hash']` (aprovecha `Model` v0.2.0) con `User::findByIdWithPassword()` para verificación interna.
- **Sesiones activas y "Recordarme"**:
  - Registro y revocación de sesiones en `phpauth.user_sessions` (rotación segura de `token_hash` al regenerar `session_id`).
  - Invalidación de otras sesiones al cambiar contraseña y opción de **cerrar sesión en todos los dispositivos** (`logoutAllDevices()`).
  - Tokens persistentes **Remember Me** (`selector:validator` con `hash_equals` y rotación de un solo uso).
- **Autorización (RBAC extendido + Permisos)**:
  - Soporte de rol principal (`users.role_id`), múltiples roles adicionales (`phpauth.user_roles`) y permisos directos con grant/deny explícito (`phpauth.user_permissions`).
  - CRUD completo en `User`, `Role` y `Permission`.
  - Middleware `Guard` bloqueante (`requireLogin`, `requireRole`, `requireAnyRole`, `requireCan`, `requireAnyPermission`, `requireAllPermissions`) y helpers booleanos no bloqueantes (`check`, `hasRole`, `hasAnyRole`, `can`, `canAny`, `canAll`), además de `refreshSession()`.
  - Seeder YAML (`AuthManager::seed`) con modo `--sync` (revoca permisos quitados del YAML) y asignación de roles adicionales (`roles: [...]`).
- **Seguridad Integrada**:
  - Prevención de **SQL Injection** mediante consultas parametrizadas (`pg_query_params`).
  - Prevención de **Session Fixation** (`session_regenerate_id` con rotación de hash en BD).
  - Mitigación de **XSS y CSRF** con sesiones `httponly` y `samesite=Lax`.
  - Pool **CSRF multi-pestaña** (`$_SESSION['csrf_tokens']`, máx. 10 tokens, TTL 2h, FIFO, `hash_equals`).
  - **Rate Limiting** por acción (`login`, `register`, etc.), IP y usuario, cabecera `Retry-After` en respuestas `429`, limpieza de registros antiguos y soporte configurable de proxies confiables (`TRUSTED_PROXIES`).
  - Timeout por inactividad de sesión configurable vía `SESSION_TIMEOUT`.
  - Sistema de **logging estructurado** (`PhpAuth\Logging\FileLogger`, estilo PSR-3, sin conflictos con `ext-psr`), con archivos diarios, retención (`LOG_RETENTION_DAYS`), niveles configurables, formato `line`/`json`, sanitización CRLF y enmascarado automático de credenciales y tokens.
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
| `REMEMBER_ME_TTL` | `2592000` | Duración en segundos de la cookie "Recordarme" (30 días) |
| `TRUSTED_PROXIES` | vacío | Lista separada por comas de proxies confiables para `X-Forwarded-For` |
| `PASSWORD_MIN_LENGTH` / `PASSWORD_MAX_LENGTH` | `8` / `128` | Longitud mínima y máxima de contraseña |
| `PASSWORD_REQUIRE_UPPER` / `LOWER` / `DIGIT` / `SYMBOL` | `false` | Reglas opcionales de complejidad |
| `LOG_ENABLED` | `true` | Activa/desactiva logging (`false`, `0`, `off`, `no` usan `NullLogger`) |
| `LOG_PATH` | `logs` | Directorio de salida |
| `LOG_CHANNEL` | `phpauth` | Prefijo del archivo y nombre del canal |
| `LOG_LEVEL` | `info` | Nivel mínimo (`debug` .. `emergency`) |
| `LOG_FORMAT` | `line` | Formato (`line` o `json` / NDJSON) |
| `LOG_RETENTION_DAYS` | `30` (`0` en constructor) | Días de retención para `FileLogger::pruneOldLogs()` |

## Verificación y Calidad de Código

```bash
composer test          # Ejecuta las 161 pruebas unitarias (509 assertions)
composer phpstan       # Análisis estático nivel 6 en src/ y tests/ (PHPStan ^2.1)
composer psalm         # Análisis estático nivel 8 en src/ (Psalm ^6.15)
composer phpcs-detail  # Verificación de estilo PSR-12 en src/
composer phpcs-fixer   # Auto-corrección PSR-12 en src/
```

## Nota sobre `ext-psr`

El sistema usa `PhpAuth\Logging\*` (sin implementar `Psr\Log\LoggerInterface` directamente en `src/`) para evitar conflictos en entornos donde `ext-psr 1.2.0` está cargado (sobrescribe `Psr\Log\LoggerInterface` con PSR-3 v1.0 frente a `psr/log ^3.0` traído por `juanvladimir13/postgres-database v0.2.0`).
