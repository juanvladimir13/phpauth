# PHP Authentication & Authorization System

Un sistema completo de control de acceso seguro para PHP vanilla (sin frameworks) con PostgreSQL (`ext-pgsql`).

## Requisitos
- **PHP >= 8.4**
- Extensiones: `ext-mbstring`, `ext-pgsql`, `ext-yaml`
- PostgreSQL

## Funcionalidades
- **Autenticación**: Registro, Login, Logout y actualización de perfil/contraseñas de forma segura.
- **Autorización (RBAC + Permisos)**: Middleware reusable para proteger rutas por rol o permisos granulares (verificados contra PostgreSQL).
- **Seguridad Integrada**:
  - `password_hash` con **ARGON2ID**.
  - Prevención de **SQL Injection** mediante consultas parametrizadas de `ext-pgsql` (`pg_query_params`).
  - Prevención de **Session Fixation** (`session_regenerate_id`).
  - Mitigación de **XSS y CSRF** con sesiones `httponly` y `samesite=Lax`.
  - Protección activa contra **CSRF** mediante validación de tokens únicos de un solo uso con `hash_equals`.
  - Prevención de ataques de **fuerza bruta** (Rate Limiting por IP y por usuario).
  - Timeout por inactividad de sesión configurable vía `SESSION_TIMEOUT`.
  - Sistema de **logging estructurado** (`PhpAuth\Logging\FileLogger`, estilo PSR-3, sin conflictos con `ext-psr`), con archivos diarios, niveles configurables, formato `line`/`json`, sanitización CRLF y enmascarado automático de credenciales y tokens.

## Casos de Uso Soportados
- Paneles de administración o portales en HTML directo (Views tradicionales).
- Funcionalidades API que devuelven JSON si se detecta la cabecera `Accept: application/json` en los endpoints (`/login.php`, `/register.php`, `/logout.php`, `/dashboard.php`).

## Instalación

1. **Base de Datos**
   - Asegúrate de tener PostgreSQL ejecutándose.
   - Crea tu base de datos (por ejemplo, `auth_db`).
   - Ejecuta el script SQL para inicializar el esquema (es idempotente):
     ```bash
     psql -U postgres -d auth_db -f auth/schema.sql
     ```

2. **Variables de Entorno**
   - Copia `.env.example` a `.env`:
     ```bash
     cp .env.example .env
     ```
   - Edita el archivo `.env` configurando los datos de tu conexión PostgreSQL, `SESSION_TIMEOUT` y las opciones de logging (`LOG_ENABLED`, `LOG_PATH`, `LOG_CHANNEL`, `LOG_LEVEL`, `LOG_FORMAT`).

3. **Datos Iniciales (Seeder RBAC)**
   - Ejecuta el seeder YAML para crear permisos, roles (incluido `cliente` sin privilegios) y usuarios de ejemplo:
     ```bash
     php scripts/rbac_yaml_demo.php
     ```
   - *(Opcional)* También puedes ejecutar el demo programático:
     ```bash
     php scripts/rbac_demo.php
     ```

4. **Ejecución Local (Servidor de Desarrollo)**
   ```bash
   composer start
   # o bien:
   php -S localhost:8013 -t public/
   ```

## Configuración de Logging

El sistema escribe archivos diarios en `{LOG_PATH}/{LOG_CHANNEL}-{YYYY-MM-DD}.log` y enmascara automáticamente claves sensibles (`password`, `password_hash`, `csrf_token`, `token`, `secret`, etc.) con `[REDACTED]`.

| Variable | Por defecto | Descripción |
|---|---|---|
| `LOG_ENABLED` | `true` | Activa o desactiva el logging (`false`, `0`, `off`, `no` usan `NullLogger`) |
| `LOG_PATH` | `logs` | Directorio de salida (relativo a la raíz del proyecto o absoluto) |
| `LOG_CHANNEL` | `phpauth` | Prefijo del archivo y nombre del canal |
| `LOG_LEVEL` | `info` | Nivel mínimo (`debug`, `info`, `notice`, `warning`, `error`, `critical`, `alert`, `emergency`) |
| `LOG_FORMAT` | `line` | Formato de escritura (`line` o `json` / NDJSON) |

Eventos registrados por componente:
- `auth.*` (`auth.login.success`, `auth.login.failed`, `auth.logout`, `auth.register.*`, `auth.user.*`, `auth.password.*`)
- `guard.*` (`guard.access_denied`, `guard.open_redirect_blocked`)
- `csrf.*` (`csrf.verification_failed`, `csrf.verified`)
- `rate_limit.*` (`rate_limit.ip_locked`, `rate_limit.user_locked`, `rate_limit.attempt_recorded`, `rate_limit.attempt_record_failed`)
- `rbac.*` (`rbac.seed.started`, `rbac.seed.completed`, `rbac.seed.error`, permisos, roles y usuarios)
- `session.*` (`session.expired`, `session.regenerated`)
- `register.missing_default_role` (`critical`)

También puedes inyectar un logger personalizado que implemente `PhpAuth\Logging\LoggerInterface`:
```php
$manager = AuthRbac::getInstance();
$manager->setLogger($customLogger);
```

## Pruebas de Uso
1. Entra a `http://localhost:8013/register.php` y regístrate. El sistema asigna dinámicamente el rol `cliente` (sin el permiso `view_dashboard`).
2. Al ingresar e intentar navegar a `http://localhost:8013/dashboard.php`, el sistema **denegará** el acceso.
3. Puedes ascender a tu usuario en PostgreSQL asignándole el rol `admin` (o cualquier rol con `view_dashboard`).
4. Vuelve a iniciar sesión; ahora el Dashboard cargará sin problema.

En cualquier archivo (ya sea vista o endpoint API), solo requieres el autoload de Composer, `session.php`, y hacer uso de `AuthRbac`:
```php
require_once __DIR__ . '/../vendor/autoload.php';
require_once __DIR__ . '/../auth/session.php';

use PhpAuth\AuthRbac;

$manager = AuthRbac::getInstance();

// Protege que el usuario esté logueado obligatoriamente y activo en BD
$manager->guard()->requireLogin('/login.php');

// (Opcional) Protege por rol (verificado en BD)
$manager->guard()->requireRole('admin', '/login.php');

// (Opcional) Protege por permiso granular (verificado en BD)
$manager->guard()->requireCan('manage_users', '/login.php');

// (Opcional) Registra eventos en el logger configurado
$manager->logger()->info('accion.personalizada', ['user_id' => $_SESSION['user_id'] ?? null]);
```

## Verificación y Calidad de Código

```bash
composer test          # Ejecuta las 137 pruebas unitarias (PHPUnit ^11.5)
composer phpstan       # Análisis estático nivel 6 en src/ y tests/ (PHPStan ^2.1)
composer psalm         # Análisis estático nivel 8 en src/ (Psalm ^6.15)
composer phpcs-detail  # Verificación de estilo PSR-12 en src/
composer phpcs-fixer   # Auto-corrección PSR-12 en src/
```
