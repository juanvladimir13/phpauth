# Manual de Documentación — `juanvladimir13/phpauth`

Manual completo de integración, configuración y operación para **PHPAuth** (PHP >= 8.4 + PostgreSQL + `juanvladimir13/postgres-database ^0.2.0`, sin frameworks).

## Índice

1. **[Instalación y Configuración](01-instalacion-y-configuracion.md)**  
   Requisitos, Composer, esquema PostgreSQL, migraciones versionadas, variables `.env` y configuración de sesiones (`auth/session.php`).
2. **[Autenticación, Sesiones y Contraseñas](02-autenticacion-sesiones-y-contrasenas.md)**  
   Fachada `AuthRbac`, `Auth`, `PasswordPolicy`, re-hash automático, `UserSession` y tokens persistentes `RememberMe`.
3. **[Autorización y RBAC Extendido](03-autorizacion-rbac.md)**  
   Modelo de datos, CRUD de `User`/`Role`/`Permission`, múltiples roles (`user_roles`), permisos directos (`user_permissions`) y seeder YAML (`AuthManager`).
4. **[Guard, CSRF y Rate Limiting](04-guard-csrf-rate-limiting.md)**  
   Middleware bloqueante y helpers booleanos, pool CSRF multi-pestaña, rate limiting por acción, `Retry-After` y proxies confiables.
5. **[Logging y Operación](05-logging-y-operacion.md)**  
   `FileLogger`, redacción de secretos, retención de logs, catálogo de eventos, nota sobre `ext-psr` y scripts CLI / cron.
6. **[Endpoints Públicos y Pruebas](06-endpoints-y-pruebas.md)**  
   Referencia HTML/JSON de `public/`, pruebas unitarias e integración contra PostgreSQL, análisis estático y resolución de problemas.
7. **[Seguridad OWASP, Cabeceras HTTP y Despliegue](07-seguridad-owasp-y-headers.md)**  
   `SecurityHeaders`, matriz de cumplimiento OWASP Top 10:2021, configuración de proxy inverso (Nginx) y checklist de producción.

## Flujo de arquitectura

```mermaid
flowchart LR
    Client["Cliente (HTML / JSON)"] --> Session["auth/session.php"]
    Session --> Headers["SecurityHeaders::apply()"]
    Session --> Remember["RememberMe::consume()"]
    Session --> Route["public/*.php"]
    Route --> Csrf["Csrf::verifyToken()"]
    Route --> Rate["RateLimiter (IP + user + action)"]
    Route --> Guard["Guard (requireLogin / requireCan)"]
    Route --> Auth["Auth (Argon2id + PasswordPolicy)"]
    Auth --> DB[("PostgreSQL (phpauth.*)")]
    Guard --> DB
    Rate --> DB
    Remember --> DB
    Auth --> Log["FileLogger (logs/*.log)"]
```

## Requisitos mínimos

- **PHP >= 8.4**
- Extensiones PHP: `ext-mbstring`, `ext-pgsql`, `ext-yaml`
- **PostgreSQL**
- Dependencia: `juanvladimir13/postgres-database ^0.2.0`

## Inicio rápido

```bash
cp .env.example .env
psql -U postgres -d auth_db -f auth/schema.sql
php scripts/rbac_yaml_demo.php
composer start
```

Luego abre `http://localhost:8013/login.php` o `http://localhost:8013/register.php`.
