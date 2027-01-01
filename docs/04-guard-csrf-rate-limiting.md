# 4. Guard, CSRF y Rate Limiting

[← Volver al índice](README.md)

## Guard (`PhpAuth\Controllers\Guard`)

`Guard` verifica autenticación y permisos **directamente contra PostgreSQL** y soporta tanto vistas HTML (redirect) como APIs JSON (`Accept: application/json`).

### Middleware bloqueante

```php
$guard = $manager->guard();

$guard->requireLogin('/login.php');
$guard->requireRole('admin', '/forbidden.php', '/login.php');
$guard->requireAnyRole(['admin', 'editor'], '/forbidden.php', '/login.php');
$guard->requireCan('manage_users', '/forbidden.php', '/login.php');
$guard->requireAnyPermission(['edit_post', 'publish_post'], '/forbidden.php', '/login.php');
$guard->requireAllPermissions(['view_reports', 'export_data'], '/forbidden.php', '/login.php');
```

- Si el usuario no está autenticado o está inactivo: responde `401` (JSON) o redirige a `$loginRedirectUrl` (default `/login.php`).
- Si no cumple el rol/permiso: responde `403` (JSON) o redirige a `$redirectUrl`.
- Protege contra *open redirect* (rechaza `//evil.com`, URLs externas, `..` y saltos de línea).

### Helpers booleanos no bloqueantes (para vistas)

```php
if ($guard->check()) {
    // Usuario autenticado y activo en BD
}

if ($guard->hasRole('admin')) { ... }
if ($guard->hasAnyRole(['admin', 'editor'])) { ... }
if ($guard->can('manage_users')) { ... }
if ($guard->canAny(['edit_post', 'delete_post'])) { ... }
if ($guard->canAll(['view_reports', 'export_data'])) { ... }
```

### Refresco de datos de sesión

```php
// Sincroniza $_SESSION['username'] y $_SESSION['role'] desde BD
$guard->refreshSession();
```

### `$responseHandler` inyectable (útil para tests o frameworks)

```php
use PhpAuth\Controllers\Guard;

$guard = new Guard(
    responseHandler: function (int $status, ?string $redirect, ?string $jsonBody): void {
        // Manejar respuesta personalizada sin llamar exit()
    }
);
```

## CSRF multi-pestaña (`PhpAuth\Controllers\Csrf`)

`Csrf` mantiene un pool acotado de tokens en `$_SESSION['csrf_tokens']`:

- `MAX_TOKENS = 10` (política FIFO: se descarta el más antiguo al superar el límite).
- `DEFAULT_TTL = 7200` (2 horas).
- Validación en tiempo constante con `hash_equals()`.
- Migración automática desde `$_SESSION['csrf_token']` únicamente cuando `csrf_tokens` aún no existe en sesión.
- Registro de IP del cliente en logs usando `RateLimiter::resolveClientIp()`.

```php
use PhpAuth\AuthRbac;
use PhpAuth\Controllers\Csrf;

// En formularios HTML (reutiliza el último token vigente por defecto)
$token = AuthRbac::csrfToken();

// Generar un token nuevo independiente para una pestaña/formulario distinto
$tabToken = Csrf::generateToken(reuseLast: false);

// Verificar (un solo uso por defecto)
if (!AuthRbac::csrfVerify($_POST['csrf_token'] ?? null)) {
    http_response_code(403);
    exit('Token CSRF inválido');
}

// Verificar sin consumir el token
$ok = Csrf::verifyToken($token, $manager->logger(), singleUse: false);

// Limpiar todos los tokens CSRF de la sesión
Csrf::reset();
```

## Rate Limiting (`PhpAuth\Controllers\RateLimiter`)

Controla intentos fallidos por **acción**, **IP** y **usuario** usando `phpauth.login_attempts` (por defecto: `5` intentos / `900` segundos de bloqueo).

```php
use PhpAuth\Controllers\RateLimiter;

$limiter = $manager->rateLimiter(maxAttempts: 5, lockoutTime: 900);
$ip = RateLimiter::resolveClientIp(); // Respeta TRUSTED_PROXIES

// Login
if ($limiter->isLockedOut($ip) || $limiter->isUserLockedOut($username)) {
    $retryAfter = max(
        $limiter->remainingLockoutSeconds($ip),
        $limiter->remainingUserLockoutSeconds($username)
    );
    header('Retry-After: ' . $retryAfter);
    http_response_code(429);
    exit;
}

$limiter->recordAttempt($username, $ip, $success, action: 'login');

// Registro (acción separada: no contamina bloqueos de login)
if ($limiter->isLockedOut($ip, 'register')) {
    $retryAfter = $limiter->remainingLockoutSeconds($ip, 'register');
    header('Retry-After: ' . $retryAfter);
    http_response_code(429);
    exit;
}

$limiter->recordAttempt($username, $ip, false, action: 'register');

// Cambio de contraseña (usado en public/profile.php)
$rateKey = 'user:' . $userId;
if ($limiter->isLockedOut($ip, 'change_password')
    || $limiter->isUserLockedOut($rateKey, 'change_password')
) {
    $retryAfter = max(
        $limiter->remainingLockoutSeconds($ip, 'change_password'),
        $limiter->remainingUserLockoutSeconds($rateKey, 'change_password')
    );
    header('Retry-After: ' . $retryAfter);
    http_response_code(429);
    exit;
}

// Limpieza manual de intentos antiguos (default: 30 días)
$deleted = $limiter->purgeOldAttempts(30 * 86400);
```

### Proxies confiables (`TRUSTED_PROXIES`)

`RateLimiter::resolveClientIp()` solo confía en `HTTP_X_FORWARDED_FOR` cuando `$_SERVER['REMOTE_ADDR']` coincide exactamente con una IP declarada en `TRUSTED_PROXIES`. Recorre `X-Forwarded-For` de **derecha a izquierda** y devuelve la primera IP válida que no esté en `TRUSTED_PROXIES`, evitando spoofing de la IP más a la izquierda:

```dotenv
TRUSTED_PROXIES=127.0.0.1,10.0.0.1
```
