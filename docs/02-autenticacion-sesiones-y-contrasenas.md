# 2. Autenticación, Sesiones y Contraseñas

[← Volver al índice](README.md)

## Fachada principal: `AuthRbac`

`PhpAuth\AuthRbac` es un singleton con protección contra clonación y deserialización (`__wakeup()` / `__unserialize()`).

```php
use PhpAuth\AuthRbac;

$manager = AuthRbac::getInstance();

$auth          = $manager->auth();         // PhpAuth\Controllers\Auth
$guard         = $manager->guard();        // PhpAuth\Controllers\Guard
$rateLimiter   = $manager->rateLimiter();  // PhpAuth\Controllers\RateLimiter
$userSessions  = $manager->userSessions(); // PhpAuth\Models\UserSession
$rememberMe    = $manager->rememberMe();   // PhpAuth\Controllers\RememberMe
$rbac          = $manager->rbac();         // PhpAuth\Rbac\AuthManager
$logger        = $manager->logger();       // PhpAuth\Logging\LoggerInterface
```

Atajos CSRF:

```php
$token = AuthRbac::csrfToken();
$isValid = AuthRbac::csrfVerify($_POST['csrf_token'] ?? null);
```

## Registro de usuarios

```php
$roleModel = $manager->rbac()->getRoleModel();
$clienteRole = $roleModel->findByName('cliente');

if ($clienteRole !== null) {
    $ok = $manager->auth()->register(
        username: 'maria',
        email: 'maria@example.com',
        password: 'Str0ng!Pass2026',
        roleId: (int)$clienteRole['id']
    );
}
```

`register()` valida:
- `username` no vacío y `<= 50` caracteres.
- `email` válido y `<= 255` caracteres.
- `roleId > 0`.
- Política de contraseñas (`PasswordPolicy::validate()`).
- Hashea con `PASSWORD_ARGON2ID`.

## Inicio y cierre de sesión

```php
// Login estándar o con "Recordarme"
$ok = $manager->auth()->login($username, $password, remember: true);

// Logout de la sesión actual (revoca en BD y limpia cookie Remember Me)
$manager->auth()->logout();

// Revoca todas las sesiones y tokens Remember Me de un usuario
$manager->auth()->logoutAllDevices($userId);
```

Detalles de seguridad en `login()`:
- Rechaza contraseñas mayores a `1024` bytes antes de ejecutar Argon2id (mitigación de CPU DoS, `reason => 'password_too_long'`).
- Usa un hash dummy Argon2id cuando el usuario no existe para mitigar ataques de tiempo.
- Verifica `activo` con `User::isActiveValue()`.
- Si `User::passwordNeedsRehash($storedHash)` es `true`, actualiza el hash automáticamente y registra `auth.password.rehashed`.
- Regenera el `session_id`, inicializa `$_SESSION['session_created_at']` y `$_SESSION['last_regeneration']`, y reinicia el pool CSRF (`Csrf::reset()`).
- Actualiza `last_access_at`.
- Registra la sesión en `phpauth.user_sessions` (almacenando únicamente SHA-256 del `session_id`).
- Si `$remember === true`, emite cookie `phpauth_remember`.

## Actualización de perfil vs administración

- **Perfil propio** (`updateUser`): solo admite `username`, `email` y `celular`. Respeta la bandera `editable`.
  ```php
  $manager->auth()->updateUser($userId, [
      'email' => 'nuevo@example.com',
      'celular' => '70001234',
  ]);
  ```
- **Administración** (`adminUpdateUser`): además permite `activo`, `editable` y `role_id`, y **no** queda bloqueado por `editable = false` (consistente con `setUserActive()`). Si `activo` pasa a `false`, revoca todas las sesiones y tokens Remember Me del usuario.
  ```php
  $manager->auth()->adminUpdateUser($targetUserId, [
      'role_id' => $newRoleId,
      'activo' => true,
  ]);
  ```
- **Activación / desactivación directa**:
  ```php
  $manager->auth()->setUserActive($targetUserId, false); // Revoca sesiones y tokens
  ```

## Cambio de contraseña

```php
$ok = $manager->auth()->updatePassword($userId, $oldPassword, $newPassword);
```

`updatePassword()`:
1. Valida `$newPassword` contra `PasswordPolicy`.
2. Rechaza si `$newPassword === $oldPassword` (`reason => 'same_password'`).
3. Obtiene el hash con `User::findByIdWithPassword($userId)`.
4. Rechaza si el usuario está inactivo (`activo = false`, `reason => 'user_inactive'`).
5. Verifica `$oldPassword` con `password_verify()`.
6. Guarda el nuevo hash Argon2id.
7. Si el usuario es la sesión activa: regenera el `session_id`, actualiza `$_SESSION['last_regeneration']`, rota la sesión en BD con `rotateTokenHash()` (con fallback a `create()` si no existía fila previa) y revoca **todas las demás** sesiones activas.
8. Elimina los tokens Remember Me del usuario (solo borra la cookie del navegador actual si coincide con `$_SESSION['user_id']`).

> `refreshSessionUser(int $userId)` recarga `$_SESSION['username']` y `$_SESSION['role']` desde BD y **elimina `password_hash`** del arreglo devuelto.

## Política de contraseñas (`PasswordPolicy`)

```php
use PhpAuth\Controllers\PasswordPolicy;

$policy = new PasswordPolicy(
    minLength: 12,
    maxLength: 128,
    requireUppercase: true,
    requireLowercase: true,
    requireDigit: true,
    requireSymbol: true,
    rejectCommonPasswords: true,
);

$errors   = $policy->validate('abc');             // array<int, string>
$valid    = $policy->isValid('Str0ng!Pass2026');  // bool
$isCommon = PasswordPolicy::isCommonPassword('password123'); // true

// O cargada desde variables de entorno / .env (defaults estrictos):
$envPolicy = PasswordPolicy::fromEnvironment();
$manager->auth()->setPasswordPolicy($envPolicy);
```

## Sesiones activas (`UserSession`)

```php
$sessions = $manager->userSessions();

$active = $sessions->listActiveForUser($userId);
$sessions->revoke($tokenHash);
$sessions->revokeOtherSessions($userId, $currentTokenHash);
$sessions->revokeAllForUser($userId);
$sessions->rotateTokenHash($oldHash, $newHash);
$sessions->purgeExpired(2592000); // 30 días
```

## Remember Me (`RememberMe`)

Tokens persistentes con formato `selector:validator` (ambos hexadecimales generados con `random_bytes()`). En BD solo se almacena `selector` y `hash('sha256', $validator)`.

- `issue(int $userId): ?string` — crea token y establece cookie `httponly`, `samesite=Lax`, `secure` vía `SecurityHeaders::isHttps()`.
- `consume(?string $cookieValue = null): ?array` — valida con `hash_equals()`, rota el token (un solo uso) y retorna el usuario activo o `null`. Si el `selector` existe pero el `validator` no coincide, **revoca todos los tokens del usuario** (`deleteAllForUser()`) y registra un log nivel `alert` (`remember_me.token_theft_suspected`).
- `forget(?string $cookieValue = null): void` — elimina el selector y limpia cookie/`$_COOKIE`.
- `forgetAllForUser(int $userId, bool $clearCurrentCookie = false): int` — elimina todos los tokens del usuario; solo limpia la cookie del navegador actual si `$clearCurrentCookie === true` o si el usuario afectado es `$_SESSION['user_id']`.
- `purgeExpired(): int` — elimina tokens vencidos.
