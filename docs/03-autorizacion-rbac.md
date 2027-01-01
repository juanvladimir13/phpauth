# 3. Autorización y RBAC Extendido

[← Volver al índice](README.md)

## Modelo de datos

```text
phpauth.users.role_id ──► phpauth.roles ◄── phpauth.role_permissions ──► phpauth.permissions
        │                                                                        ▲
        ├──► phpauth.user_roles (roles adicionales)                              │
        └──► phpauth.user_permissions (permisos directos: granted = TRUE/FALSE) ─┘
```

### Regla de precedencia de `User::hasPermission()`

Siempre se exige `u.activo = TRUE`. El orden de evaluación es:

1. **Denegación directa (`user_permissions.granted = FALSE`)**: devuelve `false` (prevalece sobre cualquier rol).
2. **Permiso directo (`user_permissions.granted = TRUE`)**: devuelve `true`.
3. **Permiso por rol**: devuelve `true` si el permiso está asignado al rol principal (`users.role_id`) **o** a cualquiera de los roles adicionales (`user_roles`).

## CRUD de Roles (`PhpAuth\Models\Role`)

```php
$roleModel = $manager->rbac()->getRoleModel();

$roleId = $roleModel->create('moderator');
$role   = $roleModel->findByName('moderator');
$roles  = $roleModel->listRoles();
$roleModel->updateRole($roleId, 'community_mod');
$roleModel->assignPermission($roleId, $permId);
$perms = $roleModel->getPermissions($roleId);
$roleModel->revokePermission($roleId, $permId);
$roleModel->deleteRole($roleId);
```

## CRUD de Permisos (`PhpAuth\Models\Permission`)

```php
$permModel = $manager->rbac()->getPermModel();

$permId = $permModel->create('moderate_comments');
$perm   = $permModel->findByName('moderate_comments');
$perms  = $permModel->listPermissions();
$permModel->updatePermission($permId, 'manage_comments');
$permModel->deletePermission($permId);
```

## Gestión de Usuarios (`PhpAuth\Models\User`)

- `User::$HIDDEN_COLUMNS = ['password_hash']`: los métodos heredados `find()`, `findAll()`, `save()` omiten `password_hash`.
- `findByEmail()` y `listUsers()` también excluyen `password_hash`.
- `findByIdWithPassword(int $userId)` y `findByUsername(string $username)` incluyen `password_hash` para autenticación/cambio de contraseña.

```php
$userModel = $manager->rbac()->getUserModel();

$users = $userModel->listUsers(limit: 50, offset: 0);
$total = $userModel->countUsers();

// Rol principal y estado
$userModel->assignRole($userId, $roleId);
$userModel->setActive($userId, true);

// Roles adicionales
$userModel->addRole($userId, $extraRoleId);
$allRoles = $userModel->getRoles($userId); // principal + adicionales sin duplicados
$hasAdmin = $userModel->hasRole($userId, 'admin');
$userModel->removeRole($userId, $extraRoleId);

// Permisos directos
$userModel->grantPermission($userId, $permId);
$userModel->denyPermission($userId, $permId);
$direct = $userModel->getDirectPermissions($userId);
$userModel->revokeDirectPermission($userId, $permId);
```

## Seeder YAML (`PhpAuth\Rbac\AuthManager`)

Archivo por defecto: `auth/rbac.yml`.

```yaml
permissions:
  - view_dashboard
  - manage_users
  - manage_roles

roles:
  admin:
    - view_dashboard
    - manage_users
    - manage_roles
  editor:
    - view_dashboard
  cliente: []

users:
  - username: juan_admin
    email: juan_admin@example.com
    password: "Adm!n#2026$Secure"
    role: admin
    roles:        # opcional: roles adicionales
      - editor
```

Uso programático:

```php
// Solo agrega permisos, roles, asignaciones y usuarios faltantes
$manager->rbac()->seed(verbose: true);

// Modo sync: además revoca permisos eliminados del YAML en los roles declarados
$manager->rbac()->seed(yamlFilePath: __DIR__ . '/auth/rbac.yml', verbose: true, sync: true);
```

> El modo `sync: true` no elimina roles ni usuarios automáticamente para evitar pérdida accidental de datos. También asegura la asignación de `roles: [...]` adicionales en usuarios ya existentes.
>
> **Seguridad YAML (OWASP A08):** `AuthManager::seed()` delega el parseo a `AuthManager::parseYamlSafe(string $yamlFilePath, ?LoggerInterface $logger = null): array`, que rechaza archivos con tags `!php/object` o `!php/const` (`rbac.seed.unsafe_yaml_blocked`) y deshabilita temporalmente `yaml.decode_php` durante `yaml_parse()`. Además, `seed()` emite `rbac.user.weak_password` si algún usuario del seed no cumple `PasswordPolicy::fromEnvironment()`.

Uso por CLI:

```bash
php scripts/rbac_yaml_demo.php
php scripts/rbac_yaml_demo.php --sync
```
