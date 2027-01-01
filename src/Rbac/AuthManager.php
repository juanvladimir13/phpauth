<?php

namespace PhpAuth\Rbac;

use PhpAuth\Controllers\PasswordPolicy;
use PhpAuth\Logging\LoggerInterface;
use PhpAuth\Logging\NullLogger;
use PhpAuth\Models\Role;
use PhpAuth\Models\Permission;
use PhpAuth\Models\User;

class AuthManager
{
    private Role $roleModel;
    private Permission $permModel;
    private User $userModel;
    private LoggerInterface $logger;

    public function __construct(
        ?Role $roleModel = null,
        ?Permission $permModel = null,
        ?User $userModel = null,
        ?LoggerInterface $logger = null
    ) {
        $this->roleModel = $roleModel ?? new Role();
        $this->permModel = $permModel ?? new Permission();
        $this->userModel = $userModel ?? new User();
        $this->logger = $logger ?? new NullLogger();
    }

    public function setLogger(LoggerInterface $logger): void
    {
        $this->logger = $logger;
    }

    public function getRoleModel(): Role
    {
        return $this->roleModel;
    }

    public function getPermModel(): Permission
    {
        return $this->permModel;
    }

    public function getUserModel(): User
    {
        return $this->userModel;
    }

    public function seed(?string $yamlFilePath = null, bool $verbose = false, bool $sync = false): void
    {
        $yamlFilePath = $yamlFilePath ?? dirname(__DIR__, 2) . '/auth/rbac.yml';
        $this->logger->info('rbac.seed.started', ['file' => $yamlFilePath, 'sync' => $sync]);

        if (!file_exists($yamlFilePath)) {
            $message = "El archivo YAML no existe: {$yamlFilePath}";
            $this->logger->error('rbac.seed.error', ['file' => $yamlFilePath, 'message' => $message]);
            throw new \InvalidArgumentException($message);
        }

        $config = self::parseYamlSafe($yamlFilePath, $this->logger);

        /** @var array<int, mixed> $permissions */
        $permissions = is_array($config['permissions'] ?? null) ? $config['permissions'] : [];
        /** @var array<string, mixed> $roles */
        $roles = is_array($config['roles'] ?? null) ? $config['roles'] : [];
        /** @var array<int, mixed> $users */
        $users = is_array($config['users'] ?? null) ? $config['users'] : [];

        $permIds = $this->seedPermissions($permissions, $verbose);
        $roleIds = $this->seedRolesAndAssignPermissions($roles, $permIds, $verbose, $sync);
        $this->seedUsers($users, $roleIds, $verbose);

        $this->logger->info('rbac.seed.completed', [
            'file' => $yamlFilePath,
            'sync' => $sync,
            'permissions_count' => count($permIds),
            'roles_count' => count($roleIds),
        ]);
    }

    /**
     * @param array<int, mixed> $permissions
     * @return array<string, int>
     */
    private function seedPermissions(array $permissions, bool $verbose): array
    {
        $this->log("--- 1. Creando permisos granulares ---\n", $verbose);
        $permIds = [];
        foreach ($permissions as $name) {
            if (!is_string($name) || $name === '') {
                continue;
            }
            $existing = $this->permModel->findByName($name);
            if ($existing) {
                $permIds[$name] = (int)$existing['id'];
                $this->logger->debug('rbac.permission.skipped', [
                    'permission' => $name,
                    'id' => (int)$existing['id'],
                ]);
                $this->log("  [SKIP] Permiso '{$name}' ya existe (id={$existing['id']})\n", $verbose);
            } else {
                $id = $this->permModel->create($name);
                if ($id === 0) {
                    $message = "No se pudo crear el permiso '{$name}'.";
                    $this->logger->error('rbac.seed.error', ['permission' => $name, 'message' => $message]);
                    throw new \RuntimeException($message);
                }
                $permIds[$name] = $id;
                $this->logger->info('rbac.permission.created', [
                    'permission' => $name,
                    'id' => $id,
                ]);
                $this->log("  [CREADO] Permiso '{$name}' (id={$id})\n", $verbose);
            }
        }
        $this->log("\n", $verbose);
        return $permIds;
    }

    /**
     * @param array<string, mixed> $rolesConfig
     * @param array<string, int> $permIds
     * @return array<string, int>
     */
    private function seedRolesAndAssignPermissions(
        array $rolesConfig,
        array $permIds,
        bool $verbose,
        bool $sync = false
    ): array {
        $this->log("--- 2. Creando roles ---\n", $verbose);
        $roleIds = [];
        foreach (array_keys($rolesConfig) as $roleName) {
            $existing = $this->roleModel->findByName($roleName);
            if ($existing) {
                $roleIds[$roleName] = (int)$existing['id'];
                $this->logger->debug('rbac.role.skipped', [
                    'role' => $roleName,
                    'id' => (int)$existing['id'],
                ]);
                $this->log("  [SKIP] Rol '{$roleName}' ya existe (id={$existing['id']})\n", $verbose);
            } else {
                $id = $this->roleModel->create($roleName);
                if ($id === 0) {
                    $message = "No se pudo crear el rol '{$roleName}'.";
                    $this->logger->error('rbac.seed.error', ['role' => $roleName, 'message' => $message]);
                    throw new \RuntimeException($message);
                }
                $roleIds[$roleName] = $id;
                $this->logger->info('rbac.role.created', [
                    'role' => $roleName,
                    'id' => $id,
                ]);
                $this->log("  [CREADO] Rol '{$roleName}' (id={$id})\n", $verbose);
            }
        }
        $this->log("\n", $verbose);

        $this->log("--- 3. Asignando permisos a roles ---\n", $verbose);
        foreach ($rolesConfig as $roleName => $perms) {
            $roleId = $roleIds[$roleName];
            $permList = is_array($perms) ? $perms : [];
            $desiredPermNames = [];

            $currentPerms = $this->roleModel->getPermissions($roleId);
            $currentPermNames = array_column($currentPerms, 'name');

            foreach ($permList as $permName) {
                if (!is_string($permName) || !isset($permIds[$permName])) {
                    $label = is_string($permName) ? $permName : '';
                    $this->logger->warning('rbac.role_permission.missing_permission', [
                        'role' => $roleName,
                        'permission' => $label,
                    ]);
                    $this->log("  [WARN] Permiso '{$label}' no encontrado, se omite\n", $verbose);
                    continue;
                }

                $desiredPermNames[] = $permName;

                if (in_array($permName, $currentPermNames, true)) {
                    $this->log("  [SKIP] Rol '{$roleName}' ya tiene permiso '{$permName}'\n", $verbose);
                } else {
                    $assigned = $this->roleModel->assignPermission($roleId, $permIds[$permName]);
                    if ($assigned) {
                        $this->logger->info('rbac.role_permission.assigned', [
                            'role' => $roleName,
                            'permission' => $permName,
                        ]);
                        $this->log("  [ASIGNADO] Rol '{$roleName}' → permiso '{$permName}'\n", $verbose);
                    } else {
                        $this->logger->error('rbac.role_permission.failed', [
                            'role' => $roleName,
                            'permission' => $permName,
                        ]);
                        $this->log("  [ERROR] No se pudo asignar '{$permName}' al rol '{$roleName}'\n", $verbose);
                    }
                }
            }

            if ($sync) {
                foreach ($currentPerms as $currentPerm) {
                    $currentName = $currentPerm['name'] ?? null;
                    $currentPermId = isset($currentPerm['id']) ? (int)$currentPerm['id'] : 0;
                    if (
                        !is_string($currentName)
                        || $currentPermId <= 0
                        || in_array($currentName, $desiredPermNames, true)
                    ) {
                        continue;
                    }

                    if ($this->roleModel->revokePermission($roleId, $currentPermId)) {
                        $this->logger->info('rbac.role_permission.revoked', [
                            'role' => $roleName,
                            'permission' => $currentName,
                        ]);
                        $this->log("  [REVOCADO] Rol '{$roleName}' ← permiso '{$currentName}'\n", $verbose);
                    } else {
                        $this->logger->error('rbac.role_permission.revoke_failed', [
                            'role' => $roleName,
                            'permission' => $currentName,
                        ]);
                        $this->log("  [ERROR] No se pudo revocar '{$currentName}' del rol '{$roleName}'\n", $verbose);
                    }
                }
            }
        }
        $this->log("\n", $verbose);

        return $roleIds;
    }

    /**
     * @param array<int, mixed> $usersConfig
     * @param array<string, int> $roleIds
     */
    private function seedUsers(array $usersConfig, array $roleIds, bool $verbose): void
    {
        $this->log("--- 4. Creando usuarios ---\n", $verbose);
        foreach ($usersConfig as $cfg) {
            if (!is_array($cfg)) {
                continue;
            }

            $username = $cfg['username'] ?? null;
            $email = $cfg['email'] ?? null;
            $password = $cfg['password'] ?? null;
            $roleName = $cfg['role'] ?? null;

            if (
                !is_string($username) || $username === ''
                || !is_string($email) || $email === ''
                || !is_string($password) || $password === ''
                || !is_string($roleName) || $roleName === ''
            ) {
                $this->logger->warning('rbac.user.invalid_config', ['username' => $username]);
                $this->log("  [ERROR] Configuración de usuario inválida, se omite\n", $verbose);
                continue;
            }

            if (isset($roleIds[$roleName])) {
                $roleId = $roleIds[$roleName];
            } else {
                $existingRole = $this->roleModel->findByName($roleName);
                if (!$existingRole) {
                    $this->logger->error('rbac.user.role_not_found', [
                        'username' => $username,
                        'role' => $roleName,
                    ]);
                    $this->log("  [ERROR] Rol '{$roleName}' no existe para el usuario '{$username}'\n", $verbose);
                    continue;
                }
                $roleId = (int)$existingRole['id'];
            }

            $existingUser = $this->userModel->findByUsername($username);
            if ($existingUser) {
                $existingUserId = (int)$existingUser['id'];
                $this->logger->debug('rbac.user.skipped', [
                    'username' => $username,
                    'reason' => 'username_exists',
                    'id' => $existingUserId,
                ]);
                $this->log("  [SKIP] Usuario '{$username}' ya existe (id={$existingUser['id']})\n", $verbose);
                $this->assignExtraRoles($existingUserId, $username, $roleName, $cfg, $roleIds);
                continue;
            }

            $existingEmail = $this->userModel->findByEmail($email);
            if ($existingEmail) {
                $this->logger->debug('rbac.user.skipped', [
                    'username' => $username,
                    'reason' => 'email_exists',
                    'id' => (int)$existingEmail['id'],
                ]);
                $this->log("  [SKIP] Email '{$email}' ya existe (id={$existingEmail['id']})\n", $verbose);
                continue;
            }

            $policyErrors = PasswordPolicy::fromEnvironment()->validate($password);
            if ($policyErrors !== []) {
                $this->logger->warning('rbac.user.weak_password', [
                    'username' => $username,
                    'role' => $roleName,
                    'errors' => $policyErrors,
                ]);
                $this->log(
                    "  [WARN] La contraseña del usuario '{$username}' no cumple la política de seguridad.\n",
                    $verbose
                );
            }

            $hash = User::passwordToHash($password);
            $userId = $this->userModel->createUser($username, $email, $hash, $roleId);

            if ($userId !== 0) {
                $this->logger->info('rbac.user.created', [
                    'user_id' => $userId,
                    'username' => $username,
                    'role' => $roleName,
                ]);
                $this->log("  [CREADO] Usuario '{$username}' → rol '{$roleName}' (id={$userId})\n", $verbose);
                $this->assignExtraRoles($userId, $username, $roleName, $cfg, $roleIds);
            } else {
                $this->logger->error('rbac.user.failed', [
                    'username' => $username,
                    'role' => $roleName,
                ]);
                $this->log("  [ERROR] No se pudo crear el usuario '{$username}'\n", $verbose);
            }
        }
        $this->log("\n", $verbose);
    }

    /**
     * @param array<mixed> $cfg
     * @param array<string, int> $roleIds
     */
    private function assignExtraRoles(
        int $userId,
        string $username,
        string $primaryRole,
        array $cfg,
        array $roleIds
    ): void {
        $extraRoles = is_array($cfg['roles'] ?? null) ? $cfg['roles'] : [];
        foreach ($extraRoles as $extraRoleName) {
            if (!is_string($extraRoleName) || $extraRoleName === '' || $extraRoleName === $primaryRole) {
                continue;
            }
            $extraRoleId = $roleIds[$extraRoleName] ?? null;
            if ($extraRoleId === null) {
                $foundRole = $this->roleModel->findByName($extraRoleName);
                $extraRoleId = $foundRole ? (int)$foundRole['id'] : null;
            }
            if ($extraRoleId !== null && $this->userModel->addRole($userId, $extraRoleId)) {
                $this->logger->info('rbac.user.extra_role_assigned', [
                    'user_id' => $userId,
                    'username' => $username,
                    'role' => $extraRoleName,
                ]);
            }
        }
    }

    /**
     * Parsea un archivo YAML bloqueando tags PHP inseguros (!php/object, !php/const)
     * y deshabilitando temporalmente yaml.decode_php.
     *
     * @return array<array-key, mixed>
     */
    public static function parseYamlSafe(string $yamlFilePath, ?LoggerInterface $logger = null): array
    {
        if (!function_exists('yaml_parse')) {
            $message = "La extensión 'yaml' de PHP no está instalada.";
            $logger?->error('rbac.seed.error', ['file' => $yamlFilePath, 'message' => $message]);
            throw new \RuntimeException($message);
        }

        $rawYaml = file_get_contents($yamlFilePath);
        if ($rawYaml === false) {
            $message = 'No se pudo leer el archivo YAML.';
            $logger?->error('rbac.seed.error', ['file' => $yamlFilePath, 'message' => $message]);
            throw new \RuntimeException($message);
        }

        if (preg_match('/!php\/object\b|!php\/const\b/i', $rawYaml) === 1) {
            $message = 'El archivo YAML contiene tags PHP no permitidos (!php/object o !php/const).';
            $logger?->alert('rbac.seed.unsafe_yaml_blocked', ['file' => $yamlFilePath]);
            throw new \RuntimeException($message);
        }

        $previousDecodePhp = ini_get('yaml.decode_php');
        if ($previousDecodePhp !== false && $previousDecodePhp !== '0') {
            @ini_set('yaml.decode_php', '0');
        }

        try {
            $config = yaml_parse($rawYaml);
        } finally {
            if ($previousDecodePhp !== false && $previousDecodePhp !== '0') {
                @ini_set('yaml.decode_php', $previousDecodePhp);
            }
        }

        if ($config === false || !is_array($config)) {
            $message = 'No se pudo parsear el archivo YAML o el formato es incorrecto.';
            $logger?->error('rbac.seed.error', ['file' => $yamlFilePath, 'message' => $message]);
            throw new \RuntimeException($message);
        }

        return $config;
    }

    private function log(string $message, bool $verbose): void
    {
        if ($verbose) {
            echo $message;
        }
    }
}
