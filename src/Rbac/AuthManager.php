<?php

namespace PhpAuth\Rbac;

use PhpAuth\Models\Role;
use PhpAuth\Models\Permission;
use PhpAuth\Models\User;

class AuthManager
{
    private Role $roleModel;
    private Permission $permModel;
    private User $userModel;

    public function __construct(?Role $roleModel = null, ?Permission $permModel = null, ?User $userModel = null)
    {
        $this->roleModel = $roleModel ?? new Role();
        $this->permModel = $permModel ?? new Permission();
        $this->userModel = $userModel ?? new User();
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

    public function seed(?string $yamlFilePath = null, bool $verbose = false): void
    {
        $yamlFilePath = $yamlFilePath ?? dirname(__DIR__, 2) . '/auth/rbac.yml';

        if (!file_exists($yamlFilePath)) {
            throw new \InvalidArgumentException("El archivo YAML no existe: {$yamlFilePath}");
        }

        if (!function_exists('yaml_parse_file')) {
            throw new \RuntimeException("La extensión 'yaml' de PHP no está instalada.");
        }

        $config = yaml_parse_file($yamlFilePath);
        if ($config === false || !is_array($config)) {
            throw new \RuntimeException("No se pudo parsear el archivo YAML o el formato es incorrecto.");
        }

        /** @var array<int, mixed> $permissions */
        $permissions = is_array($config['permissions'] ?? null) ? $config['permissions'] : [];
        /** @var array<string, mixed> $roles */
        $roles = is_array($config['roles'] ?? null) ? $config['roles'] : [];
        /** @var array<int, mixed> $users */
        $users = is_array($config['users'] ?? null) ? $config['users'] : [];

        $permIds = $this->seedPermissions($permissions, $verbose);
        $roleIds = $this->seedRolesAndAssignPermissions($roles, $permIds, $verbose);
        $this->seedUsers($users, $roleIds, $verbose);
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
                $this->log("  [SKIP] Permiso '{$name}' ya existe (id={$existing['id']})\n", $verbose);
            } else {
                $id = $this->permModel->create($name);
                if ($id === 0) {
                    throw new \RuntimeException("No se pudo crear el permiso '{$name}'.");
                }
                $permIds[$name] = $id;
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
    private function seedRolesAndAssignPermissions(array $rolesConfig, array $permIds, bool $verbose): array
    {
        $this->log("--- 2. Creando roles ---\n", $verbose);
        $roleIds = [];
        foreach (array_keys($rolesConfig) as $roleName) {
            $existing = $this->roleModel->findByName($roleName);
            if ($existing) {
                $roleIds[$roleName] = (int)$existing['id'];
                $this->log("  [SKIP] Rol '{$roleName}' ya existe (id={$existing['id']})\n", $verbose);
            } else {
                $id = $this->roleModel->create($roleName);
                if ($id === 0) {
                    throw new \RuntimeException("No se pudo crear el rol '{$roleName}'.");
                }
                $roleIds[$roleName] = $id;
                $this->log("  [CREADO] Rol '{$roleName}' (id={$id})\n", $verbose);
            }
        }
        $this->log("\n", $verbose);

        $this->log("--- 3. Asignando permisos a roles ---\n", $verbose);
        foreach ($rolesConfig as $roleName => $perms) {
            $roleId = $roleIds[$roleName];
            $permList = is_array($perms) ? $perms : [];

            $currentPerms = $this->roleModel->getPermissions($roleId);
            $currentPermNames = array_column($currentPerms, 'name');

            foreach ($permList as $permName) {
                if (!is_string($permName) || !isset($permIds[$permName])) {
                    $label = is_string($permName) ? $permName : '';
                    $this->log("  [WARN] Permiso '{$label}' no encontrado, se omite\n", $verbose);
                    continue;
                }

                if (in_array($permName, $currentPermNames, true)) {
                    $this->log("  [SKIP] Rol '{$roleName}' ya tiene permiso '{$permName}'\n", $verbose);
                } else {
                    $assigned = $this->roleModel->assignPermission($roleId, $permIds[$permName]);
                    if ($assigned) {
                        $this->log("  [ASIGNADO] Rol '{$roleName}' → permiso '{$permName}'\n", $verbose);
                    } else {
                        $this->log("  [ERROR] No se pudo asignar '{$permName}' al rol '{$roleName}'\n", $verbose);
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
                $this->log("  [ERROR] Configuración de usuario inválida, se omite\n", $verbose);
                continue;
            }

            if (isset($roleIds[$roleName])) {
                $roleId = $roleIds[$roleName];
            } else {
                $existingRole = $this->roleModel->findByName($roleName);
                if (!$existingRole) {
                    $this->log("  [ERROR] Rol '{$roleName}' no existe para el usuario '{$username}'\n", $verbose);
                    continue;
                }
                $roleId = (int)$existingRole['id'];
            }

            $existingUser = $this->userModel->findByUsername($username);
            if ($existingUser) {
                $this->log("  [SKIP] Usuario '{$username}' ya existe (id={$existingUser['id']})\n", $verbose);
                continue;
            }

            $existingEmail = $this->userModel->findByEmail($email);
            if ($existingEmail) {
                $this->log("  [SKIP] Email '{$email}' ya existe (id={$existingEmail['id']})\n", $verbose);
                continue;
            }

            $hash = User::passwordToHash($password);
            $userId = $this->userModel->createUser($username, $email, $hash, $roleId);

            if ($userId !== 0) {
                $this->log("  [CREADO] Usuario '{$username}' → rol '{$roleName}' (id={$userId})\n", $verbose);
            } else {
                $this->log("  [ERROR] No se pudo crear el usuario '{$username}'\n", $verbose);
            }
        }
        $this->log("\n", $verbose);
    }

    private function log(string $message, bool $verbose): void
    {
        if ($verbose) {
            echo $message;
        }
    }
}
