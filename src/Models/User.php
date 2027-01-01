<?php

namespace PhpAuth\Models;

use PGDatabase\Models\Model;
use PGDatabase\Postgres;

class User extends Model
{
    protected string $TABLE_NAME = 'phpauth.users';
    protected int $id = 0;
    /** @var list<string> */
    protected array $HIDDEN_COLUMNS = ['password_hash'];

    #[\Override]
    public function setRequest(array $request): void
    {
        $this->setValues($request);
    }

    #[\Override]
    public function getData(): array
    {
        return $this->getValues();
    }

    public function findByIdWithPassword(int $userId): ?array
    {
        $rows = Postgres::fetchAllParams(
            "SELECT u.*, r.name as role_name
             FROM phpauth.users u
             LEFT JOIN phpauth.roles r ON u.role_id = r.id
             WHERE u.id = $1",
            [(string)$userId]
        );
        return $rows[0] ?? null;
    }

    public function findByUsername(string $username): ?array
    {
        $rows = Postgres::fetchAllParams(
            "SELECT u.*, r.name as role_name
             FROM phpauth.users u
             LEFT JOIN phpauth.roles r ON u.role_id = r.id
             WHERE u.username = $1",
            [$username]
        );
        return $rows[0] ?? null;
    }

    public function findByEmail(string $email): ?array
    {
        $rows = Postgres::fetchAllParams(
            "SELECT u.id, u.username, u.email, u.celular, u.activo, u.role_id,
                    r.name as role_name, u.phone_verified, u.editable,
                    u.created_at, u.updated_at, u.last_access_at
             FROM phpauth.users u
             LEFT JOIN phpauth.roles r ON u.role_id = r.id
             WHERE u.email = $1",
            [$email]
        );
        return $rows[0] ?? null;
    }

    public function hasPermission(int $userId, string $permission): bool
    {
        $rows = Postgres::fetchAllParams(
            "SELECT 1
             FROM phpauth.users u
             WHERE u.id = $1 AND u.activo = TRUE
             AND (
                 EXISTS (
                     SELECT 1
                     FROM phpauth.user_permissions up
                     JOIN phpauth.permissions p ON up.permission_id = p.id
                     WHERE up.user_id = u.id AND p.name = $2 AND up.granted = TRUE
                 )
                 OR (
                     NOT EXISTS (
                         SELECT 1
                         FROM phpauth.user_permissions up
                         JOIN phpauth.permissions p ON up.permission_id = p.id
                         WHERE up.user_id = u.id AND p.name = $2 AND up.granted = FALSE
                     )
                     AND EXISTS (
                         SELECT 1
                         FROM phpauth.role_permissions rp
                         JOIN phpauth.permissions p ON rp.permission_id = p.id
                         WHERE p.name = $2
                         AND (
                             rp.role_id = u.role_id
                             OR rp.role_id IN (
                                 SELECT ur.role_id FROM phpauth.user_roles ur WHERE ur.user_id = u.id
                             )
                         )
                     )
                 )
             )",
            [(string)$userId, $permission]
        );
        return !empty($rows);
    }

    public function hasRole(int $userId, string $role): bool
    {
        $rows = Postgres::fetchAllParams(
            "SELECT 1
             FROM phpauth.users u
             WHERE u.id = $1 AND u.activo = TRUE
             AND (
                 EXISTS (
                     SELECT 1 FROM phpauth.roles r WHERE r.id = u.role_id AND r.name = $2
                 )
                 OR EXISTS (
                     SELECT 1
                     FROM phpauth.user_roles ur
                     JOIN phpauth.roles r ON ur.role_id = r.id
                     WHERE ur.user_id = u.id AND r.name = $2
                 )
             )",
            [(string)$userId, $role]
        );
        return !empty($rows);
    }

    public function getRoles(int $userId): array
    {
        return Postgres::fetchAllParams(
            "SELECT DISTINCT r.id, r.name
             FROM phpauth.roles r
             LEFT JOIN phpauth.users u ON u.role_id = r.id AND u.id = $1
             LEFT JOIN phpauth.user_roles ur ON ur.role_id = r.id AND ur.user_id = $1
             WHERE u.id IS NOT NULL OR ur.user_id IS NOT NULL
             ORDER BY r.name",
            [(string)$userId]
        );
    }

    public function addRole(int $userId, int $roleId): bool
    {
        $rows = Postgres::fetchAllParams(
            "INSERT INTO phpauth.user_roles (user_id, role_id)
             VALUES ($1, $2)
             ON CONFLICT (user_id, role_id) DO NOTHING
             RETURNING id",
            [(string)$userId, (string)$roleId]
        );
        return !empty($rows);
    }

    public function removeRole(int $userId, int $roleId): bool
    {
        return Postgres::delete('phpauth.user_roles', [
            'user_id' => $userId,
            'role_id' => $roleId,
        ]);
    }

    public function grantPermission(int $userId, int $permissionId): bool
    {
        return $this->upsertDirectPermission($userId, $permissionId, true);
    }

    public function denyPermission(int $userId, int $permissionId): bool
    {
        return $this->upsertDirectPermission($userId, $permissionId, false);
    }

    public function revokeDirectPermission(int $userId, int $permissionId): bool
    {
        return Postgres::delete('phpauth.user_permissions', [
            'user_id' => $userId,
            'permission_id' => $permissionId,
        ]);
    }

    public function getDirectPermissions(int $userId): array
    {
        return Postgres::fetchAllParams(
            "SELECT p.id, p.name, up.granted
             FROM phpauth.user_permissions up
             JOIN phpauth.permissions p ON up.permission_id = p.id
             WHERE up.user_id = $1
             ORDER BY p.name",
            [(string)$userId]
        );
    }

    private function upsertDirectPermission(int $userId, int $permissionId, bool $granted): bool
    {
        $rows = Postgres::fetchAllParams(
            "INSERT INTO phpauth.user_permissions (user_id, permission_id, granted)
             VALUES ($1, $2, $3)
             ON CONFLICT (user_id, permission_id)
             DO UPDATE SET granted = EXCLUDED.granted
             RETURNING id",
            [(string)$userId, (string)$permissionId, $granted ? 'true' : 'false']
        );
        return !empty($rows);
    }

    public function assignRole(int $userId, ?int $roleId): bool
    {
        return Postgres::update($this->TABLE_NAME, ['role_id' => $roleId], ['id' => $userId]);
    }

    public function setActive(int $userId, bool $active): bool
    {
        return Postgres::update($this->TABLE_NAME, ['activo' => $active], ['id' => $userId]);
    }

    public function listUsers(int $limit = 50, int $offset = 0): array
    {
        $limit = max(1, min(500, $limit));
        $offset = max(0, $offset);

        return Postgres::fetchAllParams(
            "SELECT u.id, u.username, u.email, u.celular, u.activo, u.role_id,
                    r.name as role_name, u.phone_verified, u.editable,
                    u.created_at, u.updated_at, u.last_access_at
             FROM phpauth.users u
             LEFT JOIN phpauth.roles r ON u.role_id = r.id
             ORDER BY u.id ASC
             LIMIT $1 OFFSET $2",
            [(string)$limit, (string)$offset]
        );
    }

    public function countUsers(): int
    {
        $rows = Postgres::fetchAll("SELECT COUNT(*) as total FROM {$this->TABLE_NAME}");
        return (int)($rows[0]['total'] ?? 0);
    }

    public function isActive(int $userId): bool
    {
        $rows = Postgres::fetchAllParams(
            "SELECT 1 FROM {$this->TABLE_NAME} WHERE id = $1 AND activo = TRUE",
            [(string)$userId]
        );
        return !empty($rows);
    }

    public function createUser(string $username, string $email, string $passwordHash, int $roleId): int
    {
        return Postgres::insert($this->TABLE_NAME, [
            'username' => $username,
            'email' => $email,
            'password_hash' => $passwordHash,
            'role_id' => $roleId,
        ]);
    }

    public function updateUser(int $userId, array $data): bool
    {
        return Postgres::update($this->TABLE_NAME, $data, ['id' => $userId]);
    }

    public function updatePassword(int $userId, string $passwordHash): bool
    {
        return Postgres::update($this->TABLE_NAME, ['password_hash' => $passwordHash], ['id' => $userId]);
    }

    public function updateLastAccess(int $userId): bool
    {
        return Postgres::update(
            $this->TABLE_NAME,
            ['last_access_at' => gmdate('Y-m-d H:i:sP')],
            ['id' => $userId]
        );
    }

    public static function isActiveValue(mixed $value): bool
    {
        if (is_bool($value)) {
            return $value;
        }
        if (is_int($value)) {
            return $value === 1;
        }
        if (is_string($value)) {
            return in_array(strtolower(trim($value)), ['t', 'true', '1'], true);
        }

        return false;
    }

    public static function passwordHashVerify(string $password, string $passwordHash): bool
    {
        return password_verify($password, $passwordHash);
    }

    public static function passwordToHash(string $password): string
    {
        return password_hash($password, PASSWORD_ARGON2ID);
    }

    public static function passwordNeedsRehash(string $passwordHash): bool
    {
        return password_needs_rehash($passwordHash, PASSWORD_ARGON2ID);
    }
}
