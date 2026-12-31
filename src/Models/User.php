<?php

namespace PhpAuth\Models;

use PGDatabase\Models\Model;
use PGDatabase\Postgres;

class User extends Model
{
    protected string $TABLE_NAME = 'phpauth.users';
    protected int $id = 0;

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
            "SELECT u.*, r.name as role_name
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
             JOIN phpauth.role_permissions rp ON u.role_id = rp.role_id
             JOIN phpauth.permissions p ON rp.permission_id = p.id
             WHERE u.id = $1 AND p.name = $2 AND u.activo = TRUE",
            [(string)$userId, $permission]
        );
        return !empty($rows);
    }

    public function hasRole(int $userId, string $role): bool
    {
        $rows = Postgres::fetchAllParams(
            "SELECT 1
             FROM phpauth.users u
             JOIN phpauth.roles r ON u.role_id = r.id
             WHERE u.id = $1 AND r.name = $2 AND u.activo = TRUE",
            [(string)$userId, $role]
        );
        return !empty($rows);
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
}
