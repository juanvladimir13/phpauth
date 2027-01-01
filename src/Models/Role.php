<?php

namespace PhpAuth\Models;

use PGDatabase\Models\Model;
use PGDatabase\Postgres;

class Role extends Model
{
    protected string $TABLE_NAME = 'phpauth.roles';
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

    public function findByName(string $name): ?array
    {
        $rows = Postgres::fetchAllParams(
            "SELECT * FROM {$this->TABLE_NAME} WHERE name = $1",
            [$name]
        );
        return $rows[0] ?? null;
    }

    public function create(string $name): int
    {
        return Postgres::insert($this->TABLE_NAME, ['name' => $name]);
    }

    public function updateRole(int $roleId, string $name): bool
    {
        return Postgres::update($this->TABLE_NAME, ['name' => $name], ['id' => $roleId]);
    }

    public function deleteRole(int $roleId): bool
    {
        return Postgres::delete($this->TABLE_NAME, ['id' => $roleId]);
    }

    public function listRoles(): array
    {
        return Postgres::fetchAll(
            "SELECT * FROM {$this->TABLE_NAME} ORDER BY name"
        );
    }

    public function assignPermission(int $roleId, int $permissionId): bool
    {
        return Postgres::insert('phpauth.role_permissions', [
            'role_id' => $roleId,
            'permission_id' => $permissionId,
        ]) !== 0;
    }

    public function revokePermission(int $roleId, int $permissionId): bool
    {
        return Postgres::delete('phpauth.role_permissions', [
            'role_id' => $roleId,
            'permission_id' => $permissionId,
        ]);
    }

    public function getPermissions(int $roleId): array
    {
        return Postgres::fetchAllParams(
            "SELECT p.*
             FROM phpauth.permissions p
             JOIN phpauth.role_permissions rp ON p.id = rp.permission_id
             WHERE rp.role_id = $1
             ORDER BY p.name",
            [(string)$roleId]
        );
    }
}
