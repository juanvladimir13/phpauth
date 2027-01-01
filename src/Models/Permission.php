<?php

namespace PhpAuth\Models;

use PGDatabase\Models\Model;
use PGDatabase\Postgres;

class Permission extends Model
{
    protected string $TABLE_NAME = 'phpauth.permissions';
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

    public function updatePermission(int $permissionId, string $name): bool
    {
        return Postgres::update($this->TABLE_NAME, ['name' => $name], ['id' => $permissionId]);
    }

    public function deletePermission(int $permissionId): bool
    {
        return Postgres::delete($this->TABLE_NAME, ['id' => $permissionId]);
    }

    public function listPermissions(): array
    {
        return Postgres::fetchAll(
            "SELECT * FROM {$this->TABLE_NAME} ORDER BY name"
        );
    }
}
