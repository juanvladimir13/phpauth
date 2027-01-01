<?php

namespace PhpAuth\Models;

use PGDatabase\Models\Model;
use PGDatabase\Postgres;

class RememberToken extends Model
{
    protected string $TABLE_NAME = 'phpauth.remember_tokens';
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

    public function create(int $userId, string $selector, string $validatorHash, int $ttlSeconds): int
    {
        $ttlSeconds = max(1, $ttlSeconds);
        $expiresAt = gmdate('Y-m-d H:i:sP', time() + $ttlSeconds);

        return Postgres::insert($this->TABLE_NAME, [
            'user_id' => $userId,
            'selector' => $selector,
            'validator_hash' => $validatorHash,
            'expires_at' => $expiresAt,
        ]);
    }

    public function findValidBySelector(string $selector): ?array
    {
        $rows = Postgres::fetchAllParams(
            "SELECT * FROM {$this->TABLE_NAME}
             WHERE selector = $1 AND expires_at > CURRENT_TIMESTAMP",
            [$selector]
        );
        return $rows[0] ?? null;
    }

    public function deleteBySelector(string $selector): bool
    {
        return Postgres::delete($this->TABLE_NAME, ['selector' => $selector]);
    }

    public function deleteAllForUser(int $userId): int
    {
        $rows = Postgres::fetchAllParams(
            "DELETE FROM {$this->TABLE_NAME}
             WHERE user_id = $1
             RETURNING id",
            [(string)$userId]
        );
        return count($rows);
    }

    public function purgeExpired(): int
    {
        $rows = Postgres::fetchAllParams(
            "DELETE FROM {$this->TABLE_NAME}
             WHERE expires_at <= CURRENT_TIMESTAMP
             RETURNING id"
        );
        return count($rows);
    }
}
