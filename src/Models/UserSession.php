<?php

namespace PhpAuth\Models;

use PGDatabase\Models\Model;
use PGDatabase\Postgres;

class UserSession extends Model
{
    protected string $TABLE_NAME = 'phpauth.user_sessions';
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

    public function create(int $userId, string $tokenHash, ?string $ip, ?string $userAgent): int
    {
        $data = [
            'user_id' => $userId,
            'token_hash' => $tokenHash,
            'ip_address' => $ip !== null ? substr($ip, 0, 45) : null,
            'user_agent' => $userAgent !== null ? substr($userAgent, 0, 255) : null,
        ];

        return Postgres::insert($this->TABLE_NAME, $data);
    }

    public function findActiveByTokenHash(string $tokenHash): ?array
    {
        $rows = Postgres::fetchAllParams(
            "SELECT * FROM {$this->TABLE_NAME}
             WHERE token_hash = $1 AND revoked_at IS NULL",
            [$tokenHash]
        );
        return $rows[0] ?? null;
    }

    public function touch(string $tokenHash): bool
    {
        return Postgres::update(
            $this->TABLE_NAME,
            ['last_activity_at' => gmdate('Y-m-d H:i:sP')],
            ['token_hash' => $tokenHash, 'revoked_at' => null]
        );
    }

    public function rotateTokenHash(string $oldTokenHash, string $newTokenHash): bool
    {
        $rows = Postgres::fetchAllParams(
            "UPDATE {$this->TABLE_NAME}
             SET token_hash = $2, last_activity_at = CURRENT_TIMESTAMP
             WHERE token_hash = $1 AND revoked_at IS NULL
             RETURNING id",
            [$oldTokenHash, $newTokenHash]
        );
        return !empty($rows);
    }

    public function revoke(string $tokenHash): bool
    {
        $rows = Postgres::fetchAllParams(
            "UPDATE {$this->TABLE_NAME}
             SET revoked_at = CURRENT_TIMESTAMP
             WHERE token_hash = $1 AND revoked_at IS NULL
             RETURNING id",
            [$tokenHash]
        );
        return !empty($rows);
    }

    public function revokeAllForUser(int $userId): int
    {
        $rows = Postgres::fetchAllParams(
            "UPDATE {$this->TABLE_NAME}
             SET revoked_at = CURRENT_TIMESTAMP
             WHERE user_id = $1 AND revoked_at IS NULL
             RETURNING id",
            [(string)$userId]
        );
        return count($rows);
    }

    public function revokeOtherSessions(int $userId, string $currentTokenHash): int
    {
        $rows = Postgres::fetchAllParams(
            "UPDATE {$this->TABLE_NAME}
             SET revoked_at = CURRENT_TIMESTAMP
             WHERE user_id = $1 AND token_hash <> $2 AND revoked_at IS NULL
             RETURNING id",
            [(string)$userId, $currentTokenHash]
        );
        return count($rows);
    }

    public function listActiveForUser(int $userId): array
    {
        return Postgres::fetchAllParams(
            "SELECT id, user_id, ip_address, user_agent, created_at, last_activity_at
             FROM {$this->TABLE_NAME}
             WHERE user_id = $1 AND revoked_at IS NULL
             ORDER BY last_activity_at DESC",
            [(string)$userId]
        );
    }

    public function purgeExpired(int $inactiveSeconds = 2592000): int
    {
        $inactiveSeconds = max(1, $inactiveSeconds);

        $rows = Postgres::fetchAllParams(
            "DELETE FROM {$this->TABLE_NAME}
             WHERE (revoked_at IS NOT NULL AND revoked_at < CURRENT_TIMESTAMP - ($1 || ' seconds')::interval)
                OR last_activity_at < CURRENT_TIMESTAMP - ($1 || ' seconds')::interval
             RETURNING id",
            [(string)$inactiveSeconds]
        );
        return count($rows);
    }
}
