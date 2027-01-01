<?php

namespace PhpAuth\Models;

use PGDatabase\Models\Model;
use PGDatabase\Postgres;

class LoginAttempt extends Model
{
    protected string $TABLE_NAME = 'phpauth.login_attempts';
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

    public function record(string $username, string $ip, bool $success, string $action = 'login'): bool
    {
        $username = mb_substr($username, 0, 50);
        $ip = substr($ip, 0, 45);
        $action = substr(trim($action) !== '' ? trim($action) : 'login', 0, 32);

        return Postgres::insert($this->TABLE_NAME, [
            'username' => $username,
            'ip_address' => $ip,
            'action' => $action,
            'successful' => $success ? 'true' : 'false',
        ]) !== 0;
    }

    public function countFailedByIp(string $ip, int $lockoutSeconds, string $action = 'login'): int
    {
        $lockoutSeconds = max(1, $lockoutSeconds);
        $action = substr(trim($action) !== '' ? trim($action) : 'login', 0, 32);

        $rows = Postgres::fetchAllParams(
            "SELECT COUNT(*) as cnt FROM {$this->TABLE_NAME}
             WHERE ip_address = $1
             AND action = $3
             AND successful = FALSE
             AND attempt_time > (CURRENT_TIMESTAMP - ($2 || ' seconds')::interval)",
            [$ip, (string)$lockoutSeconds, $action]
        );
        return (int)($rows[0]['cnt'] ?? 0);
    }

    public function countFailedByUsername(string $username, int $lockoutSeconds, string $action = 'login'): int
    {
        $lockoutSeconds = max(1, $lockoutSeconds);
        $action = substr(trim($action) !== '' ? trim($action) : 'login', 0, 32);

        $rows = Postgres::fetchAllParams(
            "SELECT COUNT(*) as total
             FROM {$this->TABLE_NAME}
             WHERE username = $1
             AND action = $3
             AND successful = false
             AND attempt_time > CURRENT_TIMESTAMP - ($2 || ' seconds')::interval
             AND attempt_time > COALESCE(
                 (SELECT MAX(attempt_time) FROM {$this->TABLE_NAME}
                  WHERE username = $1 AND action = $3 AND successful = true),
                 '-infinity'::timestamptz
             )",
            [$username, (string)$lockoutSeconds, $action]
        );
        return (int)($rows[0]['total'] ?? 0);
    }

    public function getRetryAfterByIp(
        string $ip,
        int $maxAttempts,
        int $lockoutSeconds,
        string $action = 'login'
    ): int {
        $maxAttempts = max(1, $maxAttempts);
        $lockoutSeconds = max(1, $lockoutSeconds);
        $action = substr(trim($action) !== '' ? trim($action) : 'login', 0, 32);

        $rows = Postgres::fetchAllParams(
            "SELECT GREATEST(0, CEIL(EXTRACT(EPOCH FROM (
                 MIN(attempt_time) + ($2 || ' seconds')::interval - CURRENT_TIMESTAMP
             ))))::int as retry_after
             FROM (
                 SELECT attempt_time
                 FROM {$this->TABLE_NAME}
                 WHERE ip_address = $1
                 AND action = $3
                 AND successful = FALSE
                 AND attempt_time > CURRENT_TIMESTAMP - ($2 || ' seconds')::interval
                 ORDER BY attempt_time DESC
                 LIMIT $4
             ) recent
             HAVING COUNT(*) >= $4",
            [$ip, (string)$lockoutSeconds, $action, (string)$maxAttempts]
        );
        return max(0, (int)($rows[0]['retry_after'] ?? 0));
    }

    public function getRetryAfterByUsername(
        string $username,
        int $maxAttempts,
        int $lockoutSeconds,
        string $action = 'login'
    ): int {
        $maxAttempts = max(1, $maxAttempts);
        $lockoutSeconds = max(1, $lockoutSeconds);
        $action = substr(trim($action) !== '' ? trim($action) : 'login', 0, 32);

        $rows = Postgres::fetchAllParams(
            "SELECT GREATEST(0, CEIL(EXTRACT(EPOCH FROM (
                 MIN(attempt_time) + ($2 || ' seconds')::interval - CURRENT_TIMESTAMP
             ))))::int as retry_after
             FROM (
                 SELECT attempt_time
                 FROM {$this->TABLE_NAME}
                 WHERE username = $1
                 AND action = $3
                 AND successful = FALSE
                 AND attempt_time > CURRENT_TIMESTAMP - ($2 || ' seconds')::interval
                 AND attempt_time > COALESCE(
                     (SELECT MAX(attempt_time) FROM {$this->TABLE_NAME}
                      WHERE username = $1 AND action = $3 AND successful = true),
                     '-infinity'::timestamptz
                 )
                 ORDER BY attempt_time DESC
                 LIMIT $4
             ) recent
             HAVING COUNT(*) >= $4",
            [$username, (string)$lockoutSeconds, $action, (string)$maxAttempts]
        );
        return max(0, (int)($rows[0]['retry_after'] ?? 0));
    }

    public function purgeOlderThan(int $seconds): int
    {
        $seconds = max(1, $seconds);

        $rows = Postgres::fetchAllParams(
            "DELETE FROM {$this->TABLE_NAME}
             WHERE attempt_time < CURRENT_TIMESTAMP - ($1 || ' seconds')::interval
             RETURNING id",
            [(string)$seconds]
        );
        return count($rows);
    }
}
