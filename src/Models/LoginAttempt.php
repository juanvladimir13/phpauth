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

    public function record(string $username, string $ip, bool $success): bool
    {
        $username = mb_substr($username, 0, 50);
        $ip = substr($ip, 0, 45);

        return Postgres::insert($this->TABLE_NAME, [
            'username' => $username,
            'ip_address' => $ip,
            'successful' => $success ? 'true' : 'false',
        ]) !== 0;
    }

    public function countFailedByIp(string $ip, int $lockoutSeconds): int
    {
        $lockoutSeconds = max(1, $lockoutSeconds);

        $rows = Postgres::fetchAllParams(
            "SELECT COUNT(*) as cnt FROM {$this->TABLE_NAME}
             WHERE ip_address = $1
             AND successful = FALSE
             AND attempt_time > (CURRENT_TIMESTAMP - ($2 || ' seconds')::interval)",
            [$ip, (string)$lockoutSeconds]
        );
        return (int)($rows[0]['cnt'] ?? 0);
    }

    public function countFailedByUsername(string $username, int $lockoutSeconds): int
    {
        $lockoutSeconds = max(1, $lockoutSeconds);

        $rows = Postgres::fetchAllParams(
            "SELECT COUNT(*) as total
             FROM {$this->TABLE_NAME}
             WHERE username = $1
             AND successful = false
             AND attempt_time > CURRENT_TIMESTAMP - ($2 || ' seconds')::interval
             AND attempt_time > COALESCE(
                 (SELECT MAX(attempt_time) FROM {$this->TABLE_NAME} WHERE username = $1 AND successful = true),
                 '-infinity'::timestamptz
             )",
            [$username, (string)$lockoutSeconds]
        );
        return (int)($rows[0]['total'] ?? 0);
    }
}
