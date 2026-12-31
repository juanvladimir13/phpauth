<?php

namespace Tests\Support;

use PhpAuth\Logging\AbstractLogger;

class InMemoryLogger extends AbstractLogger
{
    /** @var array<int, array{level: string, message: string, context: array<array-key, mixed>}> */
    private array $records = [];

    /**
     * @param array<array-key, mixed> $context
     */
    #[\Override]
    public function log(string $level, string|\Stringable $message, array $context = []): void
    {
        $this->records[] = [
            'level' => strtolower($level),
            'message' => (string)$message,
            'context' => $context,
        ];
    }

    /**
     * @return array<int, array{level: string, message: string, context: array<array-key, mixed>}>
     */
    public function records(): array
    {
        return $this->records;
    }

    public function hasRecord(string $level, string $message): bool
    {
        $target = strtolower($level);
        foreach ($this->records as $record) {
            if ($record['level'] === $target && $record['message'] === $message) {
                return true;
            }
        }

        return false;
    }

    public function clear(): void
    {
        $this->records = [];
    }
}
