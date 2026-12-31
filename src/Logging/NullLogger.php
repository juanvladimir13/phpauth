<?php

namespace PhpAuth\Logging;

class NullLogger extends AbstractLogger
{
    /**
     * @param array<array-key, mixed> $context
     */
    #[\Override]
    public function log(string $level, string|\Stringable $message, array $context = []): void
    {
    }
}
