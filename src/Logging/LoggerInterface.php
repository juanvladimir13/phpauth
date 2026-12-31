<?php

namespace PhpAuth\Logging;

interface LoggerInterface
{
    /**
     * @param array<array-key, mixed> $context
     */
    public function emergency(string|\Stringable $message, array $context = []): void;

    /**
     * @param array<array-key, mixed> $context
     */
    public function alert(string|\Stringable $message, array $context = []): void;

    /**
     * @param array<array-key, mixed> $context
     */
    public function critical(string|\Stringable $message, array $context = []): void;

    /**
     * @param array<array-key, mixed> $context
     */
    public function error(string|\Stringable $message, array $context = []): void;

    /**
     * @param array<array-key, mixed> $context
     */
    public function warning(string|\Stringable $message, array $context = []): void;

    /**
     * @param array<array-key, mixed> $context
     */
    public function notice(string|\Stringable $message, array $context = []): void;

    /**
     * @param array<array-key, mixed> $context
     */
    public function info(string|\Stringable $message, array $context = []): void;

    /**
     * @param array<array-key, mixed> $context
     */
    public function debug(string|\Stringable $message, array $context = []): void;

    /**
     * @param array<array-key, mixed> $context
     * @throws \InvalidArgumentException
     */
    public function log(string $level, string|\Stringable $message, array $context = []): void;
}
