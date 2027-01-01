<?php

namespace PhpAuth\Logging;

class FileLogger extends AbstractLogger
{
    /** @var array<string, int> */
    private const LEVEL_PRIORITIES = [
        LogLevel::DEBUG => 100,
        LogLevel::INFO => 200,
        LogLevel::NOTICE => 250,
        LogLevel::WARNING => 300,
        LogLevel::ERROR => 400,
        LogLevel::CRITICAL => 500,
        LogLevel::ALERT => 600,
        LogLevel::EMERGENCY => 700,
    ];

    /** @var array<int, string> */
    private const SENSITIVE_KEYS = [
        'password',
        'password_hash',
        'password_old',
        'password_new',
        'pass',
        'passwd',
        'secret',
        'token',
        'csrf_token',
        'authorization',
        'cookie',
        'api_key',
        'session_id',
        'validator',
        'selector',
        'remember',
    ];

    /** @var array<int, string> */
    private const SENSITIVE_SUBSTRINGS = [
        'password',
        'passwd',
        'secret',
        'token',
        'api_key',
        'api-key',
        'authorization',
        'cookie',
        'session_id',
        'validator',
        'selector',
        'remember',
    ];

    /** @var array<int, string> */
    private const FORMATS = ['line', 'json'];

    private string $directory;
    private string $channel;
    private string $minLevel;
    private int $minPriority;
    private string $format;
    private int $retentionDays;

    public function __construct(
        ?string $directory = null,
        string $channel = 'phpauth',
        string $minLevel = LogLevel::INFO,
        string $format = 'line',
        int $retentionDays = 0
    ) {
        $baseDir = dirname(__DIR__, 2);
        if ($directory === null || trim($directory) === '') {
            $this->directory = $baseDir . '/logs';
        } elseif (str_starts_with($directory, '/')) {
            $this->directory = rtrim($directory, '/');
        } else {
            $this->directory = $baseDir . '/' . trim($directory, '/');
        }

        $sanitizedChannel = preg_replace('/[^a-zA-Z0-9._-]/', '_', trim($channel));
        $this->channel = is_string($sanitizedChannel) && $sanitizedChannel !== '' ? $sanitizedChannel : 'phpauth';

        $normalizedLevel = strtolower(trim($minLevel));
        if (!isset(self::LEVEL_PRIORITIES[$normalizedLevel])) {
            throw new \InvalidArgumentException("Nivel de log inválido: {$minLevel}");
        }
        $this->minLevel = $normalizedLevel;
        $this->minPriority = self::LEVEL_PRIORITIES[$normalizedLevel];

        $normalizedFormat = strtolower(trim($format));
        if (!in_array($normalizedFormat, self::FORMATS, true)) {
            throw new \InvalidArgumentException("Formato de log inválido: {$format}");
        }
        $this->format = $normalizedFormat;
        $this->retentionDays = max(0, $retentionDays);
    }

    public function getRetentionDays(): int
    {
        return $this->retentionDays;
    }

    public function pruneOldLogs(?int $retentionDays = null): int
    {
        $days = $retentionDays !== null ? max(0, $retentionDays) : $this->retentionDays;
        if ($days <= 0 || !is_dir($this->directory)) {
            return 0;
        }

        $pattern = $this->directory . '/' . $this->channel . '-*.log';
        $files = glob($pattern);
        if ($files === false) {
            return 0;
        }

        $cutoffDate = gmdate('Y-m-d', time() - ($days * 86400));
        $prefix = $this->channel . '-';
        $deleted = 0;

        foreach ($files as $file) {
            $basename = basename($file);
            if (!str_starts_with($basename, $prefix) || !str_ends_with($basename, '.log')) {
                continue;
            }
            $datePart = substr($basename, strlen($prefix), -4);
            if (preg_match('/^\d{4}-\d{2}-\d{2}$/', $datePart) !== 1) {
                continue;
            }
            if ($datePart < $cutoffDate && @unlink($file)) {
                $deleted++;
            }
        }

        return $deleted;
    }

    public function getDirectory(): string
    {
        return $this->directory;
    }

    public function getChannel(): string
    {
        return $this->channel;
    }

    public function getMinLevel(): string
    {
        return $this->minLevel;
    }

    public function getFormat(): string
    {
        return $this->format;
    }

    public function getCurrentLogFile(): string
    {
        return $this->directory . '/' . $this->channel . '-' . gmdate('Y-m-d') . '.log';
    }

    public static function fromEnvironment(?string $envFile = null): LoggerInterface
    {
        $envVars = self::readEnvFile($envFile ?? dirname(__DIR__, 2) . '/.env');

        $enabled = strtolower(trim(self::resolveEnv('LOG_ENABLED', $envVars) ?? 'true'));
        if (in_array($enabled, ['false', '0', 'off', 'no'], true)) {
            return new NullLogger();
        }

        $path = self::resolveEnv('LOG_PATH', $envVars);
        $channel = self::resolveEnv('LOG_CHANNEL', $envVars) ?? 'phpauth';
        $level = strtolower(trim(self::resolveEnv('LOG_LEVEL', $envVars) ?? LogLevel::INFO));
        if (!isset(self::LEVEL_PRIORITIES[$level])) {
            $level = LogLevel::INFO;
        }

        $format = strtolower(trim(self::resolveEnv('LOG_FORMAT', $envVars) ?? 'line'));
        if (!in_array($format, self::FORMATS, true)) {
            $format = 'line';
        }

        $retentionRaw = self::resolveEnv('LOG_RETENTION_DAYS', $envVars);
        $retentionDays = (is_numeric($retentionRaw) && (int)$retentionRaw > 0) ? (int)$retentionRaw : 0;

        return new self($path, $channel, $level, $format, $retentionDays);
    }

    /**
     * @param array<array-key, mixed> $context
     */
    #[\Override]
    public function log(string $level, string|\Stringable $message, array $context = []): void
    {
        $normalizedLevel = strtolower(trim($level));
        if (!isset(self::LEVEL_PRIORITIES[$normalizedLevel])) {
            throw new \InvalidArgumentException("Nivel de log inválido: {$level}");
        }

        if (self::LEVEL_PRIORITIES[$normalizedLevel] < $this->minPriority) {
            return;
        }

        $sanitizedContext = $this->redactContext($context);
        $interpolated = $this->sanitizeSingleLine($this->interpolate((string)$message, $sanitizedContext));
        $timestamp = gmdate('Y-m-d\TH:i:sP');

        if ($this->format === 'json') {
            $encoded = json_encode(
                [
                    'timestamp' => $timestamp,
                    'channel' => $this->channel,
                    'level' => $normalizedLevel,
                    'message' => $interpolated,
                    'context' => $sanitizedContext,
                ],
                JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES
            );
            $entry = ($encoded !== false ? $encoded : '{}') . PHP_EOL;
        } else {
            $contextSuffix = '';
            if ($sanitizedContext !== []) {
                $encodedContext = json_encode($sanitizedContext, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
                $contextSuffix = ' ' . ($encodedContext !== false ? $encodedContext : '{}');
            }
            $entry = sprintf(
                "[%s] %s.%s: %s%s\n",
                $timestamp,
                $this->channel,
                strtoupper($normalizedLevel),
                $interpolated,
                $contextSuffix
            );
        }

        if (!is_dir($this->directory) && !@mkdir($this->directory, 0750, true) && !is_dir($this->directory)) {
            error_log('phpauth FileLogger: no se pudo crear el directorio de logs: ' . $this->directory);
            return;
        }

        $logFile = $this->getCurrentLogFile();
        $isNewFile = !file_exists($logFile);
        $written = @file_put_contents($logFile, $entry, FILE_APPEND | LOCK_EX);
        if ($written === false) {
            error_log('phpauth FileLogger: no se pudo escribir en el archivo de log: ' . $logFile);
            return;
        }

        if ($isNewFile) {
            @chmod($logFile, 0640);
        }
    }

    /**
     * @param mixed[] $context
     * @return array<array-key, mixed>
     */
    private function redactContext(array $context): array
    {
        $result = [];
        foreach ($context as $key => $value) {
            if (is_string($key) && $this->isSensitiveKey($key)) {
                $result[$key] = '[REDACTED]';
                continue;
            }

            $result[$key] = $this->sanitizeValue($value);
        }

        return $result;
    }

    private function isSensitiveKey(string $key): bool
    {
        $normalized = strtolower($key);
        if (in_array($normalized, self::SENSITIVE_KEYS, true)) {
            return true;
        }

        foreach (self::SENSITIVE_SUBSTRINGS as $needle) {
            if (str_contains($normalized, $needle)) {
                return true;
            }
        }

        return false;
    }

    private function sanitizeValue(mixed $value): mixed
    {
        if ($value instanceof \Throwable) {
            return [
                'class' => $value::class,
                'message' => $this->sanitizeSingleLine($value->getMessage()),
                'code' => $value->getCode(),
                'file' => $value->getFile(),
                'line' => $value->getLine(),
            ];
        }

        if (is_array($value)) {
            return $this->redactContext($value);
        }

        if ($value instanceof \Stringable) {
            return $this->sanitizeSingleLine((string)$value);
        }

        if (is_string($value)) {
            return $this->sanitizeSingleLine($value);
        }

        return $value;
    }

    /**
     * @param array<array-key, mixed> $context
     */
    private function interpolate(string $message, array $context): string
    {
        $replacements = [];
        foreach ($context as $key => $value) {
            if (!is_string($key)) {
                continue;
            }
            if (is_string($value) || is_int($value) || is_float($value) || is_bool($value)) {
                $replacements['{' . $key . '}'] = is_bool($value) ? ($value ? 'true' : 'false') : (string)$value;
            } elseif ($value === null) {
                $replacements['{' . $key . '}'] = 'null';
            }
        }

        return strtr($message, $replacements);
    }

    private function sanitizeSingleLine(string $value): string
    {
        return str_replace(["\r\n", "\r", "\n"], ['\\n', '\\r', '\\n'], $value);
    }

    /**
     * @param array<string, string> $envVars
     */
    private static function resolveEnv(string $key, array $envVars): ?string
    {
        $value = getenv($key);
        if ($value !== false && $value !== '') {
            return $value;
        }

        $fileValue = $envVars[$key] ?? null;
        return ($fileValue !== null && $fileValue !== '') ? $fileValue : null;
    }

    /**
     * @return array<string, string>
     */
    private static function readEnvFile(string $envFile): array
    {
        if (!is_readable($envFile)) {
            return [];
        }

        $lines = file($envFile, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
        if ($lines === false) {
            return [];
        }

        $vars = [];
        foreach ($lines as $line) {
            $line = trim($line);
            if ($line === '' || str_starts_with($line, '#') || !str_contains($line, '=')) {
                continue;
            }

            [$key, $value] = explode('=', $line, 2);
            $vars[trim($key)] = trim($value, " \t\n\r\0\x0B\"'");
        }

        return $vars;
    }
}
