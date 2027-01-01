<?php

namespace PhpAuth\Controllers;

class PasswordPolicy
{
    private int $minLength;
    private int $maxLength;
    private bool $requireUppercase;
    private bool $requireLowercase;
    private bool $requireDigit;
    private bool $requireSymbol;

    public function __construct(
        int $minLength = 8,
        int $maxLength = 128,
        bool $requireUppercase = false,
        bool $requireLowercase = false,
        bool $requireDigit = false,
        bool $requireSymbol = false
    ) {
        $this->minLength = max(1, $minLength);
        $this->maxLength = max($this->minLength, $maxLength);
        $this->requireUppercase = $requireUppercase;
        $this->requireLowercase = $requireLowercase;
        $this->requireDigit = $requireDigit;
        $this->requireSymbol = $requireSymbol;
    }

    public static function fromEnvironment(?string $envFile = null): self
    {
        $envVars = self::readEnvFile($envFile ?? dirname(__DIR__, 2) . '/.env');

        $minRaw = self::resolveEnv('PASSWORD_MIN_LENGTH', $envVars);
        $maxRaw = self::resolveEnv('PASSWORD_MAX_LENGTH', $envVars);

        $minLength = (is_numeric($minRaw) && (int)$minRaw > 0) ? (int)$minRaw : 8;
        $maxLength = (is_numeric($maxRaw) && (int)$maxRaw > 0) ? (int)$maxRaw : 128;

        return new self(
            minLength: $minLength,
            maxLength: $maxLength,
            requireUppercase: self::toBool(self::resolveEnv('PASSWORD_REQUIRE_UPPER', $envVars)),
            requireLowercase: self::toBool(self::resolveEnv('PASSWORD_REQUIRE_LOWER', $envVars)),
            requireDigit: self::toBool(self::resolveEnv('PASSWORD_REQUIRE_DIGIT', $envVars)),
            requireSymbol: self::toBool(self::resolveEnv('PASSWORD_REQUIRE_SYMBOL', $envVars)),
        );
    }

    public function getMinLength(): int
    {
        return $this->minLength;
    }

    public function getMaxLength(): int
    {
        return $this->maxLength;
    }

    /**
     * @return array<int, string>
     */
    public function validate(string $password): array
    {
        $errors = [];
        $length = mb_strlen($password);

        if ($length < $this->minLength) {
            $errors[] = "La contraseña debe tener al menos {$this->minLength} caracteres.";
        }

        if ($length > $this->maxLength) {
            $errors[] = "La contraseña no debe superar los {$this->maxLength} caracteres.";
        }

        if ($this->requireUppercase && preg_match('/\p{Lu}/u', $password) !== 1) {
            $errors[] = 'La contraseña debe incluir al menos una letra mayúscula.';
        }

        if ($this->requireLowercase && preg_match('/\p{Ll}/u', $password) !== 1) {
            $errors[] = 'La contraseña debe incluir al menos una letra minúscula.';
        }

        if ($this->requireDigit && preg_match('/\d/', $password) !== 1) {
            $errors[] = 'La contraseña debe incluir al menos un número.';
        }

        if ($this->requireSymbol && preg_match('/[^\p{L}\d\s]/u', $password) !== 1) {
            $errors[] = 'La contraseña debe incluir al menos un símbolo.';
        }

        return $errors;
    }

    public function isValid(string $password): bool
    {
        return $this->validate($password) === [];
    }

    private static function toBool(?string $value): bool
    {
        if ($value === null) {
            return false;
        }

        return in_array(strtolower(trim($value)), ['1', 'true', 'yes', 'on'], true);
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
