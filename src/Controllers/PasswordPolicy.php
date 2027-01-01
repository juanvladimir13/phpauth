<?php

namespace PhpAuth\Controllers;

class PasswordPolicy
{
    /** @var array<int, string> */
    private const COMMON_PASSWORDS = [
        'password',
        'password1',
        'password123',
        'password123!',
        'p@ssword123',
        'p@ssw0rd',
        '12345678',
        '123456789',
        '1234567890',
        '123456789012',
        'qwerty123',
        'qwertyuiop',
        'admin123',
        'admin123!',
        'administrator',
        'letmein123',
        'welcome123',
        'changeme123',
        'iloveyou123',
        'abc123456',
    ];

    private int $minLength;
    private int $maxLength;
    private bool $requireUppercase;
    private bool $requireLowercase;
    private bool $requireDigit;
    private bool $requireSymbol;
    private bool $rejectCommonPasswords;

    public function __construct(
        int $minLength = 12,
        int $maxLength = 128,
        bool $requireUppercase = true,
        bool $requireLowercase = true,
        bool $requireDigit = true,
        bool $requireSymbol = true,
        bool $rejectCommonPasswords = true
    ) {
        $this->minLength = max(1, $minLength);
        $this->maxLength = max($this->minLength, $maxLength);
        $this->requireUppercase = $requireUppercase;
        $this->requireLowercase = $requireLowercase;
        $this->requireDigit = $requireDigit;
        $this->requireSymbol = $requireSymbol;
        $this->rejectCommonPasswords = $rejectCommonPasswords;
    }

    public static function fromEnvironment(?string $envFile = null): self
    {
        $envVars = self::readEnvFile($envFile ?? dirname(__DIR__, 2) . '/.env');

        $minRaw = self::resolveEnv('PASSWORD_MIN_LENGTH', $envVars);
        $maxRaw = self::resolveEnv('PASSWORD_MAX_LENGTH', $envVars);

        $minLength = (is_numeric($minRaw) && (int)$minRaw > 0) ? (int)$minRaw : 12;
        $maxLength = (is_numeric($maxRaw) && (int)$maxRaw > 0) ? (int)$maxRaw : 128;

        return new self(
            minLength: $minLength,
            maxLength: $maxLength,
            requireUppercase: self::toBool(self::resolveEnv('PASSWORD_REQUIRE_UPPER', $envVars), true),
            requireLowercase: self::toBool(self::resolveEnv('PASSWORD_REQUIRE_LOWER', $envVars), true),
            requireDigit: self::toBool(self::resolveEnv('PASSWORD_REQUIRE_DIGIT', $envVars), true),
            requireSymbol: self::toBool(self::resolveEnv('PASSWORD_REQUIRE_SYMBOL', $envVars), true),
            rejectCommonPasswords: self::toBool(self::resolveEnv('PASSWORD_REJECT_COMMON', $envVars), true),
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

        if ($this->rejectCommonPasswords && self::isCommonPassword($password)) {
            $errors[] = 'La contraseña es demasiado común o fácil de adivinar.';
        }

        return $errors;
    }

    public function isValid(string $password): bool
    {
        return $this->validate($password) === [];
    }

    public static function isCommonPassword(string $password): bool
    {
        return in_array(strtolower(trim($password)), self::COMMON_PASSWORDS, true);
    }

    private static function toBool(?string $value, bool $default = false): bool
    {
        if ($value === null) {
            return $default;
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
