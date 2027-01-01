<?php

namespace Tests\Controllers;

use PhpAuth\Controllers\PasswordPolicy;
use PHPUnit\Framework\TestCase;

class PasswordPolicyTest extends TestCase
{
    public function testDefaultPolicyValidatesMinMaxComplexityAndCommonPasswords(): void
    {
        $policy = new PasswordPolicy();

        $this->assertSame(12, $policy->getMinLength());
        $this->assertFalse($policy->isValid('short'));
        $this->assertFalse($policy->isValid('validpass123'));
        $this->assertFalse($policy->isValid('password123'));
        $this->assertTrue($policy->isValid('Str0ng!Pass2026'));
        $this->assertFalse($policy->isValid(str_repeat('A1a!', 33)));
    }

    public function testStrictPolicyReportsAllMissingRequirements(): void
    {
        $policy = new PasswordPolicy(
            minLength: 10,
            maxLength: 64,
            requireUppercase: true,
            requireLowercase: true,
            requireDigit: true,
            requireSymbol: true
        );

        $errors = $policy->validate('abc');
        $this->assertCount(4, $errors);
        $this->assertFalse($policy->isValid('abcdefghiJ1'));
        $this->assertTrue($policy->isValid('Abcdefgh1!'));
    }

    public function testFromEnvironmentReadsEnvFile(): void
    {
        $envFile = sys_get_temp_dir() . '/phpauth_policy_' . uniqid() . '.env';
        file_put_contents(
            $envFile,
            "PASSWORD_MIN_LENGTH=12\nPASSWORD_MAX_LENGTH=32\n"
            . "PASSWORD_REQUIRE_UPPER=true\nPASSWORD_REQUIRE_DIGIT=true\n"
            . "PASSWORD_REQUIRE_SYMBOL=false\n"
        );

        try {
            $policy = PasswordPolicy::fromEnvironment($envFile);
            $this->assertSame(12, $policy->getMinLength());
            $this->assertSame(32, $policy->getMaxLength());
            $this->assertFalse($policy->isValid('lowercaseonly'));
            $this->assertTrue($policy->isValid('ValidPass123'));
        } finally {
            @unlink($envFile);
        }
    }
}
