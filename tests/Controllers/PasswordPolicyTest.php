<?php

namespace Tests\Controllers;

use PhpAuth\Controllers\PasswordPolicy;
use PHPUnit\Framework\TestCase;

class PasswordPolicyTest extends TestCase
{
    public function testDefaultPolicyValidatesMinAndMaxLength(): void
    {
        $policy = new PasswordPolicy();

        $this->assertFalse($policy->isValid('short'));
        $this->assertTrue($policy->isValid('validpass123'));
        $this->assertFalse($policy->isValid(str_repeat('a', 129)));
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
            "PASSWORD_MIN_LENGTH=12\nPASSWORD_MAX_LENGTH=32\nPASSWORD_REQUIRE_UPPER=true\nPASSWORD_REQUIRE_DIGIT=true\n"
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
