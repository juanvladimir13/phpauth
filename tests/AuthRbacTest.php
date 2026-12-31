<?php

namespace Tests;

use PhpAuth\AuthRbac;
use PhpAuth\Controllers\Auth;
use PhpAuth\Controllers\Csrf;
use PhpAuth\Controllers\Guard;
use PhpAuth\Controllers\RateLimiter;
use PhpAuth\Logging\LoggerInterface;
use PhpAuth\Rbac\AuthManager;
use PHPUnit\Framework\TestCase;
use Tests\Support\InMemoryLogger;

class AuthRbacTest extends TestCase
{
    protected function setUp(): void
    {
        parent::setUp();
        AuthRbac::resetInstance();
        $_SESSION = [];
    }

    protected function tearDown(): void
    {
        AuthRbac::resetInstance();
        $_SESSION = [];
        parent::tearDown();
    }

    public function testGetInstanceReturnsSameInstance(): void
    {
        $instance1 = AuthRbac::getInstance();
        $instance2 = AuthRbac::getInstance();

        $this->assertSame($instance1, $instance2);
    }

    public function testResetInstanceClearsSingleton(): void
    {
        $instance1 = AuthRbac::getInstance();
        AuthRbac::resetInstance();
        $instance2 = AuthRbac::getInstance();

        $this->assertNotSame($instance1, $instance2);
    }

    public function testAuthReturnsAuthController(): void
    {
        $manager = AuthRbac::getInstance();

        $this->assertInstanceOf(Auth::class, $manager->auth());
    }

    public function testAuthIsLazyLoadedAndCached(): void
    {
        $manager = AuthRbac::getInstance();
        $auth1 = $manager->auth();
        $auth2 = $manager->auth();

        $this->assertSame($auth1, $auth2);
    }

    public function testGuardReturnsGuardController(): void
    {
        $manager = AuthRbac::getInstance();

        $this->assertInstanceOf(Guard::class, $manager->guard());
    }

    public function testGuardIsLazyLoadedAndCached(): void
    {
        $manager = AuthRbac::getInstance();
        $guard1 = $manager->guard();
        $guard2 = $manager->guard();

        $this->assertSame($guard1, $guard2);
    }

    public function testCsrfTokenDelegatesToCsrf(): void
    {
        $token = AuthRbac::csrfToken();

        $this->assertNotEmpty($token);
        $this->assertSame($token, $_SESSION['csrf_token']);
    }

    public function testCsrfVerifyDelegatesToCsrf(): void
    {
        $token = AuthRbac::csrfToken();

        $this->assertTrue(AuthRbac::csrfVerify($token));
        $this->assertFalse(AuthRbac::csrfVerify('bad-token'));
        $this->assertFalse(AuthRbac::csrfVerify(null));
    }

    public function testRateLimiterReturnsRateLimiter(): void
    {
        $manager = AuthRbac::getInstance();

        $this->assertInstanceOf(RateLimiter::class, $manager->rateLimiter());
    }

    public function testRateLimiterIsLazyLoadedAndCached(): void
    {
        $manager = AuthRbac::getInstance();
        $rl1 = $manager->rateLimiter();
        $rl2 = $manager->rateLimiter();

        $this->assertSame($rl1, $rl2);
    }

    public function testRateLimiterAcceptsParametersOnFirstCall(): void
    {
        $manager = AuthRbac::getInstance();
        $rateLimiter = $manager->rateLimiter(10, 1800);

        $this->assertInstanceOf(RateLimiter::class, $rateLimiter);
    }

    public function testRateLimiterWithDifferentParametersReturnsDistinctInstances(): void
    {
        $manager = AuthRbac::getInstance();
        $defaultLimiter = $manager->rateLimiter();
        $customLimiter = $manager->rateLimiter(10, 1800);

        $this->assertNotSame($defaultLimiter, $customLimiter);
        $this->assertSame($customLimiter, $manager->rateLimiter(10, 1800));
    }

    public function testRbacReturnsAuthManager(): void
    {
        $manager = AuthRbac::getInstance();

        $this->assertInstanceOf(AuthManager::class, $manager->rbac());
    }

    public function testRbacIsLazyLoadedAndCached(): void
    {
        $manager = AuthRbac::getInstance();
        $rbac1 = $manager->rbac();
        $rbac2 = $manager->rbac();

        $this->assertSame($rbac1, $rbac2);
    }

    public function testWakeupThrowsRuntimeException(): void
    {
        $this->expectException(\RuntimeException::class);
        $this->expectExceptionMessage('No se puede deserializar un singleton.');

        $manager = AuthRbac::getInstance();
        $manager->__wakeup();
    }

    public function testUnserializeThrowsRuntimeException(): void
    {
        $this->expectException(\RuntimeException::class);
        $this->expectExceptionMessage('No se puede deserializar un singleton.');

        $manager = AuthRbac::getInstance();
        $manager->__unserialize([]);
    }

    public function testAllComponentsAreDifferentInstances(): void
    {
        $manager = AuthRbac::getInstance();

        $this->assertNotSame($manager->auth(), $manager->guard());
        $this->assertNotSame($manager->auth(), $manager->rateLimiter());
        $this->assertNotSame($manager->auth(), $manager->rbac());
        $this->assertNotSame($manager->guard(), $manager->rateLimiter());
        $this->assertNotSame($manager->guard(), $manager->rbac());
        $this->assertNotSame($manager->rateLimiter(), $manager->rbac());
    }

    public function testLoggerReturnsLoggerInterface(): void
    {
        $manager = AuthRbac::getInstance();

        $this->assertInstanceOf(LoggerInterface::class, $manager->logger());
    }

    public function testSetLoggerPropagatesToExistingComponentsAndCsrfVerify(): void
    {
        $manager = AuthRbac::getInstance();
        // Instantiate components before calling setLogger()
        $auth = $manager->auth();
        $manager->guard();
        $rateLimiter = $manager->rateLimiter();
        $manager->rbac();

        $spy = new InMemoryLogger();
        $manager->setLogger($spy);

        $this->assertSame($spy, $manager->logger());

        $auth->logout();
        $this->assertTrue($spy->hasRecord('info', 'auth.logout'));

        $rateLimiter->recordAttempt('juan', '127.0.0.1', false);
        $this->assertTrue($spy->hasRecord('error', 'rate_limit.attempt_record_failed'));

        $this->assertFalse(AuthRbac::csrfVerify('invalid-token'));
        $this->assertTrue($spy->hasRecord('warning', 'csrf.verification_failed'));
    }
}
