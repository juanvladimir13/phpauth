<?php

namespace Tests\Controllers;

use PhpAuth\Controllers\RememberMe;
use PhpAuth\Models\RememberToken;
use PhpAuth\Models\User;
use PHPUnit\Framework\TestCase;
use Tests\Support\InMemoryLogger;

class RememberMeTest extends TestCase
{
    public function testIssueCreatesHashedTokenAndReturnsCookieValue(): void
    {
        $logger = new InMemoryLogger();
        $tokenModel = $this->createMock(RememberToken::class);
        $tokenModel->expects($this->once())
            ->method('create')
            ->with(
                7,
                $this->callback(fn (string $s): bool => strlen($s) === 32 && ctype_xdigit($s)),
                $this->callback(fn (string $h): bool => strlen($h) === 64 && ctype_xdigit($h)),
                3600
            )
            ->willReturn(1);

        $rememberMe = new RememberMe($tokenModel, $this->createMock(User::class), $logger, 3600);
        $cookie = $rememberMe->issue(7);

        $this->assertNotNull($cookie);
        $this->assertStringContainsString(':', $cookie);
        $this->assertTrue($logger->hasRecord('info', 'remember_me.issued'));
    }

    public function testConsumeRotatesValidTokenAndReturnsUser(): void
    {
        $selector = str_repeat('a', 32);
        $validator = str_repeat('b', 64);
        $cookie = $selector . ':' . $validator;

        $tokenModel = $this->createMock(RememberToken::class);
        $tokenModel->expects($this->once())
            ->method('findValidBySelector')
            ->with($selector)
            ->willReturn([
                'user_id' => 5,
                'selector' => $selector,
                'validator_hash' => hash('sha256', $validator),
            ]);
        $tokenModel->expects($this->once())->method('deleteBySelector')->with($selector)->willReturn(true);
        $tokenModel->expects($this->once())->method('create')->willReturn(2);

        $userModel = $this->createMock(User::class);
        $userModel->expects($this->once())
            ->method('find')
            ->with(5)
            ->willReturn(['id' => 5, 'username' => 'ana', 'activo' => 't']);

        $rememberMe = new RememberMe($tokenModel, $userModel, new InMemoryLogger(), 3600);
        $user = $rememberMe->consume($cookie);

        $this->assertNotNull($user);
        $this->assertSame('ana', $user['username']);
    }

    public function testConsumeRevokesAllTokensForUserOnValidatorMismatch(): void
    {
        $selector = str_repeat('c', 32);
        $cookie = $selector . ':' . str_repeat('d', 64);

        $tokenModel = $this->createMock(RememberToken::class);
        $tokenModel->expects($this->once())
            ->method('findValidBySelector')
            ->with($selector)
            ->willReturn([
                'user_id' => 5,
                'selector' => $selector,
                'validator_hash' => hash('sha256', str_repeat('e', 64)),
            ]);
        $tokenModel->expects($this->once())->method('deleteAllForUser')->with(5)->willReturn(2);

        $logger = new InMemoryLogger();
        $rememberMe = new RememberMe($tokenModel, $this->createMock(User::class), $logger, 3600);

        $this->assertNull($rememberMe->consume($cookie));
        $this->assertTrue($logger->hasRecord('alert', 'remember_me.token_theft_suspected'));
    }

    public function testForgetAllForUserDelegatesToModel(): void
    {
        $tokenModel = $this->createMock(RememberToken::class);
        $tokenModel->expects($this->once())->method('deleteAllForUser')->with(9)->willReturn(3);

        $rememberMe = new RememberMe($tokenModel, $this->createMock(User::class));
        $this->assertSame(3, $rememberMe->forgetAllForUser(9));
    }

    public function testForgetClearsCookieSuperglobalEvenWhenHeadersSent(): void
    {
        $_COOKIE[RememberMe::COOKIE_NAME] = str_repeat('a', 32) . ':' . str_repeat('b', 64);

        $tokenModel = $this->createMock(RememberToken::class);
        $tokenModel->expects($this->once())
            ->method('deleteBySelector')
            ->with(str_repeat('a', 32))
            ->willReturn(true);

        $rememberMe = new RememberMe($tokenModel, $this->createMock(User::class));
        $rememberMe->forget();

        $this->assertArrayNotHasKey(RememberMe::COOKIE_NAME, $_COOKIE);
    }

    public function testForgetAllForOtherUserDoesNotClearCurrentCookie(): void
    {
        $_SESSION['user_id'] = 1;
        $_COOKIE[RememberMe::COOKIE_NAME] = str_repeat('f', 32) . ':' . str_repeat('0', 64);

        $tokenModel = $this->createMock(RememberToken::class);
        $tokenModel->expects($this->once())->method('deleteAllForUser')->with(2)->willReturn(1);

        $rememberMe = new RememberMe($tokenModel, $this->createMock(User::class));
        $this->assertSame(1, $rememberMe->forgetAllForUser(2));
        $this->assertArrayHasKey(RememberMe::COOKIE_NAME, $_COOKIE);

        unset($_COOKIE[RememberMe::COOKIE_NAME], $_SESSION['user_id']);
    }
}
