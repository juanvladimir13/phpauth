<?php

namespace Tests\Controllers;

use PhpAuth\Controllers\Auth;
use PhpAuth\Models\User;
use PHPUnit\Framework\TestCase;
use Tests\Support\InMemoryLogger;

class AuthTest extends TestCase
{
    private Auth $auth;

    protected function setUp(): void
    {
        parent::setUp();
        $_SESSION = [];

        $this->auth = new Auth();
    }

    protected function tearDown(): void
    {
        $_SESSION = [];
        parent::tearDown();
    }

    public function testLogoutClearsSessionAndDestroys(): void
    {
        session_start();
        $_SESSION['user_id'] = 1;
        $_SESSION['username'] = 'testuser';

        $this->auth->logout();

        $this->assertEmpty($_SESSION);
    }

    public function testLoginReturnsFalseWhenUserNotFound(): void
    {
        $userMock = $this->createMock(User::class);
        $userMock->expects($this->once())
            ->method('findByUsername')
            ->with('nonexistent')
            ->willReturn(null);

        $this->auth = new Auth($userMock);

        $this->assertFalse($this->auth->login('nonexistent', 'password'));
    }

    public function testLoginReturnsFalseWithWrongPassword(): void
    {
        $userMock = $this->createMock(User::class);
        $userMock->expects($this->once())
            ->method('findByUsername')
            ->with('testuser')
            ->willReturn([
                'id' => 1,
                'username' => 'testuser',
                'password_hash' => password_hash('correct', PASSWORD_ARGON2ID),
                'role_name' => 'admin',
                'activo' => 't',
            ]);

        $this->auth = new Auth($userMock);

        $this->assertFalse($this->auth->login('testuser', 'wrong'));
    }

    public function testLoginReturnsFalseWhenUserIsInactiveStringFalse(): void
    {
        $password = 'correct-password';
        $userMock = $this->createMock(User::class);
        $userMock->expects($this->once())
            ->method('findByUsername')
            ->with('inactive')
            ->willReturn([
                'id' => 2,
                'username' => 'inactive',
                'password_hash' => password_hash($password, PASSWORD_ARGON2ID),
                'role_name' => 'cliente',
                'activo' => 'f',
            ]);
        $userMock->expects($this->never())->method('updateLastAccess');

        $this->auth = new Auth($userMock);

        $this->assertFalse($this->auth->login('inactive', $password));
        $this->assertArrayNotHasKey('user_id', $_SESSION);
    }

    public function testLoginReturnsFalseWhenUserIsInactiveBoolFalse(): void
    {
        $password = 'correct-password';
        $userMock = $this->createMock(User::class);
        $userMock->expects($this->once())
            ->method('findByUsername')
            ->with('inactive')
            ->willReturn([
                'id' => 2,
                'username' => 'inactive',
                'password_hash' => password_hash($password, PASSWORD_ARGON2ID),
                'role_name' => 'cliente',
                'activo' => false,
            ]);
        $userMock->expects($this->never())->method('updateLastAccess');

        $this->auth = new Auth($userMock);

        $this->assertFalse($this->auth->login('inactive', $password));
        $this->assertArrayNotHasKey('user_id', $_SESSION);
    }

    public function testLoginReturnsTrueWithValidCredentials(): void
    {
        session_start();
        $_SESSION['csrf_token'] = 'old-token';
        $password = 'correct-password';

        $userMock = $this->createMock(User::class);
        $userMock->expects($this->once())
            ->method('findByUsername')
            ->with('testuser')
            ->willReturn([
                'id' => '1',
                'username' => 'testuser',
                'password_hash' => password_hash($password, PASSWORD_ARGON2ID),
                'role_name' => 'admin',
                'activo' => 't',
            ]);
        $userMock->expects($this->once())
            ->method('updateLastAccess')
            ->with(1)
            ->willReturn(true);

        $this->auth = new Auth($userMock);

        $result = $this->auth->login('testuser', $password);

        $this->assertTrue($result);
        $this->assertSame(1, $_SESSION['user_id']);
        $this->assertSame('testuser', $_SESSION['username']);
        $this->assertSame('admin', $_SESSION['role']);
        $this->assertArrayNotHasKey('csrf_token', $_SESSION);
    }

    public function testRegisterDelegatesToUserModel(): void
    {
        $userMock = $this->createMock(User::class);
        $userMock->expects($this->once())
            ->method('createUser')
            ->with(
                $this->equalTo('newuser'),
                $this->equalTo('new@example.com'),
                $this->callback(function (string $hash): bool {
                    return password_verify('Str0ng!Secret#1', $hash);
                }),
                $this->equalTo(2)
            )
            ->willReturn(5);

        $this->auth = new Auth($userMock);

        $result = $this->auth->register('newuser', 'new@example.com', 'Str0ng!Secret#1', 2);

        $this->assertTrue($result);
    }

    public function testRegisterReturnsFalseWhenUserCreationFails(): void
    {
        $userMock = $this->createMock(User::class);
        $userMock->expects($this->once())
            ->method('createUser')
            ->willReturn(0);

        $this->auth = new Auth($userMock);

        $result = $this->auth->register('failuser', 'fail@example.com', 'Str0ng!Secret#1', 1);

        $this->assertFalse($result);
    }

    public function testRegisterReturnsFalseWhenInputInvalid(): void
    {
        $userMock = $this->createMock(User::class);
        $userMock->expects($this->never())->method('createUser');

        $this->auth = new Auth($userMock);

        $this->assertFalse($this->auth->register('', 'valid@example.com', 'secret123', 1));
        $this->assertFalse($this->auth->register(str_repeat('a', 51), 'valid@example.com', 'secret123', 1));
        $this->assertFalse($this->auth->register('validuser', 'not-an-email', 'secret123', 1));
        $this->assertFalse($this->auth->register('validuser', 'valid@example.com', '', 1));
        $this->assertFalse($this->auth->register('validuser', 'valid@example.com', 'secret123', 0));
    }

    public function testUpdateUserReturnsFalseWhenDataIsEmpty(): void
    {
        $result = $this->auth->updateUser(1, ['invalid_field' => 'val']);
        $this->assertFalse($result);
    }

    public function testUpdateUserReturnsFalseWhenDataInvalid(): void
    {
        $userMock = $this->createMock(User::class);
        $userMock->expects($this->never())->method('updateUser');

        $this->auth = new Auth($userMock);

        $this->assertFalse($this->auth->updateUser(1, ['username' => '']));
        $this->assertFalse($this->auth->updateUser(1, ['email' => 'invalid']));
        $this->assertFalse($this->auth->updateUser(1, ['celular' => str_repeat('1', 16)]));
        $this->assertFalse($this->auth->updateUser(1, ['activo' => 'yes']));
    }

    public function testUpdateUserReturnsFalseWhenUserNotFound(): void
    {
        $userMock = $this->createMock(User::class);
        $userMock->expects($this->once())
            ->method('find')
            ->with(1)
            ->willReturn([]);

        $this->auth = new Auth($userMock);

        $result = $this->auth->updateUser(1, ['username' => 'newname']);
        $this->assertFalse($result);
    }

    public function testUpdateUserReturnsFalseWhenUserNotEditable(): void
    {
        $userMock = $this->createMock(User::class);
        $userMock->expects($this->once())
            ->method('find')
            ->with(1)
            ->willReturn(['id' => 1, 'username' => 'oldname', 'editable' => 'f']);
        $userMock->expects($this->never())->method('updateUser');

        $this->auth = new Auth($userMock);

        $result = $this->auth->updateUser(1, ['username' => 'newname']);
        $this->assertFalse($result);
    }

    public function testUpdateUserReturnsTrueWhenUserUpdated(): void
    {
        $userMock = $this->createMock(User::class);
        $userMock->expects($this->once())
            ->method('find')
            ->with(1)
            ->willReturn(['id' => 1, 'username' => 'oldname', 'editable' => 't']);
        $userMock->expects($this->once())
            ->method('updateUser')
            ->with(1, ['username' => 'newname'])
            ->willReturn(true);

        $this->auth = new Auth($userMock);

        $result = $this->auth->updateUser(1, ['username' => 'newname']);
        $this->assertTrue($result);
    }

    public function testUpdateUserReturnsFalseWhenModelFails(): void
    {
        $userMock = $this->createMock(User::class);
        $userMock->expects($this->once())
            ->method('find')
            ->with(1)
            ->willReturn(['id' => 1, 'username' => 'oldname', 'editable' => 't']);
        $userMock->expects($this->once())
            ->method('updateUser')
            ->with(1, ['username' => 'newname'])
            ->willReturn(false);

        $this->auth = new Auth($userMock);

        $result = $this->auth->updateUser(1, ['username' => 'newname']);
        $this->assertFalse($result);
    }

    public function testUpdatePasswordReturnsFalseWhenUserNotFound(): void
    {
        $userMock = $this->createMock(User::class);
        $userMock->expects($this->once())
            ->method('findByIdWithPassword')
            ->with(1)
            ->willReturn(null);

        $this->auth = new Auth($userMock);

        $result = $this->auth->updatePassword(1, 'old', 'N3w!Pass#2026');
        $this->assertFalse($result);
    }

    public function testUpdatePasswordReturnsFalseWhenNewPasswordEmpty(): void
    {
        $userMock = $this->createMock(User::class);
        $userMock->expects($this->never())->method('findByIdWithPassword');
        $userMock->expects($this->never())->method('updatePassword');

        $this->auth = new Auth($userMock);

        $this->assertFalse($this->auth->updatePassword(1, 'old', ''));
    }

    public function testUpdatePasswordReturnsFalseWhenNewPasswordTooShort(): void
    {
        $userMock = $this->createMock(User::class);
        $userMock->expects($this->never())->method('findByIdWithPassword');
        $userMock->expects($this->never())->method('updatePassword');

        $this->auth = new Auth($userMock);

        $this->assertFalse($this->auth->updatePassword(1, 'old', 'short'));
    }

    public function testUpdatePasswordReturnsFalseWhenOldPasswordIncorrect(): void
    {
        $userMock = $this->createMock(User::class);
        $userMock->expects($this->once())
            ->method('findByIdWithPassword')
            ->with(1)
            ->willReturn(['id' => 1, 'password_hash' => password_hash('correct', PASSWORD_ARGON2ID)]);

        $this->auth = new Auth($userMock);

        $result = $this->auth->updatePassword(1, 'wrong', 'N3w!Pass#2026');
        $this->assertFalse($result);
    }

    public function testUpdatePasswordReturnsTrueWhenPasswordUpdated(): void
    {
        $userMock = $this->createMock(User::class);
        $userMock->expects($this->once())
            ->method('findByIdWithPassword')
            ->with(1)
            ->willReturn(['id' => 1, 'password_hash' => password_hash('old', PASSWORD_ARGON2ID)]);
        $userMock->expects($this->once())
            ->method('updatePassword')
            ->with(
                $this->equalTo(1),
                $this->callback(function (string $hash): bool {
                    return password_verify('N3w!Pass#2026', $hash);
                })
            )
            ->willReturn(true);

        $this->auth = new Auth($userMock);

        $result = $this->auth->updatePassword(1, 'old', 'N3w!Pass#2026');
        $this->assertTrue($result);
    }

    public function testUpdatePasswordReturnsFalseWhenModelFails(): void
    {
        $userMock = $this->createMock(User::class);
        $userMock->expects($this->once())
            ->method('findByIdWithPassword')
            ->with(1)
            ->willReturn(['id' => 1, 'password_hash' => password_hash('old', PASSWORD_ARGON2ID)]);
        $userMock->expects($this->once())
            ->method('updatePassword')
            ->willReturn(false);

        $this->auth = new Auth($userMock);

        $result = $this->auth->updatePassword(1, 'old', 'N3w!Pass#2026');
        $this->assertFalse($result);
    }

    public function testAuthLogsKeyEventsWithoutLeakingPasswords(): void
    {
        if (session_status() === PHP_SESSION_NONE) {
            session_start();
        }
        $logger = new InMemoryLogger();
        $password = 'Sup3r!Secret#2026';

        $userMock = $this->createMock(User::class);
        $userMock->method('findByUsername')
            ->willReturn([
                'id' => '9',
                'username' => 'maria',
                'password_hash' => password_hash($password, PASSWORD_ARGON2ID),
                'role_name' => 'admin',
                'activo' => 't',
            ]);
        $userMock->method('updateLastAccess')->willReturn(true);
        $userMock->method('createUser')->willReturn(10);
        $userMock->method('find')->willReturn([
            'id' => 9,
            'username' => 'maria',
            'editable' => 't',
        ]);
        $userMock->method('findByIdWithPassword')->willReturn([
            'id' => 9,
            'username' => 'maria',
            'password_hash' => password_hash($password, PASSWORD_ARGON2ID),
            'editable' => 't',
        ]);
        $userMock->method('updateUser')->willReturn(true);
        $userMock->method('updatePassword')->willReturn(true);

        $auth = new Auth($userMock, $logger);

        $this->assertTrue($auth->login('maria', $password));
        $this->assertFalse($auth->login('maria', 'wrong-pass'));
        $this->assertTrue($auth->register('maria2', 'maria2@example.com', $password, 2));
        $this->assertTrue($auth->updateUser(9, ['username' => 'maria_new']));
        $this->assertTrue($auth->updatePassword(9, $password, 'N3w!Secret#2026'));
        $auth->logout();

        $this->assertTrue($logger->hasRecord('info', 'auth.login.success'));
        $this->assertTrue($logger->hasRecord('warning', 'auth.login.failed'));
        $this->assertTrue($logger->hasRecord('info', 'auth.register.success'));
        $this->assertTrue($logger->hasRecord('info', 'auth.user.updated'));
        $this->assertTrue($logger->hasRecord('notice', 'auth.password.updated'));
        $this->assertTrue($logger->hasRecord('info', 'auth.logout'));

        $encoded = (string)json_encode($logger->records());
        $this->assertStringNotContainsString($password, $encoded);
        $this->assertStringNotContainsString('wrong-pass', $encoded);
        $this->assertStringNotContainsString('N3w!Secret#2026', $encoded);
    }

    public function testAdminUpdateUserAllowsRoleIdAndDeactivationRevokesSessions(): void
    {
        $userMock = $this->createMock(User::class);
        $userMock->expects($this->once())
            ->method('find')
            ->with(4)
            ->willReturn(['id' => 4, 'username' => 'luis', 'editable' => 't']);
        $userMock->expects($this->once())
            ->method('updateUser')
            ->with(4, ['role_id' => 2, 'activo' => false])
            ->willReturn(true);

        $sessionMock = $this->createMock(\PhpAuth\Models\UserSession::class);
        $sessionMock->expects($this->once())->method('revokeAllForUser')->with(4)->willReturn(2);

        $rememberMock = $this->createMock(\PhpAuth\Controllers\RememberMe::class);
        $rememberMock->expects($this->once())->method('forgetAllForUser')->with(4)->willReturn(1);

        $auth = new Auth($userMock, new InMemoryLogger(), null, $sessionMock, $rememberMock);
        $this->assertTrue($auth->adminUpdateUser(4, ['role_id' => 2, 'activo' => false]));
    }

    public function testLogoutAllDevicesRevokesSessionsAndRememberTokens(): void
    {
        $sessionMock = $this->createMock(\PhpAuth\Models\UserSession::class);
        $sessionMock->expects($this->once())->method('revokeAllForUser')->with(3)->willReturn(1);

        $rememberMock = $this->createMock(\PhpAuth\Controllers\RememberMe::class);
        $rememberMock->expects($this->once())->method('forgetAllForUser')->with(3)->willReturn(1);

        $auth = new Auth($this->createMock(User::class), new InMemoryLogger(), null, $sessionMock, $rememberMock);
        $this->assertTrue($auth->logoutAllDevices(3));
        $this->assertFalse($auth->logoutAllDevices(0));
    }

    public function testRefreshSessionUserUpdatesSession(): void
    {
        $userMock = $this->createMock(User::class);
        $userMock->expects($this->once())
            ->method('find')
            ->with(8)
            ->willReturn(['id' => 8, 'username' => 'sofia_new']);
        $userMock->expects($this->once())
            ->method('findByUsername')
            ->with('sofia_new')
            ->willReturn(['id' => 8, 'username' => 'sofia_new', 'role_name' => 'editor']);

        $auth = new Auth($userMock);
        $result = $auth->refreshSessionUser(8);

        $this->assertNotNull($result);
        $this->assertSame('sofia_new', $_SESSION['username']);
        $this->assertSame('editor', $_SESSION['role']);
    }

    public function testUpdateUserRejectsPrivilegedFields(): void
    {
        $userMock = $this->createMock(User::class);
        $userMock->expects($this->never())->method('updateUser');

        $auth = new Auth($userMock);
        $this->assertFalse($auth->updateUser(4, ['activo' => false]));
        $this->assertFalse($auth->updateUser(4, ['editable' => false]));
        $this->assertFalse($auth->updateUser(4, ['role_id' => 1]));
    }

    public function testLoginRejectsOverlongPassword(): void
    {
        $userMock = $this->createMock(User::class);
        $userMock->expects($this->never())->method('findByUsername');

        $auth = new Auth($userMock);
        $this->assertFalse($auth->login('juan', str_repeat('a', 1025)));
    }

    public function testUpdatePasswordRejectsSamePassword(): void
    {
        $userMock = $this->createMock(User::class);
        $userMock->expects($this->never())->method('findByIdWithPassword');

        $auth = new Auth($userMock);
        $this->assertFalse($auth->updatePassword(4, 'Str0ng!Pass2026', 'Str0ng!Pass2026'));
    }

    public function testRefreshSessionUserStripsPasswordHash(): void
    {
        $userMock = $this->createMock(User::class);
        $userMock->expects($this->once())
            ->method('find')
            ->with(8)
            ->willReturn(['id' => 8, 'username' => 'sofia']);
        $userMock->expects($this->once())
            ->method('findByUsername')
            ->with('sofia')
            ->willReturn([
                'id' => 8,
                'username' => 'sofia',
                'role_name' => 'editor',
                'password_hash' => '$argon2id$secret',
            ]);

        $auth = new Auth($userMock);
        $result = $auth->refreshSessionUser(8);

        $this->assertNotNull($result);
        $this->assertArrayNotHasKey('password_hash', $result);
    }

    public function testAdminUpdateUserAllowsUpdatingNonEditableUser(): void
    {
        $userMock = $this->createMock(User::class);
        $userMock->expects($this->once())
            ->method('find')
            ->with(5)
            ->willReturn(['id' => 5, 'username' => 'system_user', 'editable' => 'f']);
        $userMock->expects($this->once())
            ->method('updateUser')
            ->with(5, ['role_id' => 2])
            ->willReturn(true);

        $auth = new Auth($userMock);
        $this->assertTrue($auth->adminUpdateUser(5, ['role_id' => 2]));
    }

    public function testUpdatePasswordRejectsInactiveUser(): void
    {
        $userMock = $this->createMock(User::class);
        $userMock->expects($this->once())
            ->method('findByIdWithPassword')
            ->with(6)
            ->willReturn([
                'id' => 6,
                'activo' => 'f',
                'password_hash' => password_hash('Old!Pass#2026', PASSWORD_ARGON2ID),
            ]);
        $userMock->expects($this->never())->method('updatePassword');

        $auth = new Auth($userMock);
        $this->assertFalse($auth->updatePassword(6, 'Old!Pass#2026', 'N3w!Pass#2026'));
    }
}
