<?php

namespace Tests\Controllers;

use PhpAuth\Controllers\Guard;
use PhpAuth\Models\User;
use PHPUnit\Framework\TestCase;
use Tests\Support\InMemoryLogger;

class GuardTest extends TestCase
{
    /** @var array{status: int, redirect: ?string, body: ?string}|null */
    private ?array $captured = null;

    protected function setUp(): void
    {
        parent::setUp();
        $_SESSION = [];
        unset($_SERVER['HTTP_ACCEPT']);
        $this->captured = null;
    }

    protected function tearDown(): void
    {
        $_SESSION = [];
        unset($_SERVER['HTTP_ACCEPT']);
        parent::tearDown();
    }

    private function makeGuard(User $userMock): Guard
    {
        return new Guard(
            $userMock,
            function (int $status, ?string $redirect, ?string $body): void {
                $this->captured = [
                    'status' => $status,
                    'redirect' => $redirect,
                    'body' => $body,
                ];
            }
        );
    }

    public function testRequireLoginDoesNothingWhenUserIsLoggedInAndActive(): void
    {
        $_SESSION['user_id'] = 1;

        $userMock = $this->createMock(User::class);
        $userMock->expects($this->once())->method('isActive')->with(1)->willReturn(true);

        $guard = $this->makeGuard($userMock);
        $guard->requireLogin();

        $this->assertNull($this->captured);
    }

    public function testRequireLoginRedirectsToDefaultLoginPhp(): void
    {
        $userMock = $this->createMock(User::class);
        $guard = $this->makeGuard($userMock);

        $guard->requireLogin();

        $this->assertSame(401, $this->captured['status'] ?? null);
        $this->assertSame('/login.php', $this->captured['redirect'] ?? null);
        $this->assertNull($this->captured['body'] ?? null);
    }

    public function testRequireLoginUsesCustomRedirectUrl(): void
    {
        $userMock = $this->createMock(User::class);
        $guard = $this->makeGuard($userMock);

        $guard->requireLogin('/custom/login.php');

        $this->assertSame(401, $this->captured['status'] ?? null);
        $this->assertSame('/custom/login.php', $this->captured['redirect'] ?? null);
    }

    public function testRequireLoginDeniesInactiveUser(): void
    {
        $_SESSION['user_id'] = 7;

        $userMock = $this->createMock(User::class);
        $userMock->expects($this->once())->method('isActive')->with(7)->willReturn(false);

        $guard = $this->makeGuard($userMock);
        $guard->requireLogin();

        $this->assertSame(401, $this->captured['status'] ?? null);
        $this->assertSame('/login.php', $this->captured['redirect'] ?? null);
    }

    public function testRequireLoginReturns401JsonForApiRequest(): void
    {
        $_SERVER['HTTP_ACCEPT'] = 'application/json';
        $userMock = $this->createMock(User::class);
        $guard = $this->makeGuard($userMock);

        $guard->requireLogin();

        $this->assertSame(401, $this->captured['status'] ?? null);
        $this->assertNull($this->captured['redirect'] ?? null);
        $this->assertSame('{"error":"No autorizado"}', $this->captured['body'] ?? null);
    }

    public function testRequireRoleDoesNothingWhenUserHasCorrectRoleInDatabase(): void
    {
        $_SESSION['user_id'] = 1;
        $_SESSION['role'] = 'cliente'; // Obsoleto en sesión, BD manda

        $userMock = $this->createMock(User::class);
        $userMock->expects($this->once())->method('isActive')->with(1)->willReturn(true);
        $userMock->expects($this->once())->method('hasRole')->with(1, 'admin')->willReturn(true);

        $guard = $this->makeGuard($userMock);
        $guard->requireRole('admin');

        $this->assertNull($this->captured);
    }

    public function testRequireRoleDeniesEvenWhenSessionRoleMatchesStaleValue(): void
    {
        $_SESSION['user_id'] = 1;
        $_SESSION['role'] = 'admin';

        $userMock = $this->createMock(User::class);
        $userMock->expects($this->once())->method('isActive')->with(1)->willReturn(true);
        $userMock->expects($this->once())->method('hasRole')->with(1, 'admin')->willReturn(false);

        $guard = $this->makeGuard($userMock);
        $guard->requireRole('admin', '/denied.php');

        $this->assertSame(403, $this->captured['status'] ?? null);
        $this->assertSame('/denied.php', $this->captured['redirect'] ?? null);
    }

    public function testRequireRoleReturns403WithApiRequestWithoutLeakingRole(): void
    {
        $_SESSION['user_id'] = 1;
        $_SERVER['HTTP_ACCEPT'] = 'APPLICATION/JSON';

        $userMock = $this->createMock(User::class);
        $userMock->expects($this->once())->method('isActive')->with(1)->willReturn(true);
        $userMock->expects($this->once())->method('hasRole')->with(1, 'super<admin>')->willReturn(false);

        $guard = $this->makeGuard($userMock);
        $guard->requireRole('super<admin>');

        $this->assertSame(403, $this->captured['status'] ?? null);
        $this->assertNull($this->captured['redirect'] ?? null);
        $this->assertSame('{"error":"Acceso denegado. Rol insuficiente."}', $this->captured['body'] ?? null);
    }

    public function testRequireCanDoesNothingWhenUserHasPermission(): void
    {
        $_SESSION['user_id'] = 1;

        $userMock = $this->createMock(User::class);
        $userMock->expects($this->once())->method('isActive')->with(1)->willReturn(true);
        $userMock->expects($this->once())
            ->method('hasPermission')
            ->with(1, 'view_dashboard')
            ->willReturn(true);

        $guard = $this->makeGuard($userMock);
        $guard->requireCan('view_dashboard');

        $this->assertNull($this->captured);
    }

    public function testRequireCanReturns403WhenPermissionMissing(): void
    {
        $_SESSION['user_id'] = 1;
        $_SERVER['HTTP_ACCEPT'] = 'application/json';

        $userMock = $this->createMock(User::class);
        $userMock->expects($this->once())->method('isActive')->with(1)->willReturn(true);
        $userMock->expects($this->once())
            ->method('hasPermission')
            ->with(1, 'manage_users')
            ->willReturn(false);

        $guard = $this->makeGuard($userMock);
        $guard->requireCan('manage_users');

        $this->assertSame(403, $this->captured['status'] ?? null);
        $this->assertSame('{"error":"Acceso denegado. Falta permiso."}', $this->captured['body'] ?? null);
    }

    public function testRequireCanRedirectsUnauthenticatedToLoginRedirectUrl(): void
    {
        $userMock = $this->createMock(User::class);
        $guard = $this->makeGuard($userMock);

        $guard->requireCan('view_dashboard', '/forbidden.php', '/login.php');

        $this->assertSame(401, $this->captured['status'] ?? null);
        $this->assertSame('/login.php', $this->captured['redirect'] ?? null);
    }

    public function testSanitizeRedirectUrlRejectsOpenRedirectsAndTraversal(): void
    {
        $userMock = $this->createMock(User::class);
        $guard = $this->makeGuard($userMock);

        $maliciousUrls = [
            '//evil.com',
            '///evil.com',
            'https://evil.com',
            '/../secret',
            "/login\r\nHeader: x",
        ];

        foreach ($maliciousUrls as $url) {
            $this->captured = null;
            $guard->requireLogin($url);
            $this->assertNotNull($this->captured, "Expected denial for URL: {$url}");
            $this->assertSame('/login.php', $this->captured['redirect'], "Failed for URL: {$url}");
        }
    }

    public function testIsJsonRequestIsCaseInsensitive(): void
    {
        $_SERVER['HTTP_ACCEPT'] = 'text/html, APPLICATION/JSON;q=0.9';
        $this->assertTrue(Guard::isJsonRequest());

        $_SERVER['HTTP_ACCEPT'] = 'text/html';
        $this->assertFalse(Guard::isJsonRequest());
    }

    public function testLogsAccessDeniedAndOpenRedirectBlocked(): void
    {
        $logger = new InMemoryLogger();
        $userMock = $this->createMock(User::class);
        $guard = new Guard(
            $userMock,
            function (int $status, ?string $redirect, ?string $body): void {
                $this->captured = ['status' => $status, 'redirect' => $redirect, 'body' => $body];
            },
            $logger
        );

        $guard->requireLogin('//evil.com');

        $this->assertTrue($logger->hasRecord('warning', 'guard.open_redirect_blocked'));
        $this->assertTrue($logger->hasRecord('warning', 'guard.access_denied'));
    }

    public function testNonBlockingBooleanHelpers(): void
    {
        $_SESSION['user_id'] = 5;

        $userMock = $this->createMock(User::class);
        $userMock->method('isActive')->with(5)->willReturn(true);
        $userMock->method('hasRole')->willReturnMap([
            [5, 'admin', false],
            [5, 'editor', true],
        ]);
        $userMock->method('hasPermission')->willReturnMap([
            [5, 'edit_post', true],
            [5, 'delete_post', false],
        ]);

        $guard = $this->makeGuard($userMock);

        $this->assertTrue($guard->check());
        $this->assertFalse($guard->hasRole('admin'));
        $this->assertTrue($guard->hasAnyRole(['admin', 'editor']));
        $this->assertTrue($guard->can('edit_post'));
        $this->assertTrue($guard->canAny(['delete_post', 'edit_post']));
        $this->assertFalse($guard->canAll(['edit_post', 'delete_post']));
    }

    public function testRequireAnyRoleAndPermissionsMiddleware(): void
    {
        $_SESSION['user_id'] = 5;
        $_SERVER['HTTP_ACCEPT'] = 'application/json';

        $userMock = $this->createMock(User::class);
        $userMock->method('isActive')->with(5)->willReturn(true);
        $userMock->method('hasRole')->willReturn(false);
        $userMock->method('hasPermission')->willReturnMap([
            [5, 'edit_post', true],
            [5, 'delete_post', false],
        ]);

        $guard = $this->makeGuard($userMock);

        $guard->requireAnyRole(['admin', 'superadmin']);
        $this->assertSame(403, $this->captured['status'] ?? null);

        $this->captured = null;
        $guard->requireAnyPermission(['delete_post', 'edit_post']);
        $this->assertNull($this->captured);

        $guard->requireAllPermissions(['edit_post', 'delete_post']);
        $this->assertNotNull($this->captured);
        $this->assertSame(403, $this->captured['status']);
    }
}
