<?php

declare(strict_types=1);

namespace Tests\Integration;

use PGDatabase\Dotenv;
use PGDatabase\Postgres;
use PhpAuth\Models\LoginAttempt;
use PhpAuth\Models\Permission;
use PhpAuth\Models\RememberToken;
use PhpAuth\Models\Role;
use PhpAuth\Models\User;
use PhpAuth\Models\UserSession;
use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\TestCase;

#[Group('integration')]
final class PostgresIntegrationTest extends TestCase
{
    private static bool $dbAvailable = false;
    private static string $prefix = '';

    private Role $roleModel;
    private Permission $permModel;
    private User $userModel;
    private LoginAttempt $attemptModel;
    private UserSession $sessionModel;
    private RememberToken $rememberModel;

    public static function setUpBeforeClass(): void
    {
        self::$prefix = 'it_' . bin2hex(random_bytes(4)) . '_';

        Postgres::reset();
        Dotenv::reset();

        $conn = @\pg_connect(Dotenv::connectionStringPg());
        if (!$conn instanceof \PgSql\Connection) {
            self::$dbAvailable = false;
            return;
        }

        $schemaPath = dirname(__DIR__, 2) . '/auth/schema.sql';
        $sql = file_get_contents($schemaPath);
        if ($sql !== false && trim($sql) !== '') {
            $res = @\pg_query($conn, $sql);
            if ($res instanceof \PgSql\Result) {
                \pg_free_result($res);
            }
        }
        \pg_close($conn);

        self::$dbAvailable = Postgres::isConnected();
    }

    protected function setUp(): void
    {
        if (!self::$dbAvailable) {
            $this->markTestSkipped('PostgreSQL no está disponible en este entorno.');
        }

        $this->roleModel = new Role();
        $this->permModel = new Permission();
        $this->userModel = new User();
        $this->attemptModel = new LoginAttempt();
        $this->sessionModel = new UserSession();
        $this->rememberModel = new RememberToken();
    }

    public static function tearDownAfterClass(): void
    {
        if (!self::$dbAvailable) {
            return;
        }

        $like = self::$prefix . '%';
        Postgres::fetchAllParams('DELETE FROM phpauth.login_attempts WHERE username LIKE $1', [$like]);
        Postgres::fetchAllParams('DELETE FROM phpauth.users WHERE username LIKE $1', [$like]);
        Postgres::fetchAllParams('DELETE FROM phpauth.roles WHERE name LIKE $1', [$like]);
        Postgres::fetchAllParams('DELETE FROM phpauth.permissions WHERE name LIKE $1', [$like]);
        Postgres::close();
    }

    public function testRoleAndPermissionCrud(): void
    {
        $roleName = self::$prefix . 'role_' . bin2hex(random_bytes(2));
        $renamedRole = $roleName . '_upd';
        $permName = self::$prefix . 'perm_' . bin2hex(random_bytes(2));
        $renamedPerm = $permName . '_upd';

        $roleId = $this->roleModel->create($roleName);
        $permId = $this->permModel->create($permName);
        $this->assertGreaterThan(0, $roleId);
        $this->assertGreaterThan(0, $permId);

        $this->assertTrue($this->roleModel->updateRole($roleId, $renamedRole));
        $this->assertTrue($this->permModel->updatePermission($permId, $renamedPerm));
        $this->assertNotNull($this->roleModel->findByName($renamedRole));
        $this->assertNotNull($this->permModel->findByName($renamedPerm));

        $this->assertTrue($this->roleModel->assignPermission($roleId, $permId));
        $perms = $this->roleModel->getPermissions($roleId);
        $this->assertSame([$renamedPerm], array_column($perms, 'name'));

        $this->assertTrue($this->roleModel->revokePermission($roleId, $permId));
        $this->assertSame([], $this->roleModel->getPermissions($roleId));

        $this->assertTrue($this->permModel->deletePermission($permId));
        $this->assertTrue($this->roleModel->deleteRole($roleId));
    }

    public function testUserHiddenColumnsAndExtendedRbacPrecedence(): void
    {
        $primaryRoleId = $this->roleModel->create(self::$prefix . 'primary');
        $extraRoleId = $this->roleModel->create(self::$prefix . 'extra');
        $permRoleId = $this->permModel->create(self::$prefix . 'from_role');
        $permExtraId = $this->permModel->create(self::$prefix . 'from_extra');
        $permDirectId = $this->permModel->create(self::$prefix . 'direct');

        $this->assertTrue($this->roleModel->assignPermission($primaryRoleId, $permRoleId));
        $this->assertTrue($this->roleModel->assignPermission($extraRoleId, $permExtraId));

        $username = self::$prefix . 'user';
        $email = $username . '@example.com';
        $hash = User::passwordToHash('StrongPass123');
        $userId = $this->userModel->createUser($username, $email, $hash, $primaryRoleId);
        $this->assertGreaterThan(0, $userId);

        // Model::find(), findByEmail() y listUsers() no exponen password_hash
        $found = $this->userModel->find($userId);
        $this->assertArrayNotHasKey('password_hash', $found);
        $byEmail = $this->userModel->findByEmail($email);
        $this->assertNotNull($byEmail);
        $this->assertArrayNotHasKey('password_hash', $byEmail);

        // findByIdWithPassword() sí incluye password_hash
        $withPwd = $this->userModel->findByIdWithPassword($userId);
        $this->assertNotNull($withPwd);
        $this->assertTrue(User::passwordHashVerify('StrongPass123', (string)$withPwd['password_hash']));

        // Múltiples roles y precedencia grant/deny
        $this->assertTrue($this->userModel->addRole($userId, $extraRoleId));
        $this->assertTrue($this->userModel->hasRole($userId, self::$prefix . 'primary'));
        $this->assertTrue($this->userModel->hasRole($userId, self::$prefix . 'extra'));
        $this->assertTrue($this->userModel->hasPermission($userId, self::$prefix . 'from_role'));
        $this->assertTrue($this->userModel->hasPermission($userId, self::$prefix . 'from_extra'));

        // Denegación explícita prevalece sobre el permiso heredado del rol
        $this->assertTrue($this->userModel->denyPermission($userId, $permRoleId));
        $this->assertFalse($this->userModel->hasPermission($userId, self::$prefix . 'from_role'));
        $this->assertTrue($this->userModel->revokeDirectPermission($userId, $permRoleId));
        $this->assertTrue($this->userModel->hasPermission($userId, self::$prefix . 'from_role'));

        // Grant directo
        $this->assertTrue($this->userModel->grantPermission($userId, $permDirectId));
        $this->assertTrue($this->userModel->hasPermission($userId, self::$prefix . 'direct'));

        // Desactivar usuario bloquea hasRole y hasPermission
        $this->assertTrue($this->userModel->setActive($userId, false));
        $this->assertFalse($this->userModel->hasRole($userId, self::$prefix . 'primary'));
        $this->assertFalse($this->userModel->hasPermission($userId, self::$prefix . 'direct'));

        $this->assertTrue($this->userModel->removeRole($userId, $extraRoleId));
    }

    public function testLoginAttemptActionIsolationAndRetryAfter(): void
    {
        $username = self::$prefix . 'ratelimit';
        $ip = '198.51.100.77';

        $this->assertTrue($this->attemptModel->record($username, $ip, false, 'login'));
        $this->assertTrue($this->attemptModel->record($username, $ip, false, 'login'));
        $this->assertTrue($this->attemptModel->record($username, $ip, false, 'register'));

        $this->assertSame(2, $this->attemptModel->countFailedByIp($ip, 900, 'login'));
        $this->assertSame(1, $this->attemptModel->countFailedByIp($ip, 900, 'register'));
        $this->assertSame(2, $this->attemptModel->countFailedByUsername($username, 900, 'login'));
        $this->assertGreaterThan(0, $this->attemptModel->getRetryAfterByIp($ip, 2, 900, 'login'));
        $this->assertSame(0, $this->attemptModel->getRetryAfterByIp($ip, 2, 900, 'register'));
    }

    public function testUserSessionsAndRememberTokensLifecycle(): void
    {
        $roleId = $this->roleModel->create(self::$prefix . 'sess_role');
        $username = self::$prefix . 'sess_user';
        $userId = $this->userModel->createUser(
            $username,
            $username . '@example.com',
            User::passwordToHash('StrongPass123'),
            $roleId
        );

        $hash1 = hash('sha256', self::$prefix . 'sid1');
        $hash2 = hash('sha256', self::$prefix . 'sid2');

        $this->assertGreaterThan(0, $this->sessionModel->create($userId, $hash1, '127.0.0.1', 'PHPUnit'));
        $this->assertTrue($this->sessionModel->touch($hash1));
        $this->assertTrue($this->sessionModel->rotateTokenHash($hash1, $hash2));
        $this->assertNull($this->sessionModel->findActiveByTokenHash($hash1));
        $this->assertNotNull($this->sessionModel->findActiveByTokenHash($hash2));
        $this->assertTrue($this->sessionModel->revoke($hash2));
        $this->assertFalse($this->sessionModel->touch($hash2));

        $selector = bin2hex(random_bytes(16));
        $validatorHash = hash('sha256', bin2hex(random_bytes(32)));
        $this->assertGreaterThan(0, $this->rememberModel->create($userId, $selector, $validatorHash, 3600));
        $this->assertNotNull($this->rememberModel->findValidBySelector($selector));
        $this->assertTrue($this->rememberModel->deleteBySelector($selector));
        $this->assertNull($this->rememberModel->findValidBySelector($selector));
    }
}
