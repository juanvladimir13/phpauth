<?php

namespace Tests\Rbac;

use PhpAuth\Models\Permission;
use PhpAuth\Models\Role;
use PhpAuth\Models\User;
use PhpAuth\Rbac\AuthManager;
use PHPUnit\Framework\TestCase;
use Tests\Support\InMemoryLogger;

class AuthManagerTest extends TestCase
{
    public function testGetRoleModelReturnsRoleInstance(): void
    {
        $roleMock = $this->createMock(Role::class);
        $manager = new AuthManager(roleModel: $roleMock);

        $this->assertSame($roleMock, $manager->getRoleModel());
    }

    public function testGetPermModelReturnsPermissionInstance(): void
    {
        $permMock = $this->createMock(Permission::class);
        $manager = new AuthManager(permModel: $permMock);

        $this->assertSame($permMock, $manager->getPermModel());
    }

    public function testGetUserModelReturnsUserInstance(): void
    {
        $userMock = $this->createMock(User::class);
        $manager = new AuthManager(userModel: $userMock);

        $this->assertSame($userMock, $manager->getUserModel());
    }

    public function testSeedThrowsExceptionWhenYamlFileNotFound(): void
    {
        $manager = new AuthManager();

        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessage('El archivo YAML no existe');

        $manager->seed('non_existent.yml');
    }

    public function testSeedThrowsExceptionWhenYamlParseFails(): void
    {
        if (!function_exists('yaml_parse_file')) {
            $this->markTestSkipped('yaml extension not installed');
        }

        $tempFile = tempnam(sys_get_temp_dir(), 'invalid_yaml');
        file_put_contents($tempFile, "invalid: \t yaml: { content");

        $manager = new AuthManager();

        $this->expectException(\RuntimeException::class);
        $this->expectExceptionMessage('No se pudo parsear el archivo YAML o el formato es incorrecto.');

        try {
            @$manager->seed($tempFile);
        } finally {
            unlink($tempFile);
        }
    }

    public function testSeedCreatesPermissionsRolesAndUsersIncludingEmptyRole(): void
    {
        $tempFile = tempnam(sys_get_temp_dir(), 'valid_rbac_');
        $yaml = <<<YAML
permissions:
  - view_dashboard
roles:
  admin:
    - view_dashboard
  cliente: []
users:
  - username: juan_admin
    email: juan@example.com
    password: secret123
    role: admin
YAML;
        file_put_contents($tempFile, $yaml);

        $permMock = $this->createMock(Permission::class);
        $permMock->expects($this->once())->method('findByName')->with('view_dashboard')->willReturn(null);
        $permMock->expects($this->once())->method('create')->with('view_dashboard')->willReturn(10);

        $roleMock = $this->createMock(Role::class);
        $roleMock->expects($this->exactly(2))
            ->method('findByName')
            ->willReturn(null);
        $roleMock->expects($this->exactly(2))
            ->method('create')
            ->willReturnCallback(static fn (string $name): int => $name === 'admin' ? 1 : 2);
        $roleMock->expects($this->exactly(2))
            ->method('getPermissions')
            ->willReturn([]);
        $roleMock->expects($this->once())
            ->method('assignPermission')
            ->with(1, 10)
            ->willReturn(true);

        $userMock = $this->createMock(User::class);
        $userMock->expects($this->once())->method('findByUsername')->with('juan_admin')->willReturn(null);
        $userMock->expects($this->once())->method('findByEmail')->with('juan@example.com')->willReturn(null);
        $userMock->expects($this->once())
            ->method('createUser')
            ->with(
                'juan_admin',
                'juan@example.com',
                $this->callback(static fn (string $hash): bool => password_verify('secret123', $hash)),
                1
            )
            ->willReturn(100);

        $manager = new AuthManager($roleMock, $permMock, $userMock);

        try {
            $manager->seed($tempFile, verbose: false);
        } finally {
            unlink($tempFile);
        }
    }

    public function testSeedLogsLifecycleEvents(): void
    {
        $tempFile = tempnam(sys_get_temp_dir(), 'log_rbac_');
        $yaml = <<<YAML
permissions:
  - view_dashboard
roles:
  admin:
    - view_dashboard
users:
  - username: juan_admin
    email: juan@example.com
    password: secret123
    role: admin
YAML;
        file_put_contents($tempFile, $yaml);

        $logger = new InMemoryLogger();
        $permMock = $this->createMock(Permission::class);
        $permMock->method('findByName')->willReturn(null);
        $permMock->method('create')->willReturn(1);

        $roleMock = $this->createMock(Role::class);
        $roleMock->method('findByName')->willReturn(null);
        $roleMock->method('create')->willReturn(1);
        $roleMock->method('getPermissions')->willReturn([]);
        $roleMock->method('assignPermission')->willReturn(true);

        $userMock = $this->createMock(User::class);
        $userMock->method('findByUsername')->willReturn(null);
        $userMock->method('findByEmail')->willReturn(null);
        $userMock->method('createUser')->willReturn(1);

        $manager = new AuthManager($roleMock, $permMock, $userMock, $logger);

        try {
            $manager->seed($tempFile, verbose: false);
        } finally {
            unlink($tempFile);
        }

        $this->assertTrue($logger->hasRecord('info', 'rbac.seed.started'));
        $this->assertTrue($logger->hasRecord('info', 'rbac.permission.created'));
        $this->assertTrue($logger->hasRecord('info', 'rbac.role.created'));
        $this->assertTrue($logger->hasRecord('info', 'rbac.role_permission.assigned'));
        $this->assertTrue($logger->hasRecord('info', 'rbac.user.created'));
        $this->assertTrue($logger->hasRecord('info', 'rbac.seed.completed'));
    }

    public function testSeedLogsErrorWhenFileMissing(): void
    {
        $logger = new InMemoryLogger();
        $manager = new AuthManager(logger: $logger);

        try {
            $manager->seed('missing_file.yml');
            $this->fail('Expected InvalidArgumentException');
        } catch (\InvalidArgumentException) {
            $this->assertTrue($logger->hasRecord('error', 'rbac.seed.error'));
        }
    }

    public function testSeedThrowsWhenPermissionCreationFails(): void
    {
        $tempFile = tempnam(sys_get_temp_dir(), 'perm_fail_');
        file_put_contents($tempFile, "permissions:\n  - view_dashboard\n");

        $permMock = $this->createMock(Permission::class);
        $permMock->expects($this->once())->method('findByName')->with('view_dashboard')->willReturn(null);
        $permMock->expects($this->once())->method('create')->with('view_dashboard')->willReturn(0);

        $manager = new AuthManager(permModel: $permMock);

        $this->expectException(\RuntimeException::class);
        $this->expectExceptionMessage("No se pudo crear el permiso 'view_dashboard'.");

        try {
            $manager->seed($tempFile);
        } finally {
            unlink($tempFile);
        }
    }

    public function testSeedThrowsWhenRoleCreationFails(): void
    {
        $tempFile = tempnam(sys_get_temp_dir(), 'role_fail_');
        file_put_contents($tempFile, "roles:\n  admin: []\n");

        $roleMock = $this->createMock(Role::class);
        $roleMock->expects($this->once())->method('findByName')->with('admin')->willReturn(null);
        $roleMock->expects($this->once())->method('create')->with('admin')->willReturn(0);

        $manager = new AuthManager(roleModel: $roleMock);

        $this->expectException(\RuntimeException::class);
        $this->expectExceptionMessage("No se pudo crear el rol 'admin'.");

        try {
            $manager->seed($tempFile);
        } finally {
            unlink($tempFile);
        }
    }

    public function testSeedDefaultPathResolvesRegardlessOfCwd(): void
    {
        $previousCwd = getcwd();
        $permMock = $this->createMock(Permission::class);
        $permMock->expects($this->atLeastOnce())
            ->method('findByName')
            ->willReturn(['id' => 1]);

        $roleMock = $this->createMock(Role::class);
        $roleMock->expects($this->atLeastOnce())
            ->method('findByName')
            ->willReturn(['id' => 1]);
        $roleMock->expects($this->atLeastOnce())
            ->method('getPermissions')
            ->willReturn([]);
        $roleMock->method('assignPermission')->willReturn(true);

        $userMock = $this->createMock(User::class);
        $userMock->expects($this->atLeastOnce())
            ->method('findByUsername')
            ->willReturn(['id' => 1]);

        $manager = new AuthManager($roleMock, $permMock, $userMock);

        try {
            chdir(sys_get_temp_dir());
            $manager->seed(null, verbose: false);
        } finally {
            if ($previousCwd !== false) {
                chdir($previousCwd);
            }
        }
    }

    public function testGetRoleModelReturnsRoleByDefault(): void
    {
        $manager = new AuthManager();
        $this->assertInstanceOf(Role::class, $manager->getRoleModel());
    }

    public function testGetPermModelReturnsPermissionByDefault(): void
    {
        $manager = new AuthManager();
        $this->assertInstanceOf(Permission::class, $manager->getPermModel());
    }

    public function testGetUserModelReturnsUserByDefault(): void
    {
        $manager = new AuthManager();
        $this->assertInstanceOf(User::class, $manager->getUserModel());
    }

    public function testSeedWithSyncRevokesRemovedPermissions(): void
    {
        $tempFile = tempnam(sys_get_temp_dir(), 'rbac_sync_');
        file_put_contents(
            $tempFile,
            "permissions:\n  - view_dashboard\nroles:\n  editor:\n    - view_dashboard\n"
        );

        $permMock = $this->createMock(Permission::class);
        $permMock->expects($this->once())
            ->method('findByName')
            ->with('view_dashboard')
            ->willReturn(['id' => 1, 'name' => 'view_dashboard']);

        $roleMock = $this->createMock(Role::class);
        $roleMock->expects($this->once())->method('findByName')->with('editor')->willReturn(['id' => 10]);
        $roleMock->expects($this->once())->method('getPermissions')->with(10)->willReturn([
            ['id' => 1, 'name' => 'view_dashboard'],
            ['id' => 2, 'name' => 'delete_post'],
        ]);
        $roleMock->expects($this->once())->method('revokePermission')->with(10, 2)->willReturn(true);

        $manager = new AuthManager($roleMock, $permMock, $this->createMock(User::class));

        try {
            $manager->seed($tempFile, verbose: false, sync: true);
        } finally {
            unlink($tempFile);
        }
    }

    public function testSeedAssignsExtraRolesToExistingUser(): void
    {
        $tempFile = tempnam(sys_get_temp_dir(), 'rbac_extra_');
        file_put_contents(
            $tempFile,
            "roles:\n  admin: []\n  editor: []\nusers:\n"
            . "  - username: juan\n    email: juan@example.com\n    password: \"Str0ng!Pass2026\"\n"
            . "    role: admin\n    roles:\n      - editor\n"
        );

        $roleMock = $this->createMock(Role::class);
        $roleMock->method('findByName')->willReturnMap([
            ['admin', ['id' => 1, 'name' => 'admin']],
            ['editor', ['id' => 2, 'name' => 'editor']],
        ]);
        $roleMock->method('getPermissions')->willReturn([]);

        $userMock = $this->createMock(User::class);
        $userMock->expects($this->once())
            ->method('findByUsername')
            ->with('juan')
            ->willReturn(['id' => 42, 'username' => 'juan']);
        $userMock->expects($this->once())
            ->method('addRole')
            ->with(42, 2)
            ->willReturn(true);

        $manager = new AuthManager($roleMock, $this->createMock(Permission::class), $userMock);

        try {
            $manager->seed($tempFile, verbose: false);
        } finally {
            unlink($tempFile);
        }
    }

    public function testSeedRejectsUnsafePhpYamlTags(): void
    {
        $tempFile = tempnam(sys_get_temp_dir(), 'rbac_unsafe_');
        file_put_contents($tempFile, "roles:\n  evil: !php/object \"O:8:\\\"stdClass\\\":0:{}\"\n");

        $manager = new AuthManager(
            $this->createMock(Role::class),
            $this->createMock(Permission::class),
            $this->createMock(User::class)
        );

        $this->expectException(\RuntimeException::class);
        try {
            $manager->seed($tempFile, verbose: false);
        } finally {
            unlink($tempFile);
        }
    }
}
