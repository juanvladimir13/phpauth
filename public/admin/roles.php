<?php

require_once __DIR__ . '/../../vendor/autoload.php';
require_once __DIR__ . '/../../auth/session.php';

use PhpAuth\AuthRbac;
use PhpAuth\Controllers\Guard;
use PhpAuth\Controllers\RateLimiter;

$manager = AuthRbac::getInstance();
$manager->guard()->requireCan('manage_roles', '/forbidden.php', '/login.php');
$manager->guard()->refreshSession();

$isApi = Guard::isJsonRequest();
$actorUserId = (int)($_SESSION['user_id'] ?? 0);
$protectedRoles = ['admin', 'cliente'];
$roleModel = $manager->rbac()->getRoleModel();
$permModel = $manager->rbac()->getPermModel();
$error = '';
$success = '';
$statusCode = 200;

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $csrfToken = is_string($_POST['csrf_token'] ?? null) ? $_POST['csrf_token'] : '';
    if (!AuthRbac::csrfVerify($csrfToken)) {
        http_response_code(403);
        if ($isApi) {
            header('Content-Type: application/json; charset=utf-8');
            echo json_encode(['error' => 'Token CSRF inválido.']);
            exit;
        }
        $error = 'Token CSRF inválido o sesión expirada.';
        $statusCode = 403;
    } else {
        $action = is_string($_POST['action'] ?? null) ? $_POST['action'] : '';

        if ($action === 'create_role') {
            $name = is_string($_POST['name'] ?? null) ? trim($_POST['name']) : '';
            if ($name === '' || mb_strlen($name) > 50) {
                $error = 'Nombre de rol inválido.';
                $statusCode = 400;
            } elseif (($newRoleId = $roleModel->create($name)) !== 0) {
                $manager->logger()->notice('admin.role.created', [
                    'actor_user_id' => $actorUserId,
                    'role_id' => $newRoleId,
                    'name' => $name,
                    'ip' => RateLimiter::resolveClientIp(),
                ]);
                $success = 'Rol creado correctamente.';
                $statusCode = 201;
            } else {
                $error = 'No se pudo crear el rol.';
                $statusCode = 400;
            }
        } elseif ($action === 'update_role') {
            $roleId = is_numeric($_POST['role_id'] ?? null) ? (int)$_POST['role_id'] : 0;
            $name = is_string($_POST['name'] ?? null) ? trim($_POST['name']) : '';
            $roleRow = $roleId > 0 ? $roleModel->find($roleId) : [];
            $currentName = is_string($roleRow['name'] ?? null) ? $roleRow['name'] : '';
            if ($roleId <= 0 || empty($roleRow) || $name === '' || mb_strlen($name) > 50) {
                $error = 'Datos de rol inválidos.';
                $statusCode = 400;
            } elseif (in_array($currentName, $protectedRoles, true) && $name !== $currentName) {
                $error = 'No se puede renombrar un rol crítico del sistema.';
                $statusCode = 403;
            } elseif ($roleModel->updateRole($roleId, $name)) {
                $manager->logger()->notice('admin.role.updated', [
                    'actor_user_id' => $actorUserId,
                    'role_id' => $roleId,
                    'name' => $name,
                    'ip' => RateLimiter::resolveClientIp(),
                ]);
                $success = 'Rol actualizado.';
            } else {
                $error = 'No se pudo actualizar el rol.';
                $statusCode = 400;
            }
        } elseif ($action === 'delete_role') {
            $roleId = is_numeric($_POST['role_id'] ?? null) ? (int)$_POST['role_id'] : 0;
            $roleRow = $roleId > 0 ? $roleModel->find($roleId) : [];
            $roleName = is_string($roleRow['name'] ?? null) ? $roleRow['name'] : '';
            if ($roleId <= 0 || empty($roleRow)) {
                $error = 'Rol inválido.';
                $statusCode = 400;
            } elseif (in_array($roleName, $protectedRoles, true)) {
                $error = 'No se puede eliminar un rol crítico del sistema.';
                $statusCode = 403;
            } elseif ($roleModel->deleteRole($roleId)) {
                $manager->logger()->notice('admin.role.deleted', [
                    'actor_user_id' => $actorUserId,
                    'role_id' => $roleId,
                    'name' => $roleName,
                    'ip' => RateLimiter::resolveClientIp(),
                ]);
                $success = 'Rol eliminado.';
            } else {
                $error = 'No se pudo eliminar el rol.';
                $statusCode = 400;
            }
        } elseif ($action === 'create_permission') {
            $name = is_string($_POST['name'] ?? null) ? trim($_POST['name']) : '';
            if ($name === '' || mb_strlen($name) > 50) {
                $error = 'Nombre de permiso inválido.';
                $statusCode = 400;
            } elseif (($newPermId = $permModel->create($name)) !== 0) {
                $manager->logger()->notice('admin.permission.created', [
                    'actor_user_id' => $actorUserId,
                    'permission_id' => $newPermId,
                    'name' => $name,
                    'ip' => RateLimiter::resolveClientIp(),
                ]);
                $success = 'Permiso creado correctamente.';
                $statusCode = 201;
            } else {
                $error = 'No se pudo crear el permiso.';
                $statusCode = 400;
            }
        } elseif ($action === 'assign_permission') {
            $roleId = is_numeric($_POST['role_id'] ?? null) ? (int)$_POST['role_id'] : 0;
            $permId = is_numeric($_POST['permission_id'] ?? null) ? (int)$_POST['permission_id'] : 0;
            if ($roleId > 0 && $permId > 0 && $roleModel->assignPermission($roleId, $permId)) {
                $manager->logger()->notice('admin.role.permission_assigned', [
                    'actor_user_id' => $actorUserId,
                    'role_id' => $roleId,
                    'permission_id' => $permId,
                    'ip' => RateLimiter::resolveClientIp(),
                ]);
                $success = 'Permiso asignado al rol.';
            } else {
                $error = 'No se pudo asignar el permiso.';
                $statusCode = 400;
            }
        } elseif ($action === 'revoke_permission') {
            $roleId = is_numeric($_POST['role_id'] ?? null) ? (int)$_POST['role_id'] : 0;
            $permId = is_numeric($_POST['permission_id'] ?? null) ? (int)$_POST['permission_id'] : 0;
            $roleRow = $roleId > 0 ? $roleModel->find($roleId) : [];
            $permRow = $permId > 0 ? $permModel->find($permId) : [];
            $roleName = is_string($roleRow['name'] ?? null) ? $roleRow['name'] : '';
            $permName = is_string($permRow['name'] ?? null) ? $permRow['name'] : '';
            if (
                $roleName === 'admin'
                && in_array($permName, ['manage_roles', 'manage_users'], true)
            ) {
                $error = 'No se puede revocar un permiso administrativo crítico del rol admin.';
                $statusCode = 403;
            } elseif ($roleId > 0 && $permId > 0 && $roleModel->revokePermission($roleId, $permId)) {
                $manager->logger()->notice('admin.role.permission_revoked', [
                    'actor_user_id' => $actorUserId,
                    'role_id' => $roleId,
                    'permission_id' => $permId,
                    'ip' => RateLimiter::resolveClientIp(),
                ]);
                $success = 'Permiso revocado del rol.';
            } else {
                $error = 'No se pudo revocar el permiso.';
                $statusCode = 400;
            }
        } else {
            $error = 'Acción no válida.';
            $statusCode = 400;
        }
    }
}

$roles = $roleModel->listRoles();
$permissions = $permModel->listPermissions();
$rolePermissions = [];
foreach ($roles as $r) {
    $rid = (int)$r['id'];
    $rolePermissions[$rid] = $roleModel->getPermissions($rid);
}

if ($isApi) {
    http_response_code($statusCode);
    header('Content-Type: application/json; charset=utf-8');
    echo json_encode([
        'message' => $success !== '' ? $success : null,
        'error' => $error !== '' ? $error : null,
        'roles' => $roles,
        'permissions' => $permissions,
        'role_permissions' => $rolePermissions,
    ]);
    exit;
}
?>
<!DOCTYPE html>
<html lang="es">
<head>
    <meta charset="UTF-8">
    <title>Gestión de Roles y Permisos</title>
</head>
<body>
    <h2>Gestión de Roles y Permisos</h2>
    <p><a href="../dashboard.php">← Volver al Dashboard</a></p>

    <?php if ($error): ?><p style="color:red;"><?= htmlspecialchars($error) ?></p><?php endif; ?>
    <?php if ($success): ?><p style="color:green;"><?= htmlspecialchars($success) ?></p><?php endif; ?>

    <h3>Crear Rol</h3>
    <form method="POST" action="roles.php">
        <input type="hidden" name="csrf_token" value="<?= htmlspecialchars(AuthRbac::csrfToken()) ?>">
        <input type="hidden" name="action" value="create_role">
        <input type="text" name="name" maxlength="50" placeholder="Nombre del rol" required>
        <button type="submit">Crear rol</button>
    </form>

    <h3>Crear Permiso</h3>
    <form method="POST" action="roles.php">
        <input type="hidden" name="csrf_token" value="<?= htmlspecialchars(AuthRbac::csrfToken()) ?>">
        <input type="hidden" name="action" value="create_permission">
        <input type="text" name="name" maxlength="50" placeholder="Nombre del permiso" required>
        <button type="submit">Crear permiso</button>
    </form>

    <h3>Roles existentes</h3>
    <table border="1" cellpadding="6" cellspacing="0">
        <thead>
            <tr>
                <th>ID</th>
                <th>Rol</th>
                <th>Permisos</th>
                <th>Asignar permiso</th>
                <th>Eliminar</th>
            </tr>
        </thead>
        <tbody>
        <?php foreach ($roles as $r): ?>
            <?php $rid = (int)$r['id']; ?>
            <tr>
                <td><?= $rid ?></td>
                <td>
                    <form method="POST" action="roles.php" style="display:inline;">
                        <input type="hidden" name="csrf_token" value="<?= htmlspecialchars(AuthRbac::csrfToken()) ?>">
                        <input type="hidden" name="action" value="update_role">
                        <input type="hidden" name="role_id" value="<?= $rid ?>">
                        <input type="text" name="name" maxlength="50"
                               value="<?= htmlspecialchars((string)$r['name']) ?>" required>
                        <button type="submit">Renombrar</button>
                    </form>
                </td>
                <td>
                    <?php foreach ($rolePermissions[$rid] as $p): ?>
                        <form method="POST" action="roles.php" style="display:inline;">
                            <input type="hidden" name="csrf_token" value="<?= htmlspecialchars(AuthRbac::csrfToken()) ?>">
                            <input type="hidden" name="action" value="revoke_permission">
                            <input type="hidden" name="role_id" value="<?= $rid ?>">
                            <input type="hidden" name="permission_id" value="<?= (int)$p['id'] ?>">
                            <?= htmlspecialchars((string)$p['name']) ?>
                            <button type="submit" title="Revocar">×</button>
                        </form>
                    <?php endforeach; ?>
                </td>
                <td>
                    <form method="POST" action="roles.php" style="display:inline;">
                        <input type="hidden" name="csrf_token" value="<?= htmlspecialchars(AuthRbac::csrfToken()) ?>">
                        <input type="hidden" name="action" value="assign_permission">
                        <input type="hidden" name="role_id" value="<?= $rid ?>">
                        <select name="permission_id">
                            <?php foreach ($permissions as $p): ?>
                                <option value="<?= (int)$p['id'] ?>">
                                    <?= htmlspecialchars((string)$p['name']) ?>
                                </option>
                            <?php endforeach; ?>
                        </select>
                        <button type="submit">Asignar</button>
                    </form>
                </td>
                <td>
                    <form method="POST" action="roles.php" style="display:inline;">
                        <input type="hidden" name="csrf_token" value="<?= htmlspecialchars(AuthRbac::csrfToken()) ?>">
                        <input type="hidden" name="action" value="delete_role">
                        <input type="hidden" name="role_id" value="<?= $rid ?>">
                        <button type="submit">Eliminar</button>
                    </form>
                </td>
            </tr>
        <?php endforeach; ?>
        </tbody>
    </table>
</body>
</html>
