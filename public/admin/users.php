<?php

require_once __DIR__ . '/../../vendor/autoload.php';
require_once __DIR__ . '/../../auth/session.php';

use PhpAuth\AuthRbac;
use PhpAuth\Controllers\Guard;
use PhpAuth\Controllers\RateLimiter;
use PhpAuth\Models\User;

$manager = AuthRbac::getInstance();
$manager->guard()->requireCan('manage_users', '/forbidden.php', '/login.php');
$manager->guard()->refreshSession();

$isApi = Guard::isJsonRequest();
$currentUserId = (int)($_SESSION['user_id'] ?? 0);
$userModel = $manager->rbac()->getUserModel();
$roleModel = $manager->rbac()->getRoleModel();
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
        $targetUserId = is_numeric($_POST['user_id'] ?? null) ? (int)$_POST['user_id'] : 0;

        if ($targetUserId <= 0) {
            $error = 'ID de usuario inválido.';
            $statusCode = 400;
        } elseif ($action === 'assign_role') {
            $roleIdRaw = $_POST['role_id'] ?? '';
            $roleId = ($roleIdRaw !== '' && is_numeric($roleIdRaw)) ? (int)$roleIdRaw : null;
            if ($manager->auth()->adminUpdateUser($targetUserId, ['role_id' => $roleId])) {
                $success = 'Rol principal actualizado.';
            } else {
                $error = 'No se pudo actualizar el rol.';
                $statusCode = 400;
            }
        } elseif ($action === 'add_extra_role') {
            $roleId = is_numeric($_POST['role_id'] ?? null) ? (int)$_POST['role_id'] : 0;
            $targetUser = $userModel->find($targetUserId);
            if ($roleId <= 0 || empty($targetUser)) {
                $error = 'Usuario o rol inválido.';
                $statusCode = 400;
            } elseif (array_key_exists('editable', $targetUser) && !User::isActiveValue($targetUser['editable'])) {
                $error = 'Este usuario no es editable.';
                $statusCode = 403;
            } elseif ($userModel->addRole($targetUserId, $roleId)) {
                $manager->logger()->notice('admin.user.extra_role_added', [
                    'actor_user_id' => $currentUserId,
                    'target_user_id' => $targetUserId,
                    'role_id' => $roleId,
                    'ip' => RateLimiter::resolveClientIp(),
                ]);
                $success = 'Rol adicional asignado.';
            } else {
                $error = 'No se pudo asignar el rol adicional.';
                $statusCode = 400;
            }
        } elseif ($action === 'remove_extra_role') {
            $roleId = is_numeric($_POST['role_id'] ?? null) ? (int)$_POST['role_id'] : 0;
            $targetUser = $userModel->find($targetUserId);
            if ($roleId <= 0 || empty($targetUser)) {
                $error = 'Usuario o rol inválido.';
                $statusCode = 400;
            } elseif (array_key_exists('editable', $targetUser) && !User::isActiveValue($targetUser['editable'])) {
                $error = 'Este usuario no es editable.';
                $statusCode = 403;
            } elseif ($userModel->removeRole($targetUserId, $roleId)) {
                $manager->logger()->notice('admin.user.extra_role_removed', [
                    'actor_user_id' => $currentUserId,
                    'target_user_id' => $targetUserId,
                    'role_id' => $roleId,
                    'ip' => RateLimiter::resolveClientIp(),
                ]);
                $success = 'Rol adicional removido.';
            } else {
                $error = 'No se pudo remover el rol adicional.';
                $statusCode = 400;
            }
        } elseif ($action === 'toggle_active') {
            $active = isset($_POST['activo']) && $_POST['activo'] === '1';
            if ($targetUserId === $currentUserId && !$active) {
                $error = 'No puedes desactivar tu propia cuenta.';
                $statusCode = 400;
            } elseif ($manager->auth()->setUserActive($targetUserId, $active)) {
                $success = $active ? 'Usuario activado.' : 'Usuario desactivado y sesiones revocadas.';
            } else {
                $error = 'No se pudo cambiar el estado del usuario.';
                $statusCode = 400;
            }
        } elseif ($action === 'revoke_sessions') {
            if ($targetUserId === $currentUserId) {
                $error = 'Para cerrar tus propias sesiones usa la opción en Mi Perfil.';
                $statusCode = 400;
            } else {
                $manager->auth()->logoutAllDevices($targetUserId);
                $success = 'Todas las sesiones del usuario fueron revocadas.';
            }
        } else {
            $error = 'Acción no válida.';
            $statusCode = 400;
        }
    }
}

$page = (isset($_GET['page']) && is_numeric($_GET['page'])) ? max(1, (int)$_GET['page']) : 1;
$perPage = 50;
$totalUsers = $userModel->countUsers();
$totalPages = max(1, (int)ceil($totalUsers / $perPage));
if ($page > $totalPages) {
    $page = $totalPages;
}
$offset = ($page - 1) * $perPage;
$users = $userModel->listUsers($perPage, $offset);
$roles = $roleModel->listRoles();

if ($isApi) {
    http_response_code($statusCode);
    header('Content-Type: application/json; charset=utf-8');
    echo json_encode([
        'message' => $success !== '' ? $success : null,
        'error' => $error !== '' ? $error : null,
        'users' => $users,
        'roles' => $roles,
        'pagination' => [
            'page' => $page,
            'per_page' => $perPage,
            'total' => $totalUsers,
            'total_pages' => $totalPages,
        ],
    ]);
    exit;
}
?>
<!DOCTYPE html>
<html lang="es">
<head>
    <meta charset="UTF-8">
    <title>Gestión de Usuarios</title>
</head>
<body>
    <h2>Gestión de Usuarios</h2>
    <p><a href="../dashboard.php">← Volver al Dashboard</a></p>

    <?php if ($error): ?><p style="color:red;"><?= htmlspecialchars($error) ?></p><?php endif; ?>
    <?php if ($success): ?><p style="color:green;"><?= htmlspecialchars($success) ?></p><?php endif; ?>

    <table border="1" cellpadding="6" cellspacing="0">
        <thead>
            <tr>
                <th>ID</th>
                <th>Usuario</th>
                <th>Email</th>
                <th>Rol principal</th>
                <th>Roles adicionales</th>
                <th>Estado</th>
                <th>Acciones</th>
            </tr>
        </thead>
        <tbody>
        <?php foreach ($users as $u): ?>
            <?php
            $uid = (int)$u['id'];
            $isActive = \PhpAuth\Models\User::isActiveValue($u['activo'] ?? false);
            $userRoles = $userModel->getRoles($uid);
            $primaryRoleId = (int)($u['role_id'] ?? 0);
            $extraRoles = array_filter(
                $userRoles,
                static fn (array $roleRow): bool => (int)$roleRow['id'] !== $primaryRoleId
            );
            $assignedRoleIds = array_map(static fn (array $roleRow): int => (int)$roleRow['id'], $userRoles);
            if ($primaryRoleId > 0) {
                $assignedRoleIds[] = $primaryRoleId;
            }
            $availableExtraRoles = array_filter(
                $roles,
                static fn (array $roleRow): bool => !in_array((int)$roleRow['id'], $assignedRoleIds, true)
            );
            ?>
            <tr>
                <td><?= $uid ?></td>
                <td><?= htmlspecialchars((string)$u['username']) ?></td>
                <td><?= htmlspecialchars((string)$u['email']) ?></td>
                <td>
                    <form method="POST" action="users.php" style="display:inline;">
                        <input type="hidden" name="csrf_token" value="<?= htmlspecialchars(AuthRbac::csrfToken()) ?>">
                        <input type="hidden" name="action" value="assign_role">
                        <input type="hidden" name="user_id" value="<?= $uid ?>">
                        <select name="role_id">
                            <option value="">Sin rol</option>
                            <?php foreach ($roles as $r): ?>
                                <option value="<?= (int)$r['id'] ?>"
                                    <?= ((int)($u['role_id'] ?? 0) === (int)$r['id']) ? 'selected' : '' ?>>
                                    <?= htmlspecialchars((string)$r['name']) ?>
                                </option>
                            <?php endforeach; ?>
                        </select>
                        <button type="submit">Guardar</button>
                    </form>
                </td>
                <td>
                    <?php foreach ($extraRoles as $er): ?>
                        <form method="POST" action="users.php" style="display:inline;">
                            <input type="hidden" name="csrf_token" value="<?= htmlspecialchars(AuthRbac::csrfToken()) ?>">
                            <input type="hidden" name="action" value="remove_extra_role">
                            <input type="hidden" name="user_id" value="<?= $uid ?>">
                            <input type="hidden" name="role_id" value="<?= (int)$er['id'] ?>">
                            <?= htmlspecialchars((string)$er['name']) ?>
                            <button type="submit" title="Quitar rol adicional">×</button>
                        </form>
                    <?php endforeach; ?>
                    <?php if ($availableExtraRoles !== []): ?>
                    <form method="POST" action="users.php" style="display:inline;">
                        <input type="hidden" name="csrf_token" value="<?= htmlspecialchars(AuthRbac::csrfToken()) ?>">
                        <input type="hidden" name="action" value="add_extra_role">
                        <input type="hidden" name="user_id" value="<?= $uid ?>">
                        <select name="role_id">
                            <?php foreach ($availableExtraRoles as $r): ?>
                                <option value="<?= (int)$r['id'] ?>">
                                    <?= htmlspecialchars((string)$r['name']) ?>
                                </option>
                            <?php endforeach; ?>
                        </select>
                        <button type="submit">+</button>
                    </form>
                    <?php endif; ?>
                </td>
                <td><?= $isActive ? 'Activo' : 'Inactivo' ?></td>
                <td>
                    <form method="POST" action="users.php" style="display:inline;">
                        <input type="hidden" name="csrf_token" value="<?= htmlspecialchars(AuthRbac::csrfToken()) ?>">
                        <input type="hidden" name="action" value="toggle_active">
                        <input type="hidden" name="user_id" value="<?= $uid ?>">
                        <input type="hidden" name="activo" value="<?= $isActive ? '0' : '1' ?>">
                        <button type="submit"><?= $isActive ? 'Desactivar' : 'Activar' ?></button>
                    </form>
                    <form method="POST" action="users.php" style="display:inline;">
                        <input type="hidden" name="csrf_token" value="<?= htmlspecialchars(AuthRbac::csrfToken()) ?>">
                        <input type="hidden" name="action" value="revoke_sessions">
                        <input type="hidden" name="user_id" value="<?= $uid ?>">
                        <button type="submit">Revocar sesiones</button>
                    </form>
                </td>
            </tr>
        <?php endforeach; ?>
        </tbody>
    </table>
    <?php if ($totalPages > 1): ?>
        <nav aria-label="Paginación" style="margin-top: 12px;">
            <?php if ($page > 1): ?>
                <a href="users.php?page=<?= $page - 1 ?>">← Anterior</a>
            <?php endif; ?>
            <span>Página <?= $page ?> de <?= $totalPages ?> (<?= $totalUsers ?> usuarios)</span>
            <?php if ($page < $totalPages): ?>
                <a href="users.php?page=<?= $page + 1 ?>">Siguiente →</a>
            <?php endif; ?>
        </nav>
    <?php endif; ?>
</body>
</html>
