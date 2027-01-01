<?php

require_once __DIR__ . '/../vendor/autoload.php';
require_once __DIR__ . '/../auth/session.php';

use PhpAuth\AuthRbac;
use PhpAuth\Controllers\Guard;

// Protegemos la página: Requiere estar logueado
$manager = AuthRbac::getInstance();
$manager->guard()->requireLogin('/login.php');

// Puedes descomentar la siguiente línea para requerir un rol específico
// $manager->guard()->requireRole('admin', '/login.php');

// Requerimos el permiso granular 'view_dashboard'
$manager->guard()->requireCan('view_dashboard', '/forbidden.php', '/login.php');
$manager->guard()->refreshSession();

// Si la petición es API (Accept: application/json), devolvemos JSON
if (Guard::isJsonRequest()) {
    header('Content-Type: application/json; charset=utf-8');
    echo json_encode([
        'message' => 'Bienvenido al Dashboard',
        'user' => [
            'username' => $_SESSION['username'],
            'role' => $_SESSION['role'],
        ],
    ]);
    exit;
}
?>
<!DOCTYPE html>
<html lang="es">
<head>
    <meta charset="UTF-8">
    <title>Dashboard Seguro</title>
</head>
<body>
    <h2>Bienvenido, <?= htmlspecialchars($_SESSION['username']) ?>!</h2>
    <p>Tu rol actual es: <strong><?= htmlspecialchars($_SESSION['role'] ?? 'Sin rol') ?></strong></p>

    <p>Tienes acceso a esta página protegida porque posees el permiso: <code>view_dashboard</code>.</p>

    <nav>
        <a href="profile.php">Mi Perfil</a>
        <?php if ($manager->guard()->can('manage_users')): ?>
            | <a href="admin/users.php">Gestionar Usuarios</a>
        <?php endif; ?>
        <?php if ($manager->guard()->can('manage_roles')): ?>
            | <a href="admin/roles.php">Gestionar Roles</a>
        <?php endif; ?>
    </nav>
    <br>

    <form method="POST" action="logout.php" style="display:inline;">
        <input type="hidden" name="csrf_token" value="<?= htmlspecialchars(AuthRbac::csrfToken()) ?>">
        <button type="submit">Cerrar Sesión</button>
    </form>
</body>
</html>
