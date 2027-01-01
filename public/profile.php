<?php

require_once __DIR__ . '/../vendor/autoload.php';
require_once __DIR__ . '/../auth/session.php';

use PhpAuth\AuthRbac;
use PhpAuth\Controllers\Guard;
use PhpAuth\Controllers\RateLimiter;

$manager = AuthRbac::getInstance();
$manager->guard()->requireLogin('/login.php');
$manager->guard()->refreshSession();

$isApi = Guard::isJsonRequest();
$userId = (int)($_SESSION['user_id'] ?? 0);
$userModel = $manager->rbac()->getUserModel();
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

        if ($action === 'update_profile') {
            $email = is_string($_POST['email'] ?? null) ? trim($_POST['email']) : '';
            $celularRaw = is_string($_POST['celular'] ?? null) ? trim($_POST['celular']) : '';
            $celular = $celularRaw !== '' ? $celularRaw : null;

            if ($manager->auth()->updateUser($userId, ['email' => $email, 'celular' => $celular])) {
                $success = 'Perfil actualizado correctamente.';
                $manager->guard()->refreshSession();
            } else {
                $error = 'No se pudo actualizar el perfil. Verifica los datos ingresados.';
                $statusCode = 400;
            }
        } elseif ($action === 'update_password') {
            $oldPassword = is_string($_POST['password_old'] ?? null) ? $_POST['password_old'] : '';
            $newPassword = is_string($_POST['password_new'] ?? null) ? $_POST['password_new'] : '';
            $ip = RateLimiter::resolveClientIp();
            $rateKey = 'user:' . $userId;
            $rateLimiter = $manager->rateLimiter();

            if ($rateLimiter->isLockedOut($ip, 'change_password')
                || $rateLimiter->isUserLockedOut($rateKey, 'change_password')
            ) {
                $retryAfter = max(
                    $rateLimiter->remainingLockoutSeconds($ip, 'change_password'),
                    $rateLimiter->remainingUserLockoutSeconds($rateKey, 'change_password')
                );
                if ($retryAfter > 0 && !headers_sent()) {
                    header('Retry-After: ' . $retryAfter);
                }
                $error = 'Demasiados intentos de cambio de contraseña. Por favor, intenta más tarde.';
                $statusCode = 429;
            } elseif (($policyErrors = $manager->auth()->getPasswordPolicy()->validate($newPassword)) !== []) {
                $error = implode(' ', $policyErrors);
                $statusCode = 400;
            } elseif ($newPassword === $oldPassword) {
                $error = 'La nueva contraseña debe ser diferente a la actual.';
                $statusCode = 400;
            } elseif ($manager->auth()->updatePassword($userId, $oldPassword, $newPassword)) {
                $rateLimiter->recordAttempt($rateKey, $ip, true, 'change_password');
                $success = 'Contraseña actualizada. Se cerraron las demás sesiones activas.';
            } else {
                $rateLimiter->recordAttempt($rateKey, $ip, false, 'change_password');
                $error = 'No se pudo actualizar la contraseña. Verifica tu contraseña actual.';
                $statusCode = 400;
            }
        } elseif ($action === 'logout_all') {
            $manager->auth()->logoutAllDevices($userId);
            $manager->auth()->logout();
            if ($isApi) {
                header('Content-Type: application/json; charset=utf-8');
                echo json_encode(['message' => 'Se cerraron todas las sesiones.']);
                exit;
            }
            header('Location: /login.php');
            exit;
        } else {
            $error = 'Acción no válida.';
            $statusCode = 400;
        }
    }
}

$profile = $userModel->find($userId);
$roles = $userModel->getRoles($userId);
$activeSessions = $manager->userSessions()->listActiveForUser($userId);

if ($isApi) {
    http_response_code($statusCode);
    header('Content-Type: application/json; charset=utf-8');
    echo json_encode([
        'message' => $success !== '' ? $success : null,
        'error' => $error !== '' ? $error : null,
        'user' => [
            'id' => $userId,
            'username' => $profile['username'] ?? '',
            'email' => $profile['email'] ?? '',
            'celular' => $profile['celular'] ?? null,
            'roles' => array_column($roles, 'name'),
        ],
        'active_sessions_count' => count($activeSessions),
    ]);
    exit;
}
?>
<!DOCTYPE html>
<html lang="es">
<head>
    <meta charset="UTF-8">
    <title>Mi Perfil</title>
</head>
<body>
    <h2>Mi Perfil</h2>
    <p><a href="dashboard.php">← Volver al Dashboard</a></p>

    <?php if ($error): ?><p style="color:red;"><?= htmlspecialchars($error) ?></p><?php endif; ?>
    <?php if ($success): ?><p style="color:green;"><?= htmlspecialchars($success) ?></p><?php endif; ?>

    <p><strong>Usuario:</strong> <?= htmlspecialchars((string)($profile['username'] ?? '')) ?></p>
    <p><strong>Roles:</strong> <?= htmlspecialchars(implode(', ', array_column($roles, 'name')) ?: 'Sin rol') ?></p>

    <h3>Actualizar datos</h3>
    <form method="POST" action="profile.php">
        <input type="hidden" name="csrf_token" value="<?= htmlspecialchars(AuthRbac::csrfToken()) ?>">
        <input type="hidden" name="action" value="update_profile">
        <label>Email:
            <input type="email" name="email" value="<?= htmlspecialchars((string)($profile['email'] ?? '')) ?>" required>
        </label><br><br>
        <label>Celular:
            <input type="text" name="celular" maxlength="15"
                   value="<?= htmlspecialchars((string)($profile['celular'] ?? '')) ?>">
        </label><br><br>
        <button type="submit">Guardar cambios</button>
    </form>

    <h3>Cambiar contraseña</h3>
    <form method="POST" action="profile.php">
        <input type="hidden" name="csrf_token" value="<?= htmlspecialchars(AuthRbac::csrfToken()) ?>">
        <input type="hidden" name="action" value="update_password">
        <label>Contraseña actual: <input type="password" name="password_old" required></label><br><br>
        <label>Nueva contraseña:
            <input type="password" name="password_new"
                   minlength="<?= $manager->auth()->getPasswordPolicy()->getMinLength() ?>"
                   maxlength="<?= $manager->auth()->getPasswordPolicy()->getMaxLength() ?>" required>
        </label><br><br>
        <button type="submit">Actualizar contraseña</button>
    </form>

    <h3>Sesiones activas (<?= count($activeSessions) ?>)</h3>
    <form method="POST" action="profile.php">
        <input type="hidden" name="csrf_token" value="<?= htmlspecialchars(AuthRbac::csrfToken()) ?>">
        <input type="hidden" name="action" value="logout_all">
        <button type="submit">Cerrar sesión en todos los dispositivos</button>
    </form>
</body>
</html>
