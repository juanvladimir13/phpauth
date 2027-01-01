<?php

require_once __DIR__ . '/../vendor/autoload.php';
require_once __DIR__ . '/../auth/session.php';

use PhpAuth\AuthRbac;
use PhpAuth\Controllers\Guard;
use PhpAuth\Controllers\RateLimiter;

$manager = AuthRbac::getInstance();
$isApi = Guard::isJsonRequest();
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
        echo '<!DOCTYPE html><html lang="es"><head><meta charset="UTF-8"><title>Error CSRF</title></head><body>';
        echo '<h2>Error de seguridad (403)</h2>';
        echo '<p>Token CSRF inválido o sesión expirada.</p>';
        echo '<p><a href="register.php">Volver a Registro</a></p>';
        echo '</body></html>';
        exit;
    }

    $username = is_string($_POST['username'] ?? null) ? trim($_POST['username']) : '';
    $email = is_string($_POST['email'] ?? null) ? trim($_POST['email']) : '';
    $password = is_string($_POST['password'] ?? null) ? $_POST['password'] : '';
    $ip = RateLimiter::resolveClientIp();

    if ($manager->rateLimiter()->isLockedOut($ip, 'register')) {
        $retryAfter = $manager->rateLimiter()->remainingLockoutSeconds($ip, 'register');
        if ($retryAfter > 0 && !headers_sent()) {
            header('Retry-After: ' . $retryAfter);
        }
        $error = 'Demasiados intentos. Por favor, intenta más tarde.';
        $statusCode = 429;
    } elseif ($username === '' || mb_strlen($username) > 50) {
        $error = 'El nombre de usuario es obligatorio y no debe superar los 50 caracteres.';
        $statusCode = 400;
    } elseif (strlen($email) > 255 || !filter_var($email, FILTER_VALIDATE_EMAIL)) {
        $error = 'El formato de email no es válido.';
        $statusCode = 400;
    } elseif (($passwordErrors = $manager->auth()->getPasswordPolicy()->validate($password)) !== []) {
        $error = implode(' ', $passwordErrors);
        $statusCode = 400;
    } else {
        $clienteRole = $manager->rbac()->getRoleModel()->findByName('cliente');
        if ($clienteRole === null) {
            $manager->logger()->critical('register.missing_default_role', ['role' => 'cliente']);
            $error = 'Configuración de roles incompleta. Contacta al administrador.';
            $statusCode = 500;
        } elseif ($manager->auth()->register($username, $email, $password, (int)$clienteRole['id'])) {
            $manager->rateLimiter()->recordAttempt($username, $ip, true, 'register');
            $success = 'Usuario registrado exitosamente. Ahora puedes iniciar sesión.';
            $statusCode = 201;
        } else {
            $error = 'Ocurrió un error al registrar el usuario.';
            $statusCode = 400;
            $manager->rateLimiter()->recordAttempt($username, $ip, false, 'register');
        }
    }
}

if ($isApi && ($error !== '' || $success !== '')) {
    http_response_code($statusCode);
    header('Content-Type: application/json; charset=utf-8');
    echo json_encode($error !== '' ? ['error' => $error] : ['message' => $success]);
    exit;
}
?>
<!DOCTYPE html>
<html lang="es">
<head>
    <meta charset="UTF-8">
    <title>Registro</title>
</head>
<body>
    <h2>Registro</h2>
    <?php if ($error): ?><p style="color:red;"><?= htmlspecialchars($error) ?></p><?php endif; ?>
    <?php if ($success): ?>
        <p style="color:green;"><?= htmlspecialchars($success) ?></p>
        <p><a href="login.php">Ir a Iniciar Sesión</a></p>
    <?php else: ?>
        <form method="POST" action="register.php">
            <input type="hidden" name="csrf_token" value="<?= htmlspecialchars(AuthRbac::csrfToken()) ?>">
            <label>Usuario: <input type="text" name="username" maxlength="50" required></label><br><br>
            <label>Email: <input type="email" name="email" maxlength="255" required></label><br><br>
            <label>Contraseña:
                <input type="password" name="password"
                       minlength="<?= $manager->auth()->getPasswordPolicy()->getMinLength() ?>"
                       maxlength="<?= $manager->auth()->getPasswordPolicy()->getMaxLength() ?>" required>
            </label><br><br>
            <button type="submit">Registrarme</button>
        </form>
    <?php endif; ?>
</body>
</html>
