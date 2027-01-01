<?php

require_once __DIR__ . '/../vendor/autoload.php';
require_once __DIR__ . '/../auth/session.php';

use PhpAuth\AuthRbac;
use PhpAuth\Controllers\Guard;
use PhpAuth\Controllers\RateLimiter;

$manager = AuthRbac::getInstance();
$isApi = Guard::isJsonRequest();
$error = '';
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
        echo '<p>Token CSRF inválido. Posible ataque detectado o sesión expirada.</p>';
        echo '<p><a href="login.php">Volver a Iniciar Sesión</a></p>';
        echo '</body></html>';
        exit;
    }

    $username = is_string($_POST['username'] ?? null) ? trim($_POST['username']) : '';
    $password = is_string($_POST['password'] ?? null) ? $_POST['password'] : '';
    $remember = isset($_POST['remember']) && $_POST['remember'] === '1';
    $ip = RateLimiter::resolveClientIp();

    if ($username === '' || $password === '') {
        $error = 'Usuario y contraseña son obligatorios.';
        $statusCode = 400;
    } elseif (strlen($password) > 1024) {
        $error = 'Credenciales incorrectas.';
        $statusCode = 401;
    } elseif ($manager->rateLimiter()->isLockedOut($ip) || $manager->rateLimiter()->isUserLockedOut($username)) {
        $retryAfter = max(
            $manager->rateLimiter()->remainingLockoutSeconds($ip),
            $manager->rateLimiter()->remainingUserLockoutSeconds($username)
        );
        if ($retryAfter > 0 && !headers_sent()) {
            header('Retry-After: ' . $retryAfter);
        }
        $error = 'Demasiados intentos fallidos. Por favor, intenta más tarde.';
        $statusCode = 429;
    } else {
        if ($manager->auth()->login($username, $password, $remember)) {
            $manager->rateLimiter()->recordAttempt($username, $ip, true);
            if ($isApi) {
                http_response_code(200);
                header('Content-Type: application/json; charset=utf-8');
                echo json_encode([
                    'message' => 'Inicio de sesión exitoso',
                    'user' => [
                        'username' => $_SESSION['username'],
                        'role' => $_SESSION['role'],
                    ],
                ]);
                exit;
            }
            header('Location: dashboard.php');
            exit;
        }

        $manager->rateLimiter()->recordAttempt($username, $ip, false);
        $error = 'Credenciales incorrectas.';
        $statusCode = 401;
    }
}

if ($isApi && $error !== '') {
    http_response_code($statusCode);
    header('Content-Type: application/json; charset=utf-8');
    echo json_encode(['error' => $error]);
    exit;
}
?>
<!DOCTYPE html>
<html lang="es">
<head>
    <meta charset="UTF-8">
    <title>Iniciar Sesión</title>
</head>
<body>
    <h2>Iniciar Sesión</h2>
    <?php if ($error): ?><p style="color:red;">
        <?= htmlspecialchars($error) ?></p>
    <?php endif; ?>

    <form method="POST" action="login.php">
        <input type="hidden" name="csrf_token" value="<?= htmlspecialchars(AuthRbac::csrfToken()) ?>">
        <label>Usuario: <input type="text" name="username" maxlength="50" required></label><br><br>
        <label>Contraseña: <input type="password" name="password" maxlength="1024" required></label><br><br>
        <label><input type="checkbox" name="remember" value="1"> Recordarme</label><br><br>
        <button type="submit">Ingresar</button>
    </form>
    <p>¿No tienes cuenta? <a href="register.php">Regístrate</a></p>
</body>
</html>
