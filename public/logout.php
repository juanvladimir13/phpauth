<?php

require_once __DIR__ . '/../vendor/autoload.php';
require_once __DIR__ . '/../auth/session.php';

use PhpAuth\AuthRbac;
use PhpAuth\Controllers\Guard;

$manager = AuthRbac::getInstance();
$isApi = Guard::isJsonRequest();

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $csrfToken = is_string($_POST['csrf_token'] ?? null) ? $_POST['csrf_token'] : '';
    if (!AuthRbac::csrfVerify($csrfToken)) {
        http_response_code(403);
        if ($isApi) {
            header('Content-Type: application/json; charset=utf-8');
            echo json_encode(['error' => 'Token CSRF inválido']);
            exit;
        }
        echo '<!DOCTYPE html><html lang="es"><head><meta charset="UTF-8"><title>Error CSRF</title></head><body>';
        echo '<h2>Error de seguridad (403)</h2>';
        echo '<p>Token CSRF inválido. Vuelve a intentarlo desde la página anterior.</p>';
        echo '<p><a href="/login.php">Ir a Iniciar Sesión</a></p>';
        echo '</body></html>';
        exit;
    }

    $manager->auth()->logout();

    if ($isApi) {
        header('Content-Type: application/json; charset=utf-8');
        echo json_encode(['message' => 'Sesión cerrada exitosamente']);
        exit;
    }

    header('Location: /login.php');
    exit;
}

// GET request — redirect to login
header('Location: /login.php');
exit;
