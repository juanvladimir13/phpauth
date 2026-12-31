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
            header('Content-Type: application/json');
            echo json_encode(['error' => 'Token CSRF inválido']);
            exit;
        }
        header('Location: /login.php');
        exit;
    }

    $manager->auth()->logout();

    if ($isApi) {
        header('Content-Type: application/json');
        echo json_encode(['message' => 'Sesión cerrada exitosamente']);
        exit;
    }

    header('Location: /login.php');
    exit;
}

// GET request — redirect to login
header('Location: /login.php');
exit;
