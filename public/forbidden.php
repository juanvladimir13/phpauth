<?php

require_once __DIR__ . '/../vendor/autoload.php';
require_once __DIR__ . '/../auth/session.php';

http_response_code(403);
?>
<!DOCTYPE html>
<html lang="es">
<head>
    <meta charset="UTF-8">
    <title>Acceso denegado</title>
</head>
<body>
    <h2>Acceso denegado (403)</h2>
    <p>No tienes los permisos necesarios para acceder a esta página.</p>
    <p><a href="/login.php">Volver a Iniciar Sesión</a></p>
</body>
</html>
