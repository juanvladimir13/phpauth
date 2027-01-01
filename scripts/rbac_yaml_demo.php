<?php

/**
 * RBAC YAML Demo — Creación de usuarios con roles y permisos mediante YAML
 *
 * Uso: php scripts/rbac_yaml_demo.php
 */

require_once __DIR__ . '/../vendor/autoload.php';

use PhpAuth\AuthRbac;
use PhpAuth\Models\User;

echo "=== RBAC YAML Demo: Roles y Permisos Granulares ===\n\n";

try {
    $sync = in_array('--sync', array_slice($argv, 1), true);
    $manager = AuthRbac::getInstance();
    $manager->rbac()->seed(verbose: true, sync: $sync);

    echo "--- 5. Matriz de permisos por usuario ---\n\n";

    $userModel = new User();

    $config = \PhpAuth\Rbac\AuthManager::parseYamlSafe(__DIR__ . '/../auth/rbac.yml', $manager->logger());
    $allPermissions = is_array($config) && is_array($config['permissions'] ?? null)
        ? $config['permissions']
        : [];

    printf("%-20s %-12s", "Usuario", "Rol");
    foreach ($allPermissions as $p) {
        printf(" %-18s", $p);
    }
    echo "\n";
    echo str_repeat('-', 20 + 12 + 19 * count($allPermissions)) . "\n";

    $users = is_array($config) && is_array($config['users'] ?? null) ? $config['users'] : [];
    foreach ($users as $cfg) {
        $user = $userModel->findByUsername($cfg['username']);
        if (!$user) {
            continue;
        }

        printf("%-20s %-12s", $user['username'], $user['role_name'] ?? 'Sin rol');

        foreach ($allPermissions as $permName) {
            $has = $userModel->hasPermission((int)$user['id'], $permName);
            printf(" %-18s", $has ? '✔' : '—');
        }
        echo "\n";
    }

    echo "\n--- Demo completa ---\n";
} catch (\Exception $e) {
    echo "[ERROR] " . $e->getMessage() . "\n";
}
