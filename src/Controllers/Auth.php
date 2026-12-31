<?php

namespace PhpAuth\Controllers;

use PhpAuth\Models\User;

class Auth
{
    private const UPDATABLE_FIELDS = ['username', 'email', 'celular', 'activo', 'editable'];

    private const DUMMY_PASSWORD_HASH =
        '$argon2id$v=19$m=65536,t=4,p=1$Zms0OFQ2MXR2REYzWm50Sg$olHFZ+zcdIemQ6zLD1XzHO96n4BLJWFRoAvhxDxEiXE';

    private User $user;

    public function __construct(?User $user = null)
    {
        $this->user = $user ?? new User();
    }

    public function login(string $username, string $password): bool
    {
        $user = $this->user->findByUsername($username);
        if ($user === null) {
            $_ = User::passwordHashVerify($password, self::DUMMY_PASSWORD_HASH);
            return false;
        }

        $validPassword = User::passwordHashVerify($password, (string)($user['password_hash'] ?? ''));
        $isActive = User::isActiveValue($user['activo'] ?? false);

        if (!$validPassword || !$isActive) {
            return false;
        }

        if (session_status() === PHP_SESSION_ACTIVE) {
            session_regenerate_id(true);
        }

        unset($_SESSION['csrf_token']);

        $userId = (int)$user['id'];
        $_SESSION['user_id'] = $userId;
        $_SESSION['username'] = (string)$user['username'];
        $_SESSION['role'] = $user['role_name'] ?? null;

        $this->user->updateLastAccess($userId);

        return true;
    }

    public function logout(): void
    {
        $_SESSION = [];

        if (ini_get('session.use_cookies') && !headers_sent()) {
            $params = session_get_cookie_params();
            $sessionName = session_name();
            if ($sessionName !== false) {
                setcookie($sessionName, '', [
                    'expires' => time() - 42000,
                    'path' => $params['path'],
                    'domain' => $params['domain'],
                    'secure' => $params['secure'],
                    'httponly' => $params['httponly'],
                    'samesite' => $params['samesite'],
                ]);
            }
        }

        if (session_status() === PHP_SESSION_ACTIVE) {
            session_destroy();
        }
    }

    public function register(string $username, string $email, string $password, int $roleId): bool
    {
        $username = trim($username);
        $email = trim($email);

        if (
            $username === ''
            || mb_strlen($username) > 50
            || $email === ''
            || strlen($email) > 255
            || !filter_var($email, FILTER_VALIDATE_EMAIL)
            || $password === ''
            || $roleId <= 0
        ) {
            return false;
        }

        $hash = User::passwordToHash($password);
        return $this->user->createUser($username, $email, $hash, $roleId) !== 0;
    }

    public function updateUser(int $userId, array $data): bool
    {
        $data = array_intersect_key($data, array_flip(self::UPDATABLE_FIELDS));
        if (empty($data)) {
            return false;
        }

        $validated = $this->validateUpdatableData($data);
        if ($validated === null) {
            return false;
        }

        $user = $this->user->find($userId);
        if (empty($user)) {
            return false;
        }

        if (array_key_exists('editable', $user) && !User::isActiveValue($user['editable'])) {
            return false;
        }

        return $this->user->updateUser($userId, $validated);
    }

    public function updatePassword(int $userId, string $passwordOld, string $passwordNew): bool
    {
        if ($passwordNew === '') {
            return false;
        }

        $user = $this->user->find($userId);
        if (empty($user)) {
            return false;
        }
        if (!User::passwordHashVerify($passwordOld, (string)($user['password_hash'] ?? ''))) {
            return false;
        }

        $newHash = User::passwordToHash($passwordNew);
        return $this->user->updatePassword($userId, $newHash);
    }

    /**
     * @param array<string, mixed> $data
     * @return array<string, mixed>|null
     */
    private function validateUpdatableData(array $data): ?array
    {
        $validated = [];

        foreach ($data as $field => $value) {
            if ($field === 'username') {
                if (!is_string($value)) {
                    return null;
                }
                $trimmed = trim($value);
                if ($trimmed === '' || mb_strlen($trimmed) > 50) {
                    return null;
                }
                $validated['username'] = $trimmed;
            } elseif ($field === 'email') {
                if (!is_string($value)) {
                    return null;
                }
                $trimmed = trim($value);
                if ($trimmed === '' || strlen($trimmed) > 255 || !filter_var($trimmed, FILTER_VALIDATE_EMAIL)) {
                    return null;
                }
                $validated['email'] = $trimmed;
            } elseif ($field === 'celular') {
                if ($value !== null && (!is_string($value) || mb_strlen($value) > 15)) {
                    return null;
                }
                $validated['celular'] = $value;
            } elseif ($field === 'activo' || $field === 'editable') {
                if (!is_bool($value)) {
                    return null;
                }
                $validated[$field] = $value;
            }
        }

        return $validated;
    }
}
