<?php

namespace PhpAuth\Controllers;

use PhpAuth\Logging\LoggerInterface;
use PhpAuth\Logging\NullLogger;
use PhpAuth\Models\User;

class Auth
{
    private const UPDATABLE_FIELDS = ['username', 'email', 'celular', 'activo', 'editable'];

    private const DUMMY_PASSWORD_HASH =
        '$argon2id$v=19$m=65536,t=4,p=1$Zms0OFQ2MXR2REYzWm50Sg$olHFZ+zcdIemQ6zLD1XzHO96n4BLJWFRoAvhxDxEiXE';

    private User $user;
    private LoggerInterface $logger;

    public function __construct(?User $user = null, ?LoggerInterface $logger = null)
    {
        $this->user = $user ?? new User();
        $this->logger = $logger ?? new NullLogger();
    }

    public function setLogger(LoggerInterface $logger): void
    {
        $this->logger = $logger;
    }

    public function login(string $username, string $password): bool
    {
        $ip = $this->clientIp();
        $user = $this->user->findByUsername($username);
        if ($user === null) {
            $_ = User::passwordHashVerify($password, self::DUMMY_PASSWORD_HASH);
            $this->logger->warning('auth.login.failed', [
                'reason' => 'user_not_found',
                'username' => $username,
                'ip' => $ip,
            ]);
            return false;
        }

        $validPassword = User::passwordHashVerify($password, (string)($user['password_hash'] ?? ''));
        $isActive = User::isActiveValue($user['activo'] ?? false);

        if (!$validPassword || !$isActive) {
            $this->logger->warning('auth.login.failed', [
                'reason' => !$validPassword ? 'invalid_password' : 'user_inactive',
                'user_id' => (int)$user['id'],
                'username' => (string)$user['username'],
                'ip' => $ip,
            ]);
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

        $this->logger->info('auth.login.success', [
            'user_id' => $userId,
            'username' => (string)$user['username'],
            'role' => $user['role_name'] ?? null,
            'ip' => $ip,
        ]);

        return true;
    }

    public function logout(): void
    {
        $userId = $_SESSION['user_id'] ?? null;
        $username = $_SESSION['username'] ?? null;
        $ip = $this->clientIp();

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

        $this->logger->info('auth.logout', [
            'user_id' => $userId,
            'username' => $username,
            'ip' => $ip,
        ]);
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
            $this->logger->warning('auth.register.invalid', [
                'username' => $username,
                'role_id' => $roleId,
            ]);
            return false;
        }

        $hash = User::passwordToHash($password);
        $userId = $this->user->createUser($username, $email, $hash, $roleId);
        if ($userId !== 0) {
            $this->logger->info('auth.register.success', [
                'user_id' => $userId,
                'username' => $username,
                'role_id' => $roleId,
            ]);
            return true;
        }

        $this->logger->error('auth.register.failed', [
            'username' => $username,
            'role_id' => $roleId,
        ]);
        return false;
    }

    public function updateUser(int $userId, array $data): bool
    {
        $data = array_intersect_key($data, array_flip(self::UPDATABLE_FIELDS));
        if (empty($data)) {
            $this->logger->warning('auth.user.update_rejected', [
                'user_id' => $userId,
                'reason' => 'empty_data',
            ]);
            return false;
        }

        $validated = $this->validateUpdatableData($data);
        if ($validated === null) {
            $this->logger->warning('auth.user.update_rejected', [
                'user_id' => $userId,
                'reason' => 'invalid_data',
            ]);
            return false;
        }

        $user = $this->user->find($userId);
        if (empty($user)) {
            $this->logger->warning('auth.user.update_rejected', [
                'user_id' => $userId,
                'reason' => 'user_not_found',
            ]);
            return false;
        }

        if (array_key_exists('editable', $user) && !User::isActiveValue($user['editable'])) {
            $this->logger->warning('auth.user.update_rejected', [
                'user_id' => $userId,
                'reason' => 'user_not_editable',
            ]);
            return false;
        }

        $fields = array_keys($validated);
        if ($this->user->updateUser($userId, $validated)) {
            $this->logger->info('auth.user.updated', [
                'user_id' => $userId,
                'fields' => $fields,
            ]);
            return true;
        }

        $this->logger->error('auth.user.update_failed', [
            'user_id' => $userId,
            'fields' => $fields,
        ]);
        return false;
    }

    public function updatePassword(int $userId, string $passwordOld, string $passwordNew): bool
    {
        if ($passwordNew === '') {
            $this->logger->warning('auth.password.update_rejected', [
                'user_id' => $userId,
                'reason' => 'empty_new_password',
            ]);
            return false;
        }

        $user = $this->user->find($userId);
        if (empty($user)) {
            $this->logger->warning('auth.password.update_rejected', [
                'user_id' => $userId,
                'reason' => 'user_not_found',
            ]);
            return false;
        }
        if (!User::passwordHashVerify($passwordOld, (string)($user['password_hash'] ?? ''))) {
            $this->logger->warning('auth.password.update_rejected', [
                'user_id' => $userId,
                'reason' => 'invalid_old_password',
            ]);
            return false;
        }

        $newHash = User::passwordToHash($passwordNew);
        if ($this->user->updatePassword($userId, $newHash)) {
            $this->logger->notice('auth.password.updated', [
                'user_id' => $userId,
            ]);
            return true;
        }

        $this->logger->error('auth.password.update_failed', [
            'user_id' => $userId,
        ]);
        return false;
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

    private function clientIp(): ?string
    {
        return is_string($_SERVER['REMOTE_ADDR'] ?? null) ? $_SERVER['REMOTE_ADDR'] : null;
    }
}
