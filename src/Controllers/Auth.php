<?php

namespace PhpAuth\Controllers;

use PhpAuth\Logging\LoggerInterface;
use PhpAuth\Logging\NullLogger;
use PhpAuth\Models\User;
use PhpAuth\Models\UserSession;

class Auth
{
    private const UPDATABLE_FIELDS = ['username', 'email', 'celular'];
    private const ADMIN_UPDATABLE_FIELDS = ['username', 'email', 'celular', 'activo', 'editable', 'role_id'];

    private const MAX_LOGIN_PASSWORD_BYTES = 1024;
    private const DUMMY_PASSWORD_HASH =
        '$argon2id$v=19$m=65536,t=4,p=1$Zms0OFQ2MXR2REYzWm50Sg$olHFZ+zcdIemQ6zLD1XzHO96n4BLJWFRoAvhxDxEiXE';

    private User $user;
    private LoggerInterface $logger;
    private PasswordPolicy $passwordPolicy;
    private ?UserSession $userSession;
    private ?RememberMe $rememberMe;

    public function __construct(
        ?User $user = null,
        ?LoggerInterface $logger = null,
        ?PasswordPolicy $passwordPolicy = null,
        ?UserSession $userSession = null,
        ?RememberMe $rememberMe = null
    ) {
        $this->user = $user ?? new User();
        $this->logger = $logger ?? new NullLogger();
        $this->passwordPolicy = $passwordPolicy ?? PasswordPolicy::fromEnvironment();
        $this->userSession = $userSession;
        $this->rememberMe = $rememberMe;
    }

    public function setLogger(LoggerInterface $logger): void
    {
        $this->logger = $logger;
        $this->rememberMe?->setLogger($logger);
    }

    public function getPasswordPolicy(): PasswordPolicy
    {
        return $this->passwordPolicy;
    }

    public function setPasswordPolicy(PasswordPolicy $passwordPolicy): void
    {
        $this->passwordPolicy = $passwordPolicy;
    }

    public function login(string $username, string $password, bool $remember = false): bool
    {
        $ip = $this->clientIp();
        if (strlen($password) > self::MAX_LOGIN_PASSWORD_BYTES) {
            $this->logger->warning('auth.login.failed', [
                'reason' => 'password_too_long',
                'username' => $username,
                'ip' => $ip,
            ]);
            return false;
        }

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

        $storedHash = (string)($user['password_hash'] ?? '');
        $validPassword = User::passwordHashVerify($password, $storedHash);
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

        $userId = (int)$user['id'];

        if (User::passwordNeedsRehash($storedHash)) {
            $newHash = User::passwordToHash($password);
            if ($this->user->updatePassword($userId, $newHash)) {
                $this->logger->info('auth.password.rehashed', ['user_id' => $userId]);
            }
        }

        if (session_status() === PHP_SESSION_ACTIVE) {
            session_regenerate_id(true);
            $_SESSION['session_created_at'] = time();
            $_SESSION['last_regeneration'] = time();
        }

        Csrf::reset();

        $_SESSION['user_id'] = $userId;
        $_SESSION['username'] = (string)$user['username'];
        $_SESSION['role'] = $user['role_name'] ?? null;

        $this->user->updateLastAccess($userId);

        if (session_status() === PHP_SESSION_ACTIVE && session_id() !== '' && $this->userSession !== null) {
            $userAgent = is_string($_SERVER['HTTP_USER_AGENT'] ?? null) ? $_SERVER['HTTP_USER_AGENT'] : null;
            $this->userSession->create($userId, hash('sha256', session_id()), $ip, $userAgent);
        }

        if ($remember && $this->rememberMe !== null) {
            $this->rememberMe->issue($userId);
        }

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

        if (session_status() === PHP_SESSION_ACTIVE && session_id() !== '' && $this->userSession !== null) {
            $this->userSession->revoke(hash('sha256', session_id()));
        }

        $this->rememberMe?->forget();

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

    public function logoutAllDevices(int $userId): bool
    {
        if ($userId <= 0) {
            return false;
        }

        $revokedSessions = $this->userSession?->revokeAllForUser($userId) ?? 0;
        $revokedTokens = $this->rememberMe?->forgetAllForUser($userId) ?? 0;

        $this->logger->notice('auth.logout_all_devices', [
            'user_id' => $userId,
            'revoked_sessions' => $revokedSessions,
            'revoked_remember_tokens' => $revokedTokens,
        ]);

        return true;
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
            || $roleId <= 0
        ) {
            $this->logger->warning('auth.register.invalid', [
                'username' => $username,
                'role_id' => $roleId,
            ]);
            return false;
        }

        $passwordErrors = $this->passwordPolicy->validate($password);
        if ($passwordErrors !== []) {
            $this->logger->warning('auth.register.weak_password', [
                'username' => $username,
                'errors' => $passwordErrors,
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
        return $this->performUserUpdate($userId, $data, self::UPDATABLE_FIELDS, enforceEditable: true);
    }

    public function adminUpdateUser(int $userId, array $data): bool
    {
        return $this->performUserUpdate($userId, $data, self::ADMIN_UPDATABLE_FIELDS, enforceEditable: false);
    }

    public function setUserActive(int $userId, bool $active): bool
    {
        if ($userId <= 0) {
            return false;
        }

        $updated = $this->user->setActive($userId, $active);
        if (!$updated) {
            $this->logger->error('auth.user.status_update_failed', [
                'user_id' => $userId,
                'activo' => $active,
            ]);
            return false;
        }

        if (!$active) {
            $this->userSession?->revokeAllForUser($userId);
            $this->rememberMe?->forgetAllForUser($userId);
        }

        $this->logger->notice('auth.user.status_updated', [
            'user_id' => $userId,
            'activo' => $active,
        ]);
        return true;
    }

    public function updatePassword(int $userId, string $passwordOld, string $passwordNew): bool
    {
        $passwordErrors = $this->passwordPolicy->validate($passwordNew);
        if ($passwordErrors !== []) {
            $this->logger->warning('auth.password.update_rejected', [
                'user_id' => $userId,
                'reason' => 'weak_new_password',
                'errors' => $passwordErrors,
            ]);
            return false;
        }

        if ($passwordNew === $passwordOld) {
            $this->logger->warning('auth.password.update_rejected', [
                'user_id' => $userId,
                'reason' => 'same_password',
            ]);
            return false;
        }

        $user = $this->user->findByIdWithPassword($userId);
        if ($user === null) {
            $this->logger->warning('auth.password.update_rejected', [
                'user_id' => $userId,
                'reason' => 'user_not_found',
            ]);
            return false;
        }
        if (array_key_exists('activo', $user) && !User::isActiveValue($user['activo'])) {
            $this->logger->warning('auth.password.update_rejected', [
                'user_id' => $userId,
                'reason' => 'user_inactive',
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

        $newPasswordHash = User::passwordToHash($passwordNew);
        if ($this->user->updatePassword($userId, $newPasswordHash)) {
            if (session_status() === PHP_SESSION_ACTIVE && (int)($_SESSION['user_id'] ?? 0) === $userId) {
                $oldSessionId = session_id();
                session_regenerate_id(true);
                $_SESSION['last_regeneration'] = time();
                $newSessionId = session_id();
                if ($this->userSession !== null && $newSessionId !== '') {
                    $newSessionHash = hash('sha256', $newSessionId);
                    if ($oldSessionId !== '' && $newSessionId !== $oldSessionId) {
                        $oldSessionHash = hash('sha256', $oldSessionId);
                        if (!$this->userSession->rotateTokenHash($oldSessionHash, $newSessionHash)) {
                            $userAgent = is_string($_SERVER['HTTP_USER_AGENT'] ?? null)
                                ? $_SERVER['HTTP_USER_AGENT']
                                : null;
                            $this->userSession->create($userId, $newSessionHash, $this->clientIp(), $userAgent);
                        }
                    }
                    $this->userSession->revokeOtherSessions($userId, $newSessionHash);
                }
            } elseif ($this->userSession !== null) {
                $this->userSession->revokeAllForUser($userId);
            }

            $this->rememberMe?->forgetAllForUser($userId);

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
     * Recarga los datos básicos del usuario desde BD y actualiza $_SESSION.
     *
     * @return array<string, mixed>|null
     */
    public function refreshSessionUser(int $userId): ?array
    {
        if ($userId <= 0) {
            return null;
        }

        $row = $this->user->find($userId);
        if (empty($row)) {
            return null;
        }

        $username = is_string($row['username'] ?? null) ? $row['username'] : null;
        if ($username !== null) {
            $_SESSION['username'] = $username;
            $withRole = $this->user->findByUsername($username);
            if ($withRole !== null) {
                $_SESSION['role'] = $withRole['role_name'] ?? null;
                unset($withRole['password_hash']);
                return $withRole;
            }
        }

        return $row;
    }

    /**
     * @param array<int, string> $allowedFields
     */
    private function performUserUpdate(
        int $userId,
        array $data,
        array $allowedFields,
        bool $enforceEditable = true
    ): bool {
        $data = array_intersect_key($data, array_flip($allowedFields));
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

        if ($enforceEditable && array_key_exists('editable', $user) && !User::isActiveValue($user['editable'])) {
            $this->logger->warning('auth.user.update_rejected', [
                'user_id' => $userId,
                'reason' => 'user_not_editable',
            ]);
            return false;
        }

        $fields = array_keys($validated);
        if ($this->user->updateUser($userId, $validated)) {
            if (isset($validated['activo']) && $validated['activo'] === false) {
                $this->userSession?->revokeAllForUser($userId);
                $this->rememberMe?->forgetAllForUser($userId);
            }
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
            } elseif ($field === 'role_id') {
                if ($value !== null && (!is_int($value) || $value <= 0)) {
                    return null;
                }
                $validated['role_id'] = $value;
            }
        }

        return $validated;
    }

    private function clientIp(): ?string
    {
        return isset($_SERVER['REMOTE_ADDR']) && is_string($_SERVER['REMOTE_ADDR'])
            ? RateLimiter::resolveClientIp()
            : null;
    }
}
