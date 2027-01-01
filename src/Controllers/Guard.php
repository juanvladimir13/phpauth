<?php

namespace PhpAuth\Controllers;

use PhpAuth\Logging\LoggerInterface;
use PhpAuth\Logging\NullLogger;
use PhpAuth\Models\User;

class Guard
{
    private User $user;
    private LoggerInterface $logger;

    /** @var callable(int, ?string, ?string): void|null */
    private $responseHandler;

    /**
     * @param callable(int, ?string, ?string): void|null $responseHandler
     */
    public function __construct(
        ?User $user = null,
        ?callable $responseHandler = null,
        ?LoggerInterface $logger = null
    ) {
        $this->user = $user ?? new User();
        $this->responseHandler = $responseHandler;
        $this->logger = $logger ?? new NullLogger();
    }

    public function setLogger(LoggerInterface $logger): void
    {
        $this->logger = $logger;
    }

    public function check(): bool
    {
        $userId = (int)($_SESSION['user_id'] ?? 0);
        return $userId > 0 && $this->user->isActive($userId);
    }

    public function hasRole(string $role): bool
    {
        $userId = (int)($_SESSION['user_id'] ?? 0);
        return $userId > 0 && $this->user->hasRole($userId, $role);
    }

    /**
     * @param array<int, string> $roles
     */
    public function hasAnyRole(array $roles): bool
    {
        $userId = (int)($_SESSION['user_id'] ?? 0);
        if ($userId <= 0 || $roles === []) {
            return false;
        }

        foreach ($roles as $role) {
            if ($this->user->hasRole($userId, $role)) {
                return true;
            }
        }

        return false;
    }

    public function can(string $permission): bool
    {
        $userId = (int)($_SESSION['user_id'] ?? 0);
        return $userId > 0 && $this->user->hasPermission($userId, $permission);
    }

    /**
     * @param array<int, string> $permissions
     */
    public function canAny(array $permissions): bool
    {
        $userId = (int)($_SESSION['user_id'] ?? 0);
        if ($userId <= 0 || $permissions === []) {
            return false;
        }

        foreach ($permissions as $permission) {
            if ($this->user->hasPermission($userId, $permission)) {
                return true;
            }
        }

        return false;
    }

    /**
     * @param array<int, string> $permissions
     */
    public function canAll(array $permissions): bool
    {
        $userId = (int)($_SESSION['user_id'] ?? 0);
        if ($userId <= 0 || $permissions === []) {
            return false;
        }

        foreach ($permissions as $permission) {
            if (!$this->user->hasPermission($userId, $permission)) {
                return false;
            }
        }

        return true;
    }

    public function refreshSession(): void
    {
        $userId = (int)($_SESSION['user_id'] ?? 0);
        if ($userId <= 0) {
            return;
        }

        $row = $this->user->find($userId);
        if (empty($row)) {
            return;
        }

        $username = is_string($row['username'] ?? null) ? $row['username'] : null;
        if ($username !== null) {
            $_SESSION['username'] = $username;
            $withRole = $this->user->findByUsername($username);
            if ($withRole !== null) {
                $_SESSION['role'] = $withRole['role_name'] ?? null;
            }
        }
    }

    public function requireLogin(string $redirectUrl = '/login.php'): void
    {
        $this->checkLogin($redirectUrl);
    }

    public function requireRole(
        string $role,
        string $redirectUrl = '/login.php',
        ?string $loginRedirectUrl = null
    ): void {
        if (!$this->checkLogin($loginRedirectUrl ?? '/login.php')) {
            return;
        }

        if (!$this->user->hasRole((int)($_SESSION['user_id'] ?? 0), $role)) {
            $this->deny(403, $redirectUrl, '/login.php', 'Acceso denegado. Rol insuficiente.', 'role', $role);
        }
    }

    /**
     * @param array<int, string> $roles
     */
    public function requireAnyRole(
        array $roles,
        string $redirectUrl = '/forbidden.php',
        ?string $loginRedirectUrl = null
    ): void {
        if (!$this->checkLogin($loginRedirectUrl ?? '/login.php')) {
            return;
        }

        if (!$this->hasAnyRole($roles)) {
            $this->deny(
                403,
                $redirectUrl,
                '/login.php',
                'Acceso denegado. Rol insuficiente.',
                'any_role',
                implode('|', $roles)
            );
        }
    }

    public function requireCan(
        string $permission,
        string $redirectUrl = '/login.php',
        ?string $loginRedirectUrl = null
    ): void {
        if (!$this->checkLogin($loginRedirectUrl ?? '/login.php')) {
            return;
        }

        if (!$this->user->hasPermission((int)($_SESSION['user_id'] ?? 0), $permission)) {
            $this->deny(403, $redirectUrl, '/login.php', 'Acceso denegado. Falta permiso.', 'permission', $permission);
        }
    }

    /**
     * @param array<int, string> $permissions
     */
    public function requireAnyPermission(
        array $permissions,
        string $redirectUrl = '/forbidden.php',
        ?string $loginRedirectUrl = null
    ): void {
        if (!$this->checkLogin($loginRedirectUrl ?? '/login.php')) {
            return;
        }

        if (!$this->canAny($permissions)) {
            $this->deny(
                403,
                $redirectUrl,
                '/login.php',
                'Acceso denegado. Falta permiso.',
                'any_permission',
                implode('|', $permissions)
            );
        }
    }

    /**
     * @param array<int, string> $permissions
     */
    public function requireAllPermissions(
        array $permissions,
        string $redirectUrl = '/forbidden.php',
        ?string $loginRedirectUrl = null
    ): void {
        if (!$this->checkLogin($loginRedirectUrl ?? '/login.php')) {
            return;
        }

        if (!$this->canAll($permissions)) {
            $this->deny(
                403,
                $redirectUrl,
                '/login.php',
                'Acceso denegado. Faltan permisos.',
                'all_permissions',
                implode('&', $permissions)
            );
        }
    }

    public static function isJsonRequest(): bool
    {
        $accept = is_string($_SERVER['HTTP_ACCEPT'] ?? null) ? $_SERVER['HTTP_ACCEPT'] : '';
        if ($accept === '' && function_exists('getallheaders')) {
            $headers = getallheaders();
            $normalized = array_change_key_case($headers, CASE_LOWER);
            $accept = $normalized['accept'] ?? '';
        }

        return str_contains(strtolower($accept), 'application/json');
    }

    private function checkLogin(string $redirectUrl): bool
    {
        $userId = (int)($_SESSION['user_id'] ?? 0);
        if ($userId <= 0 || !$this->user->isActive($userId)) {
            $this->deny(401, $redirectUrl, '/login.php', 'No autorizado', 'login');
            return false;
        }

        return true;
    }

    private function sanitizeRedirectUrl(string $url, string $default): string
    {
        if (preg_match('#^/(?!/)[a-zA-Z0-9._/-]*$#', $url) === 1 && !str_contains($url, '..')) {
            return $url;
        }

        $this->logger->warning('guard.open_redirect_blocked', [
            'attempted_url' => $url,
            'fallback_url' => $default,
            'ip' => $this->clientIp(),
        ]);

        return $default;
    }

    private function deny(
        int $statusCode,
        string $redirectUrl,
        string $defaultRedirect,
        string $jsonError,
        string $check,
        ?string $required = null
    ): void {
        $isApi = self::isJsonRequest();
        $safeRedirect = $isApi ? null : $this->sanitizeRedirectUrl($redirectUrl, $defaultRedirect);
        $jsonBody = $isApi ? json_encode(['error' => $jsonError]) : null;
        $payload = is_string($jsonBody) ? $jsonBody : null;

        $this->logger->warning('guard.access_denied', [
            'check' => $check,
            'status' => $statusCode,
            'user_id' => (int)($_SESSION['user_id'] ?? 0),
            'required' => $required,
            'uri' => is_string($_SERVER['REQUEST_URI'] ?? null) ? $_SERVER['REQUEST_URI'] : null,
            'ip' => $this->clientIp(),
            'is_api' => $isApi,
        ]);

        if ($this->responseHandler !== null) {
            ($this->responseHandler)($statusCode, $safeRedirect, $payload);
            return;
        }

        if ($isApi) {
            http_response_code($statusCode);
            header('Content-Type: application/json; charset=utf-8');
            echo $payload ?? '{"error":"Error"}';
            exit;
        }

        header('Location: ' . $safeRedirect);
        exit;
    }

    private function clientIp(): ?string
    {
        return isset($_SERVER['REMOTE_ADDR']) && is_string($_SERVER['REMOTE_ADDR'])
            ? RateLimiter::resolveClientIp()
            : null;
    }
}
