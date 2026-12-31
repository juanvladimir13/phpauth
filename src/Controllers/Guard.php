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
            header('Content-Type: application/json');
            echo $payload ?? '{"error":"Error"}';
            exit;
        }

        header('Location: ' . $safeRedirect);
        exit;
    }

    private function clientIp(): ?string
    {
        return is_string($_SERVER['REMOTE_ADDR'] ?? null) ? $_SERVER['REMOTE_ADDR'] : null;
    }
}
