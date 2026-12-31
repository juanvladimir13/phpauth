<?php

namespace PhpAuth\Controllers;

use PhpAuth\Models\User;

class Guard
{
    private User $user;

    /** @var callable(int, ?string, ?string): void|null */
    private $responseHandler;

    /**
     * @param callable(int, ?string, ?string): void|null $responseHandler
     */
    public function __construct(?User $user = null, ?callable $responseHandler = null)
    {
        $this->user = $user ?? new User();
        $this->responseHandler = $responseHandler;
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
            $this->deny(403, $redirectUrl, '/login.php', 'Acceso denegado. Rol insuficiente.');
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
            $this->deny(403, $redirectUrl, '/login.php', 'Acceso denegado. Falta permiso.');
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
            $this->deny(401, $redirectUrl, '/login.php', 'No autorizado');
            return false;
        }

        return true;
    }

    private function sanitizeRedirectUrl(string $url, string $default): string
    {
        if (preg_match('#^/(?!/)[a-zA-Z0-9._/-]*$#', $url) === 1 && !str_contains($url, '..')) {
            return $url;
        }

        return $default;
    }

    private function deny(int $statusCode, string $redirectUrl, string $defaultRedirect, string $jsonError): void
    {
        $isApi = self::isJsonRequest();
        $safeRedirect = $isApi ? null : $this->sanitizeRedirectUrl($redirectUrl, $defaultRedirect);
        $jsonBody = $isApi ? json_encode(['error' => $jsonError]) : null;
        $payload = is_string($jsonBody) ? $jsonBody : null;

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

        header('Location: ' . $this->sanitizeRedirectUrl($redirectUrl, $defaultRedirect));
        exit;
    }
}
