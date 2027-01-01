<?php

namespace PhpAuth\Controllers;

class SecurityHeaders
{
    public const DEFAULT_CSP =
        "default-src 'self'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'; "
        . "style-src 'self' 'unsafe-inline'";

    /**
     * Determina si la petición llegó por HTTPS, confiando en X-Forwarded-Proto
     * únicamente cuando REMOTE_ADDR pertenece a TRUSTED_PROXIES.
     *
     * @param array<int, string>|null $trustedProxies
     */
    public static function isHttps(?array $trustedProxies = null): bool
    {
        $https = $_SERVER['HTTPS'] ?? null;
        if (is_string($https) && $https !== '' && strtolower($https) !== 'off') {
            return true;
        }

        if (($_SERVER['SERVER_PORT'] ?? null) == 443) {
            return true;
        }

        $remoteAddr = is_string($_SERVER['REMOTE_ADDR'] ?? null) ? trim($_SERVER['REMOTE_ADDR']) : '';
        if ($remoteAddr === '') {
            return false;
        }

        if ($trustedProxies === null) {
            $envProxies = getenv('TRUSTED_PROXIES');
            $trustedProxies = ($envProxies !== false && trim($envProxies) !== '')
                ? array_values(array_filter(array_map('trim', explode(',', $envProxies))))
                : [];
        }

        if ($trustedProxies === [] || !in_array($remoteAddr, $trustedProxies, true)) {
            return false;
        }

        $forwardedProto = is_string($_SERVER['HTTP_X_FORWARDED_PROTO'] ?? null)
            ? strtolower(trim($_SERVER['HTTP_X_FORWARDED_PROTO']))
            : '';
        if ($forwardedProto === '') {
            return false;
        }

        $firstProto = trim(explode(',', $forwardedProto, 2)[0]);
        return $firstProto === 'https';
    }

    /**
     * Aplica cabeceras HTTP de seguridad recomendadas por OWASP.
     */
    public static function apply(bool $noStore = true): void
    {
        if (headers_sent()) {
            return;
        }

        header('X-Content-Type-Options: nosniff');
        header('X-Frame-Options: DENY');
        header('Referrer-Policy: strict-origin-when-cross-origin');
        header('Permissions-Policy: geolocation=(), microphone=(), camera=()');
        header('Content-Security-Policy: ' . self::DEFAULT_CSP);

        if (self::isHttps()) {
            header('Strict-Transport-Security: max-age=31536000; includeSubDomains');
        }

        if ($noStore) {
            header('Cache-Control: no-store, no-cache, must-revalidate, max-age=0');
            header('Pragma: no-cache');
        }
    }
}
