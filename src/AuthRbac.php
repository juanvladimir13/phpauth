<?php

namespace PhpAuth;

use PhpAuth\Controllers\Auth;
use PhpAuth\Controllers\Csrf;
use PhpAuth\Controllers\Guard;
use PhpAuth\Controllers\RateLimiter;
use PhpAuth\Controllers\RememberMe;
use PhpAuth\Logging\FileLogger;
use PhpAuth\Logging\LoggerInterface;
use PhpAuth\Models\UserSession;
use PhpAuth\Rbac\AuthManager;

/**
 * AuthRbac — Singleton que centraliza el acceso a todos los
 * componentes del sistema de autenticación y autorización.
 *
 * Uso:
 *   $manager = AuthRbac::getInstance();
 *   $manager->auth()->login($username, $password);
 *   $manager->guard()->requireLogin();
 *   AuthRbac::csrfToken();
 *   $manager->rateLimiter()->isLockedOut($ip);
 *   $manager->rbac()->seed();
 *   $manager->logger()->info('evento');
 */
class AuthRbac
{
    /** @var self|null */
    private static ?self $instance = null;

    private ?Auth $auth = null;
    private ?Guard $guard = null;
    /** @var array<string, RateLimiter> */
    private array $rateLimiters = [];
    private ?AuthManager $rbacSeeder = null;
    private ?LoggerInterface $logger = null;
    private ?UserSession $userSession = null;
    private ?RememberMe $rememberMe = null;

    /**
     * Constructor privado — impide instanciación directa.
     */
    private function __construct()
    {
    }

    /**
     * Evita la clonación de la instancia singleton.
     */
    private function __clone()
    {
    }

    /**
     * Evita la deserialización de la instancia singleton.
     *
     * @throws \RuntimeException
     */
    public function __wakeup(): void
    {
        throw new \RuntimeException('No se puede deserializar un singleton.');
    }

    /**
     * Evita la deserialización de la instancia singleton.
     *
     * @param array<mixed> $data
     * @throws \RuntimeException
     */
    public function __unserialize(array $data): void
    {
        throw new \RuntimeException('No se puede deserializar un singleton.');
    }

    /**
     * Obtiene la instancia única de AuthRbac.
     */
    public static function getInstance(): self
    {
        if (self::$instance === null) {
            self::$instance = new self();
        }

        return self::$instance;
    }

    /**
     * Logger PSR-3 configurado desde variables de entorno.
     */
    public function logger(): LoggerInterface
    {
        if ($this->logger === null) {
            $this->logger = FileLogger::fromEnvironment();
        }

        return $this->logger;
    }

    /**
     * Reemplaza el logger y lo propaga a los componentes ya instanciados.
     */
    public function setLogger(LoggerInterface $logger): void
    {
        $this->logger = $logger;

        $this->auth?->setLogger($logger);
        $this->guard?->setLogger($logger);
        foreach ($this->rateLimiters as $rateLimiter) {
            $rateLimiter->setLogger($logger);
        }
        $this->rbacSeeder?->setLogger($logger);
        $this->rememberMe?->setLogger($logger);
    }

    /**
     * Modelo para gestión de sesiones activas en BD.
     */
    public function userSessions(): UserSession
    {
        if ($this->userSession === null) {
            $this->userSession = new UserSession();
        }

        return $this->userSession;
    }

    /**
     * Controlador de tokens "Recordarme" (selector + validator).
     */
    public function rememberMe(): RememberMe
    {
        if ($this->rememberMe === null) {
            $this->rememberMe = new RememberMe(logger: $this->logger());
        }

        return $this->rememberMe;
    }

    /**
     * Controlador de autenticación (login, logout, register).
     */
    public function auth(): Auth
    {
        if ($this->auth === null) {
            $this->auth = new Auth(
                logger: $this->logger(),
                userSession: $this->userSessions(),
                rememberMe: $this->rememberMe()
            );
        }

        return $this->auth;
    }

    /**
     * Controlador de autorización / middleware (requireLogin, requireRole, requireCan).
     */
    public function guard(): Guard
    {
        if ($this->guard === null) {
            $this->guard = new Guard(logger: $this->logger());
        }

        return $this->guard;
    }

    /**
     * Genera un token CSRF (atajo estático).
     */
    public static function csrfToken(): string
    {
        return Csrf::generateToken();
    }

    /**
     * Verifica un token CSRF (atajo estático).
     */
    public static function csrfVerify(?string $token): bool
    {
        $logger = self::$instance !== null ? self::$instance->logger() : null;
        return Csrf::verifyToken($token, $logger);
    }

    /**
     * Controlador de rate limiting para intentos de login.
     */
    public function rateLimiter(int $maxAttempts = 5, int $lockoutTime = 900): RateLimiter
    {
        $key = $maxAttempts . ':' . $lockoutTime;
        if (!isset($this->rateLimiters[$key])) {
            $this->rateLimiters[$key] = new RateLimiter($maxAttempts, $lockoutTime, logger: $this->logger());
        }

        return $this->rateLimiters[$key];
    }

    /**
     * Seeder RBAC (roles, permisos y usuarios desde YAML).
     */
    public function rbac(): AuthManager
    {
        if ($this->rbacSeeder === null) {
            $this->rbacSeeder = new AuthManager(logger: $this->logger());
        }

        return $this->rbacSeeder;
    }

    /**
     * Reinicia la instancia singleton.
     * Útil para testing o reset completo del estado.
     */
    public static function resetInstance(): void
    {
        self::$instance = null;
    }
}
