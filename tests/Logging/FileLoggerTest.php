<?php

namespace Tests\Logging;

use PhpAuth\Logging\FileLogger;
use PhpAuth\Logging\LogLevel;
use PhpAuth\Logging\NullLogger;
use PHPUnit\Framework\TestCase;

class FileLoggerTest extends TestCase
{
    private string $tempDir;

    protected function setUp(): void
    {
        parent::setUp();
        $this->tempDir = sys_get_temp_dir() . '/phpauth_logger_test_' . bin2hex(random_bytes(6));
    }

    protected function tearDown(): void
    {
        putenv('LOG_ENABLED=false');
        putenv('LOG_PATH');
        putenv('LOG_CHANNEL');
        putenv('LOG_LEVEL');
        putenv('LOG_FORMAT');

        $this->removeDirectory($this->tempDir);
        parent::tearDown();
    }

    public function testCreatesDirectoryAndWritesDailyLogFile(): void
    {
        $logger = new FileLogger($this->tempDir, 'auth_app', LogLevel::INFO, 'line');
        $logger->info('auth.login.success', ['user_id' => 42, 'username' => 'juan']);

        $expectedFile = $this->tempDir . '/auth_app-' . gmdate('Y-m-d') . '.log';
        $this->assertSame($expectedFile, $logger->getCurrentLogFile());
        $this->assertFileExists($expectedFile);

        $content = (string)file_get_contents($expectedFile);
        $this->assertStringContainsString('auth_app.INFO: auth.login.success', $content);
        $this->assertStringContainsString('"user_id":42', $content);
        $this->assertStringContainsString('"username":"juan"', $content);
    }

    public function testFiltersEntriesBelowMinimumLevel(): void
    {
        $logger = new FileLogger($this->tempDir, 'filter', LogLevel::WARNING, 'line');
        $logger->debug('skip.debug');
        $logger->info('skip.info');
        $logger->notice('skip.notice');
        $logger->warning('keep.warning');
        $logger->error('keep.error');

        $content = (string)file_get_contents($logger->getCurrentLogFile());
        $this->assertStringNotContainsString('skip.debug', $content);
        $this->assertStringNotContainsString('skip.info', $content);
        $this->assertStringNotContainsString('skip.notice', $content);
        $this->assertStringContainsString('keep.warning', $content);
        $this->assertStringContainsString('keep.error', $content);
    }

    public function testThrowsOnInvalidLevelAndFormat(): void
    {
        try {
            new FileLogger($this->tempDir, 'app', 'not-a-level');
            $this->fail('Expected InvalidArgumentException for invalid level.');
        } catch (\InvalidArgumentException) {
            $this->addToAssertionCount(1);
        }

        try {
            new FileLogger($this->tempDir, 'app', LogLevel::INFO, 'xml');
            $this->fail('Expected InvalidArgumentException for invalid format.');
        } catch (\InvalidArgumentException) {
            $this->addToAssertionCount(1);
        }
    }

    public function testThrowsOnInvalidLevelPassedToLog(): void
    {
        $logger = new FileLogger($this->tempDir);

        $this->expectException(\InvalidArgumentException::class);
        $logger->log('bogus', 'message');
    }

    public function testWritesJsonFormatEntries(): void
    {
        $logger = new FileLogger($this->tempDir, 'api', LogLevel::DEBUG, 'json');
        $logger->info('user.created', ['username' => 'ana']);

        $lines = file($logger->getCurrentLogFile(), FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
        $this->assertIsArray($lines);
        $this->assertCount(1, $lines);

        /** @var array<string, mixed> $decoded */
        $decoded = json_decode($lines[0], true, 512, JSON_THROW_ON_ERROR);
        $this->assertSame('api', $decoded['channel']);
        $this->assertSame('info', $decoded['level']);
        $this->assertSame('user.created', $decoded['message']);
        $this->assertSame(['username' => 'ana'], $decoded['context']);
        $this->assertArrayHasKey('timestamp', $decoded);
    }

    public function testInterpolatesRedactsSensitiveKeysAndSanitizesCrlf(): void
    {
        $logger = new FileLogger($this->tempDir, 'sec', LogLevel::INFO, 'json');
        $logger->warning("login {username} token {csrf_token}\r\nFORGED", [
            'username' => "juan\nadmin",
            'password' => 'super-secret',
            'password_hash' => '$argon2id$hash',
            'csrf_token' => 'raw-csrf',
            'nested' => [
                'secret' => 'inner-secret',
                'safe' => 'visible',
            ],
            'user_password' => 'compound-pass',
            'access_token' => 'compound-token',
            'x-api-key' => 'compound-key',
        ]);

        $raw = (string)file_get_contents($logger->getCurrentLogFile());
        $this->assertStringNotContainsString('super-secret', $raw);
        $this->assertStringNotContainsString('$argon2id$hash', $raw);
        $this->assertStringNotContainsString('raw-csrf', $raw);
        $this->assertStringNotContainsString('inner-secret', $raw);
        $this->assertStringNotContainsString('compound-pass', $raw);
        $this->assertStringNotContainsString('compound-token', $raw);
        $this->assertStringNotContainsString('compound-key', $raw);

        $lines = file($logger->getCurrentLogFile(), FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
        $this->assertIsArray($lines);
        $this->assertCount(1, $lines);

        /** @var array<string, mixed> $decoded */
        $decoded = json_decode($lines[0], true, 512, JSON_THROW_ON_ERROR);
        $this->assertSame('login juan\\nadmin token [REDACTED]\\nFORGED', $decoded['message']);
        /** @var array<string, mixed> $context */
        $context = $decoded['context'];
        $this->assertSame('[REDACTED]', $context['password']);
        $this->assertSame('[REDACTED]', $context['csrf_token']);
        /** @var array<string, mixed> $nested */
        $nested = $context['nested'];
        $this->assertSame('[REDACTED]', $nested['secret']);
        $this->assertSame('visible', $nested['safe']);
    }

    public function testFormatsThrowableInContext(): void
    {
        $logger = new FileLogger($this->tempDir, 'err', LogLevel::ERROR, 'json');
        $logger->error('operation.failed', ['exception' => new \RuntimeException("boom\nline2", 500)]);

        $raw = (string)file_get_contents($logger->getCurrentLogFile());
        /** @var array<string, mixed> $decoded */
        $decoded = json_decode(trim($raw), true, 512, JSON_THROW_ON_ERROR);
        /** @var array<string, mixed> $context */
        $context = $decoded['context'];
        /** @var array<string, mixed> $exception */
        $exception = $context['exception'];
        $this->assertSame(\RuntimeException::class, $exception['class']);
        $this->assertSame('boom\\nline2', $exception['message']);
        $this->assertSame(500, $exception['code']);
    }

    public function testFromEnvironmentReturnsNullLoggerWhenDisabled(): void
    {
        putenv('LOG_ENABLED=false');
        $logger = FileLogger::fromEnvironment();

        $this->assertInstanceOf(NullLogger::class, $logger);
    }

    public function testFromEnvironmentReadsEnvVarsAndEnvFile(): void
    {
        $envFile = $this->tempDir . '.env';
        file_put_contents(
            $envFile,
            "LOG_ENABLED=true\nLOG_PATH={$this->tempDir}\nLOG_CHANNEL=custom\nLOG_LEVEL=debug\nLOG_FORMAT=json\n"
        );

        putenv('LOG_ENABLED');
        putenv('LOG_PATH');
        putenv('LOG_CHANNEL');
        putenv('LOG_LEVEL');
        putenv('LOG_FORMAT');

        $logger = FileLogger::fromEnvironment($envFile);
        $this->assertInstanceOf(FileLogger::class, $logger);
        $this->assertSame($this->tempDir, $logger->getDirectory());
        $this->assertSame('custom', $logger->getChannel());
        $this->assertSame('debug', $logger->getMinLevel());
        $this->assertSame('json', $logger->getFormat());

        @unlink($envFile);
    }

    public function testHandlesUnwritablePathGracefully(): void
    {
        $blockingFile = $this->tempDir . '_file';
        file_put_contents($blockingFile, 'not a dir');

        $previousErrorLog = ini_set('error_log', '/dev/null');
        try {
            $logger = new FileLogger($blockingFile, 'blocked', LogLevel::INFO);
            $logger->info('should.not.throw');
            $this->assertFileExists($blockingFile);
        } finally {
            if ($previousErrorLog !== false) {
                ini_set('error_log', $previousErrorLog);
            }
            @unlink($blockingFile);
        }
    }

    public function testRedactsExtendedSensitiveKeys(): void
    {
        $logger = new FileLogger($this->tempDir, 'sec', LogLevel::INFO, 'json');
        $logger->info('event', [
            'session_id' => 'abc123',
            'selector' => 'sel456',
            'validator' => 'val789',
            'remember' => 'rem000',
            'username' => 'juan',
        ]);

        $content = file_get_contents($logger->getCurrentLogFile());
        $this->assertIsString($content);
        $decoded = json_decode(trim($content), true);
        $this->assertIsArray($decoded);
        $this->assertSame('[REDACTED]', $decoded['context']['session_id']);
        $this->assertSame('[REDACTED]', $decoded['context']['selector']);
        $this->assertSame('[REDACTED]', $decoded['context']['validator']);
        $this->assertSame('[REDACTED]', $decoded['context']['remember']);
        $this->assertSame('juan', $decoded['context']['username']);
    }

    public function testPruneOldLogsDeletesExpiredFilesOnly(): void
    {
        mkdir($this->tempDir, 0750, true);
        $oldDate = gmdate('Y-m-d', time() - (10 * 86400));
        $recentDate = gmdate('Y-m-d', time() - 86400);

        $oldFile = $this->tempDir . '/app-' . $oldDate . '.log';
        $recentFile = $this->tempDir . '/app-' . $recentDate . '.log';
        $otherFile = $this->tempDir . '/other-' . $oldDate . '.log';

        file_put_contents($oldFile, "old\n");
        file_put_contents($recentFile, "recent\n");
        file_put_contents($otherFile, "other\n");

        $logger = new FileLogger($this->tempDir, 'app', LogLevel::INFO, 'line', 7);
        $deleted = $logger->pruneOldLogs();

        $this->assertSame(1, $deleted);
        $this->assertFileDoesNotExist($oldFile);
        $this->assertFileExists($recentFile);
        $this->assertFileExists($otherFile);
    }

    private function removeDirectory(string $dir): void
    {
        if (!is_dir($dir)) {
            return;
        }

        $items = scandir($dir);
        if ($items === false) {
            return;
        }

        foreach ($items as $item) {
            if ($item === '.' || $item === '..') {
                continue;
            }
            $path = $dir . '/' . $item;
            if (is_dir($path)) {
                $this->removeDirectory($path);
            } else {
                @unlink($path);
            }
        }

        @rmdir($dir);
    }
}
