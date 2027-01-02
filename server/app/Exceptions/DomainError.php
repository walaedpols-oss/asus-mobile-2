<?php

namespace App\Exceptions;

use PDOException;
use RuntimeException;

/**
 * خطأ له رمز ثابت ونص عربي. لا يحمل قيم الطلب ولا نص أمر قاعدة البيانات، فلا يتسرب منه شيء إلى سجل أو شاشة.
 */
final class DomainError extends RuntimeException
{
    private const STATUS = [
        'not_authenticated' => 401, 'identity_wrong_connection' => 401,
        'permission_denied' => 403, 'owner_only' => 403, 'not_in_network' => 404, 'ability_missing' => 403,
        'account_not_found' => 404, 'document_not_found' => 404, 'file_not_found' => 404,
        'sync_cursor_expired' => 410, 'app_outdated' => 426, 'rate_limited' => 429,
        'busy' => 503, 'timeout' => 503, 'server_error' => 500, 'maintenance' => 503,
    ];

    /** أخطاء PostgreSQL التي تُعاد فيها المعاملة من أولها. */
    private const RETRY = ['40001', '40P01'];

    /** في الاختبارات وحدها يُحفظ الخطأ الأصلي معه، لمعرفة السبب. وفي التشغيل لا يُحفظ حتى لا تصل قيمه إلى سجل. */
    public static bool $keepOriginal = false;

    public function __construct(
        public readonly string $errorCode,
        public readonly ?string $context = null,
        public readonly ?int $retryAfter = null,
        public readonly bool $retryable = false,
        public readonly ?string $sqlState = null,
        ?PDOException $original = null,
    ) {
        parent::__construct($errorCode, 0, self::$keepOriginal ? $original : null);
    }

    public static function fromDatabase(PDOException $e): self
    {
        $state = (string) ($e->errorInfo[0] ?? $e->getCode());
        $message = (string) ($e->errorInfo[2] ?? '');
        if ($state === 'AS001' && preg_match('/ERROR:\s+([a-z0-9_]+)/', $message, $m)) {
            $detail = preg_match('/DETAIL:\s+(.*?)(?:\nCONTEXT:|\nHINT:|$)/s', $message, $d) ? trim($d[1]) : null;

            return new self($m[1], $detail === '' ? null : $detail, sqlState: $state, original: $e);
        }

        return match (true) {
            in_array($state, self::RETRY, true) => new self('busy', retryable: true, sqlState: $state, original: $e),
            $state === '55P03' => new self('busy', sqlState: $state, original: $e),
            $state === '57014' => new self('timeout', sqlState: $state, original: $e),
            $state === '42501' => new self('permission_denied', sqlState: $state, original: $e),
            // قيد في القاعدة أوقف ما لم تفحصه دالة. لا يُعرض اسم القيد، ويُكتب في السجل وحده
            str_starts_with($state, '23') => new self('rejected_by_database', self::constraint($message), sqlState: $state, original: $e),
            str_starts_with($state, '22') => new self('request_invalid', sqlState: $state, original: $e),
            default => new self('server_error', $state, sqlState: $state, original: $e),
        };
    }

    public static function fromResult(array $result): self
    {
        return new self((string) ($result['code'] ?? 'request_invalid'), retryAfter: isset($result['retry_after']) ? (int) $result['retry_after'] : null);
    }

    public function status(): int
    {
        return self::STATUS[$this->errorCode] ?? 422;
    }

    public function text(): string
    {
        $key = 'errors.'.$this->errorCode;
        $text = trans($key, [], 'ar');

        return $text === $key ? (string) trans('errors.unknown', [], 'ar') : (string) $text;
    }

    public function toArray(): array
    {
        return array_filter(['code' => $this->errorCode, 'message' => $this->text(), 'detail' => $this->errorCode === 'server_error' || $this->errorCode === 'rejected_by_database' ? null : $this->context, 'retry_after' => $this->retryAfter], static fn ($v) => $v !== null);
    }

    private static function constraint(string $message): ?string
    {
        return preg_match('/constraint "([a-z0-9_]+)"/', $message, $m) ? $m[1] : null;
    }
}
