<?php

namespace App\Database;

use BackedEnum;
use DateTimeInterface;
use DateTimeZone;

/** تحويل القيم بين PHP وPostgreSQL. المبالغ أعداد صحيحة دائماً، ولا يمر هنا أي عدد عشري تقريبي. */
final readonly class Pg
{
    private function __construct(public string $literal) {}

    public static function bytes(?string $binary): ?self
    {
        return $binary === null ? null : new self('\x'.bin2hex($binary));
    }

    /** @param  list<string|int>|null  $values */
    public static function list(?array $values): ?self
    {
        if ($values === null) {
            return null;
        }
        $quoted = array_map(static fn (string|int $v): string => is_int($v) ? (string) $v : '"'.str_replace(['\\', '"'], ['\\\\', '\\"'], $v).'"', $values);

        return new self('{'.implode(',', $quoted).'}');
    }

    /** @param  list<string>  $values */
    public static function bytesList(array $values): self
    {
        return new self('{'.implode(',', array_map(static fn (string $v): string => '"\\\\x'.bin2hex($v).'"', $values)).'}');
    }

    public static function encode(mixed $value): string|int|null
    {
        return match (true) {
            $value === null, is_int($value), is_string($value) => $value,
            is_bool($value) => $value ? 't' : 'f',
            $value instanceof self => $value->literal,
            $value instanceof BackedEnum => $value->value,
            $value instanceof DateTimeInterface => $value->setTimezone(new DateTimeZone('UTC'))->format('Y-m-d H:i:s.uP'),
            default => json_encode($value, JSON_THROW_ON_ERROR | JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_PRESERVE_ZERO_FRACTION),
        };
    }

    public static function decode(mixed $value, string $type): mixed
    {
        if ($value === null) {
            return null;
        }
        if (is_resource($value)) {
            return stream_get_contents($value);
        }

        return match ($type) {
            'json', 'jsonb' => json_decode((string) $value, true, 512, JSON_THROW_ON_ERROR | JSON_BIGINT_AS_STRING),
            'void' => null,
            'int2', 'int4', 'int8' => (int) $value,
            'bool' => is_bool($value) ? $value : in_array($value, ['t', 'true', '1', 1], true),
            '_text', '_int8', '_bool' => self::decodeList((string) $value, $type),
            default => $value,
        };
    }

    /** @return list<string|int|bool> */
    private static function decodeList(string $literal, string $type): array
    {
        $inner = substr($literal, 1, -1);
        if ($inner === '') {
            return [];
        }
        $items = str_getcsv($inner, ',', '"', '\\');

        return array_map(static fn (?string $v): string|int|bool => match ($type) {
            '_int8' => (int) $v,
            '_bool' => $v === 't',
            default => stripslashes((string) $v),
        }, $items);
    }
}
