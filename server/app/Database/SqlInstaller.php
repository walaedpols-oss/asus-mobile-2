<?php

namespace App\Database;

use Illuminate\Database\Connection;
use RuntimeException;

/**
 * يبني قاعدة البيانات من ملفات SQL: الجداول، ثم الدوال، ثم المشغّلات، ثم المنح، ثم البيانات المرجعية.
 * كل ملف باسم الدور الذي يملك ما فيه، وفي معاملة واحدة مع بقية الملفات.
 */
final class SqlInstaller
{
    /** ملفات يملكها دور هوية المالك، لا دور الدفتر. */
    private const OWNER_FILES = ['040_owner.sql', '015_owner_identity.sql', '065_owner_access.sql', '020_owner.sql'];

    private const ALL = ['schema', 'procedures', 'triggers', 'grants', 'seed'];

    public function __construct(private readonly Connection $connection) {}

    public function install(string $environment): void
    {
        $this->run(self::ALL, $environment);
    }

    /** الدوال والمنح وحدها: تُعاد عند كل نشر، فلا يبقى في القاعدة جسم دالة قديم. */
    public function refresh(string $environment): void
    {
        $this->run(['procedures', 'grants', 'seed'], $environment);
    }

    /** @return list<string> */
    public static function files(string ...$directories): array
    {
        $files = [];
        foreach ($directories as $directory) {
            $found = glob(database_path($directory.'/*.sql')) ?: [];
            sort($found);
            array_push($files, ...$found);
        }

        return $files;
    }

    /** @param list<string> $directories */
    private function run(array $directories, string $environment): void
    {
        if (! in_array($environment, ['live', 'test'], true)) {
            throw new RuntimeException('نوع البيئة يجب أن يكون live أو test');
        }
        $this->connection->statement('select set_config(?, ?, true), set_config(?, ?, true), set_config(?, ?, true)', [
            'asas.seed_decisions', $this->json('decisions.json'),
            'asas.seed_actions', $this->json('sensitive-actions.json'),
            'asas.seed_environment', $environment,
        ]);
        // تشير بعض الدوال إلى دوال تُنشأ بعدها، فتُفحص أجسامها كلها في الاختبارات بدل وقت الإنشاء
        $this->connection->unprepared('set local check_function_bodies = off');
        foreach (self::files(...$directories) as $file) {
            $role = in_array(basename($file), self::OWNER_FILES, true) ? 'asas_owner_identity' : 'asas_ledger_owner';
            $this->connection->unprepared("set local role {$role}");
            $this->connection->unprepared((string) file_get_contents($file));
        }
        $this->connection->unprepared('reset role');
    }

    private function json(string $name): string
    {
        return json_encode(json_decode((string) file_get_contents(resource_path($name)), true, 512, JSON_THROW_ON_ERROR), JSON_THROW_ON_ERROR | JSON_UNESCAPED_UNICODE);
    }
}
