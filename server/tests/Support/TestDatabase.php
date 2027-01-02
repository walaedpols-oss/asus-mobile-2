<?php

namespace Tests\Support;

use Illuminate\Support\Facades\Artisan;
use Illuminate\Support\Facades\DB;
use PDO;
use RuntimeException;

/**
 * قاعدة PostgreSQL حقيقية لكل اختبار، منسوخة من قالب بُني بالترقيات نفسها التي تعمل في التشغيل.
 * يتصل كل جزء بحسابه من الحسابات السبعة، فتُختبر الصلاحيات كما هي لا كما يفترضها الكود.
 */
final class TestDatabase
{
    private const CONNECTIONS = ['api', 'worker', 'panel', 'confirm', 'owner-panel', 'owner-confirm', 'migrator'];

    private static ?PDO $admin = null;

    /** @var array<string, string> */
    private static array $templates = [];

    public static function password(string $role): string
    {
        return 'test-'.$role;
    }

    /** اتصال مدير القاعدة. يستخدمه الاختبار لتجهيز الحالة وللمحاولات المباشرة التي يجب أن يرفضها المشغّل. */
    public static function admin(string $database = 'postgres'): PDO
    {
        $pdo = new PDO(sprintf('pgsql:host=%s;port=%s;dbname=%s', self::env('TEST_DB_HOST', '127.0.0.1'), self::env('TEST_DB_PORT', '55417'), $database),
            self::env('TEST_DB_USER', 'postgres'), self::env('TEST_DB_PASSWORD', 'dev-only'), [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION, PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC]);
        $pdo->exec("set client_min_messages = warning; set timezone = 'UTC'");

        return $pdo;
    }

    /** ينسخ القالب المطلوب إلى قاعدة هذا المشغّل، ويعيد اسمها. */
    public static function fresh(string $template): string
    {
        $source = self::template($template);
        $name = 'asas_t_'.(self::env('TEST_TOKEN', '') ?: getmypid());
        self::root()->exec("drop database if exists {$name} with (force)");
        self::root()->exec("create database {$name} template {$source} strategy file_copy");
        self::root()->exec("revoke all on database {$name} from public");
        foreach (self::roles() as $role) {
            self::root()->exec("grant connect on database {$name} to {$role}");
        }
        self::point($name);

        return $name;
    }

    public static function drop(): void
    {
        foreach (self::CONNECTIONS as $connection) {
            DB::purge($connection);
        }
    }

    /** يوجّه الاتصالات السبعة إلى قاعدة بعينها. */
    public static function point(string $database): void
    {
        foreach (self::CONNECTIONS as $name) {
            config([
                "database.connections.{$name}.host" => self::env('TEST_DB_HOST', '127.0.0.1'),
                "database.connections.{$name}.port" => self::env('TEST_DB_PORT', '55417'),
                "database.connections.{$name}.database" => $database,
                "database.connections.{$name}.password" => self::password((string) config("database.connections.{$name}.username")),
            ]);
            DB::purge($name);
        }
    }

    private static function template(string $kind): string
    {
        if (isset(self::$templates[$kind])) {
            return self::$templates[$kind];
        }
        $name = 'asas_'.$kind.'_'.self::hash($kind);
        $root = self::root();
        $root->exec('select pg_advisory_lock(7421)');
        try {
            if (! $root->query("select 1 from pg_database where datname = '{$name}'")->fetchColumn()) {
                self::build($kind, $name);
            }
        } finally {
            $root->exec('select pg_advisory_unlock(7421)');
        }

        return self::$templates[$kind] = $name;
    }

    private static function build(string $kind, string $name): void
    {
        $root = self::root();
        $work = $name.'_build';
        $root->exec("drop database if exists {$work} with (force)");
        if ($kind === 'empty') {
            $root->exec("create database {$work} template template0 encoding 'UTF8' locale 'C.UTF-8'");
            $admin = self::admin($work);
            $admin->exec((string) file_get_contents(database_path('bootstrap/roles.sql')));
            foreach (self::roles() as $role) {
                $admin->exec(sprintf("alter role %s password '%s'", $role, self::password($role)));
            }
            unset($admin);
            self::point($work);
            if (Artisan::call('migrate', ['--database' => 'migrator', '--force' => true]) !== 0) {
                throw new RuntimeException('تعذر بناء قالب القاعدة: '.Artisan::output());
            }
        } else {
            $source = self::template('empty');
            $root->exec("create database {$work} template {$source} strategy file_copy");
            self::point($work);
            (new WorldBuilder(new World))->build($kind);
        }
        self::drop();
        $root->exec("alter database {$work} rename to {$name}");
        foreach ($root->query("select datname from pg_database where datname like 'asas_{$kind}_%' and datname <> '{$name}'")->fetchAll(PDO::FETCH_COLUMN) as $old) {
            $root->exec("drop database if exists {$old} with (force)");
        }
    }

    private static function hash(string $kind): string
    {
        $files = glob(database_path('*/*.{sql,php}'), GLOB_BRACE) ?: [];
        array_push($files, resource_path('decisions.json'), resource_path('sensitive-actions.json'));
        if ($kind !== 'empty') {
            array_push($files, __DIR__.'/World.php', __DIR__.'/WorldBuilder.php');
        }
        sort($files);

        return substr(hash('sha256', implode('', array_map(static fn (string $f): string => hash_file('sha256', $f), $files))), 0, 12);
    }

    /** @return list<string> */
    private static function roles(): array
    {
        return array_map(static fn (string $name): string => (string) config("database.connections.{$name}.username"), self::CONNECTIONS);
    }

    private static function root(): PDO
    {
        return self::$admin ??= self::admin();
    }

    private static function env(string $key, string $default): string
    {
        $value = $_SERVER[$key] ?? $_ENV[$key] ?? getenv($key);

        return is_string($value) && $value !== '' ? $value : $default;
    }
}
