<?php

namespace Tests;

use App\Exceptions\DomainError;
use Closure;
use PDO;
use PDOException;
use Tests\Support\TestDatabase;
use Tests\Support\World;

/** اختبار على PostgreSQL حقيقية، لكل حالة قاعدتها المستقلة. */
abstract class DatabaseTestCase extends TestCase
{
    /** empty: قاعدة مركّبة بلا أشخاص. world: مالك وموظفون وشبكة وحسابات جاهزة للعمل. */
    protected string $template = 'world';

    protected World $w;

    private string $database;

    protected function setUp(): void
    {
        parent::setUp();
        $this->database = TestDatabase::fresh($this->template);
        $this->w = new World;
    }

    protected function tearDown(): void
    {
        TestDatabase::drop();
        parent::tearDown();
    }

    /** مدير القاعدة على قاعدة هذا الاختبار. */
    protected function admin(): PDO
    {
        return TestDatabase::admin($this->database);
    }

    /** ينفذ أمراً مباشراً بأحد الحسابات السبعة، خارج كود الخادم كله. */
    protected function raw(string $connection): PDO
    {
        $c = config("database.connections.{$connection}");

        return new PDO("pgsql:host={$c['host']};port={$c['port']};dbname={$c['database']}", $c['username'], $c['password'], [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION, PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC]);
    }

    /** يجب أن يُرفض العمل بهذا السبب نفسه، لا بأي سبب آخر. */
    protected function assertRefused(string $code, Closure $work, string $message = ''): void
    {
        try {
            $result = $work();
        } catch (DomainError $e) {
            $this->assertSame($code, $e->errorCode, trim($message.' | التفصيل: '.$e->context));

            return;
        }
        if (is_array($result) && ($result['ok'] ?? null) === false) {
            $this->assertSame($code, $result['code'] ?? null, $message);

            return;
        }
        $this->fail(trim($message." قُبل ما يجب أن يُرفض بالسبب {$code}. النتيجة: ".json_encode($result, JSON_UNESCAPED_UNICODE)));
    }

    /** أمر SQL مباشر يجب أن ترفضه القاعدة بإحدى هذه الحالات. */
    protected function assertSqlRefused(PDO $pdo, string $sql, string|array $states, string $message = ''): void
    {
        try {
            $pdo->exec($sql);
        } catch (PDOException $e) {
            $this->assertContains((string) $e->errorInfo[0], (array) $states, trim($message.' | '.$e->errorInfo[2]));

            return;
        }
        $this->fail(trim($message.' قبلت القاعدة: '.$sql));
    }

    /** مجموع الدفتر صفر في كل عملة، وكل رصيد يساوي مجموع قيوده. يُفحص في نهاية كل اختبار مالي. */
    protected function assertBooksBalanced(): void
    {
        $problems = $this->admin()->query('select * from ledger.find_problems()')->fetchAll();
        $this->assertSame([], $problems, 'الدفتر غير متوازن: '.json_encode($problems, JSON_UNESCAPED_UNICODE));
    }
}
