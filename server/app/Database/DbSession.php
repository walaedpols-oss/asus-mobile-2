<?php

namespace App\Database;

use App\Exceptions\DomainError;
use Closure;
use Illuminate\Database\Connection;
use PDO;
use PDOException;
use PDOStatement;
use Throwable;

/**
 * اتصال واحد بقاعدة البيانات بهوية واحدة. يمرّر رمز الجلسة ورقم التتبع كوسيطين في بداية كل معاملة،
 * فلا يظهر الرمز في نص أي أمر، ولا تبقى هوية طلب في اتصال طلب آخر.
 */
final class DbSession
{
    private const RETRIES = 4;

    private int $depth = 0;

    public function __construct(
        private readonly Connection $connection,
        private readonly ?string $token = null,
        private readonly ?string $trace = null,
    ) {}

    public function withToken(?string $token): self
    {
        return new self($this->connection, $token, $this->trace);
    }

    public function connection(): Connection
    {
        return $this->connection;
    }

    /**
     * معاملة واحدة كاملة. تُعاد من أولها عند التعارض، فيجب ألا يكون في العمل أثر خارج القاعدة.
     *
     * @template T
     *
     * @param  Closure(self): T  $work
     * @return T
     */
    public function tx(Closure $work, ?string $reason = null, bool $snapshot = false): mixed
    {
        if ($this->depth > 0) {
            return $work($this);
        }
        for ($attempt = 1; ; $attempt++) {
            $pdo = $this->connection->getPdo();
            try {
                $pdo->beginTransaction();
                $this->depth = 1;
                if ($snapshot) {
                    $pdo->exec('set transaction isolation level repeatable read');
                }
                $set = $pdo->prepare("select set_config('asas.session_token', ?, true), set_config('asas.trace_id', ?, true), set_config('asas.reason', ?, true)");
                $set->execute([$this->token ?? '', $this->trace ?? '', $reason ?? '']);
                $result = $work($this);
                $pdo->commit();

                return $result;
            } catch (Throwable $e) {
                if ($pdo->inTransaction()) {
                    try {
                        $pdo->rollBack();
                    } catch (Throwable) {
                        $this->connection->disconnect();
                    }
                }
                $error = $e instanceof PDOException ? DomainError::fromDatabase($e) : $e;
                if ($error instanceof DomainError && $error->retryable && $attempt < self::RETRIES) {
                    usleep(random_int(5_000, 40_000) * $attempt);

                    continue;
                }
                if ($e instanceof PDOException && $this->lost($e)) {
                    $this->connection->disconnect();
                }
                throw $error;
            } finally {
                $this->depth = 0;
            }
        }
    }

    /**
     * يستدعي دالة بالأسماء: call('api.statement', p_kind: 'customer_available', p_limit: 50).
     * المصفوفات تُرسل jsonb، والأنواع الخاصة بـ Pg::bytes وPg::list.
     */
    public function call(string $function, mixed ...$arguments): mixed
    {
        if (! preg_match('/^[a-z_]+\.[a-z0-9_]+$/', $function)) {
            throw new DomainError('server_error');
        }
        $parts = [];
        $values = [];
        foreach ($arguments as $name => $value) {
            if (! is_string($name) || ! preg_match('/^p(_[a-z0-9_]+)?$/', $name)) {
                throw new DomainError('server_error');
            }
            $parts[] = $name.' => ?';
            $values[] = Pg::encode($value);
        }

        return $this->tx(function () use ($function, $parts, $values): mixed {
            $statement = $this->run('select '.$function.'('.implode(', ', $parts).') as r', $values);
            $row = $statement->fetch(PDO::FETCH_NUM);
            if ($row === false) {
                return null;
            }

            return Pg::decode($row[0], $statement->getColumnMeta(0)['native_type'] ?? 'text');
        });
    }

    /**
     * صفوف عرض أو استعلام قراءة.
     *
     * @param  list<mixed>  $bindings
     * @return list<array<string, mixed>>
     */
    public function rows(string $sql, array $bindings = []): array
    {
        return $this->tx(function () use ($sql, $bindings): array {
            $statement = $this->run($sql, array_map(Pg::encode(...), $bindings));
            $types = [];
            for ($i = 0; $i < $statement->columnCount(); $i++) {
                $meta = $statement->getColumnMeta($i);
                $types[$meta['name']] = $meta['native_type'] ?? 'text';
            }
            $rows = [];
            while ($row = $statement->fetch(PDO::FETCH_ASSOC)) {
                foreach ($row as $column => $value) {
                    $row[$column] = Pg::decode($value, $types[$column]);
                }
                $rows[] = $row;
            }

            return $rows;
        });
    }

    /** @param  list<mixed>  $bindings */
    public function row(string $sql, array $bindings = []): ?array
    {
        return $this->rows($sql, $bindings)[0] ?? null;
    }

    /** @param  list<mixed>  $bindings */
    public function value(string $sql, array $bindings = []): mixed
    {
        $row = $this->row($sql, $bindings);

        return $row === null ? null : reset($row);
    }

    /** @param  list<mixed>  $values */
    private function run(string $sql, array $values): PDOStatement
    {
        $statement = $this->connection->getPdo()->prepare($sql);
        $statement->execute($values);

        return $statement;
    }

    private function lost(PDOException $e): bool
    {
        return in_array((string) ($e->errorInfo[0] ?? ''), ['57P01', '57P02', '57P03', '08006', '08003', '08000'], true) || str_contains($e->getMessage(), 'no connection to the server');
    }
}
