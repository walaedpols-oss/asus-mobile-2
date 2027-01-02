<?php

namespace Tests\Support;

use App\Database\DbSession;
use App\Database\Pg;
use Illuminate\Support\Facades\DB;
use PDO;

/**
 * من يعمل في الاختبار: المالك والموظفون وأصحاب الحسابات، كل منهم باتصاله ورمز جلسته.
 * كل عملية حساسة تمر بمسارها الكامل: حفظ، ثم تحدٍّ، ثم استهلاك، ثم تسجيل، ثم تنفيذ.
 */
final class World
{
    public const ORIGIN = 'https://confirm.example.com';

    public const RP = 'confirm.example.com';

    /** @var array<string, int> */
    private array $ids = [];

    public function panel(string $who): DbSession
    {
        return new DbSession(DB::connection($who === 'owner' ? 'owner-panel' : 'panel'), 't-panel-'.$who, 'trace-test');
    }

    public function confirmPage(string $who): DbSession
    {
        return new DbSession(DB::connection($who === 'owner' ? 'owner-confirm' : 'confirm'), 't-confirm-'.$who, 'trace-test');
    }

    public function app(string $who): DbSession
    {
        return new DbSession(DB::connection('api'), 't-app-'.$who, 'trace-test');
    }

    public function guest(string $connection = 'api'): DbSession
    {
        return new DbSession(DB::connection($connection));
    }

    public function worker(): DbSession
    {
        return new DbSession(DB::connection('worker'));
    }

    public function admin(): PDO
    {
        return TestDatabase::admin(config('database.connections.api.database'));
    }

    /** استعلام بحساب مدير القاعدة، لقراءة النتيجة كما هي. */
    public function value(string $sql, array $bindings = []): mixed
    {
        $statement = $this->admin()->prepare($sql);
        $statement->execute($bindings);

        return $statement->fetchColumn();
    }

    public function rows(string $sql, array $bindings = []): array
    {
        $statement = $this->admin()->prepare($sql);
        $statement->execute($bindings);

        return $statement->fetchAll(PDO::FETCH_ASSOC);
    }

    /** يغيّر وقتاً أو حالة لتجهيز الاختبار، متجاوزاً المشغّلات عمداً. */
    public function force(string $sql, array $bindings = []): void
    {
        $pdo = $this->admin();
        $pdo->exec("set session_replication_role = 'replica'");
        $pdo->prepare($sql)->execute($bindings);
    }

    public function id(string $who): int
    {
        return $this->ids[$who] ??= (int) $this->value('select d.account_id from auth.devices d where d.name = ? order by d.id limit 1', ['جوال '.$who]);
    }

    public function no(string $who): string
    {
        return (string) $this->value('select account_no from core.accounts where id = ?', [$this->id($who)]);
    }

    public function staffId(string $who): int
    {
        return (int) $this->value('select id from auth.staff where email = ?', [$who.'@example.test']);
    }

    /** رصيد نوع واحد بعملة الحساب. */
    public function balance(string $who, string $kind = 'customer_available'): int
    {
        return (int) $this->value('select coalesce(sum(b.balance), 0) from ledger.ledger_accounts a join ledger.balances b on b.ledger_account_id = a.id where a.account_id = ? and a.kind = ?', [$this->id($who), $kind]);
    }

    /** رصيد حساب من حسابات المنصة. */
    public function book(string $kind, string $currency = 'YER-A'): int
    {
        return (int) $this->value('select coalesce(sum(b.balance), 0) from ledger.ledger_accounts a join ledger.balances b on b.ledger_account_id = a.id where a.kind = ? and a.currency = ?', [$kind, $currency]);
    }

    public function region(string $code = 'gov'): int
    {
        return (int) $this->value('select id from core.regions where code = ?', [$code]);
    }

    public function district(string $code = 'gov'): int
    {
        return (int) $this->value('select min(d.id) from core.districts d where core.region_of_district(d.id) = ?', [$this->region($code)]);
    }

    public function money(string $name): int
    {
        return (int) $this->value('select id from treasury.money_accounts where name = ?', [$name]);
    }

    /** يحفظ العملية الحساسة ولا يؤكدها. */
    public function request(string $who, string $action, ?int $subject = null, array $payload = [], ?string $reason = 'سبب مكتوب للاختبار'): int
    {
        return $this->panel($who)->call('panel.request_action', p_action: $action, p_subject: $subject, p_payload: (object) $payload, p_reason: $reason);
    }

    /** تأكيد كامل من صفحة التأكيد بأحد مفاتيح صاحبه. */
    public function confirm(string $who, int $operation, int $key = 1, ?int $count = 0): array
    {
        $page = $this->confirmPage($who);
        $prefix = $who === 'owner' ? 'owner.c_' : 'confirm.';
        $challenge = $page->call($prefix.'begin_action', p_op: $operation, p_origin: self::ORIGIN, p_rp: self::RP);
        if (! $challenge['ok']) {
            return $challenge;
        }
        $used = $page->call($prefix.'consume', p_challenge: Pg::bytes(hex2bin($challenge['challenge'])), p_credential: Pg::bytes("cred-{$who}-{$key}"));
        if (! $used['ok']) {
            return $used;
        }

        return $page->call($prefix.'record', p_id: $used['id'], p_accepted: true, p_reason: null, p_passkey: $used['passkey_id'], p_count: $count, p_assertion: (object) ['test' => true], p_device: 'اختبار');
    }

    /** حفظ وتأكيد وتنفيذ. وإن لزم شخص ثانٍ يؤكد هو أيضاً من حسابه ومفتاحه. */
    public function act(string $who, string $action, ?int $subject = null, array $payload = [], ?string $second = null, ?string $reason = 'سبب مكتوب للاختبار'): array
    {
        $operation = $this->request($who, $action, $subject, $payload, $reason);
        $this->confirm($who, $operation);
        $result = $this->panel($who)->call('panel.execute_action', p_op: $operation);
        if ($second !== null && $result['status'] === 'waiting_second') {
            $this->confirm($second, $operation);
            $result = $this->panel($second)->call('panel.execute_action', p_op: $operation);
        }

        return $result + ['op' => $operation];
    }

    /** إثبات الرمز السري لغرض واحد، كما يفعله الخادم بعد فحص الرمز. */
    public function pin(string $who, string $purpose, ?int $document = null, ?string $digest = null): array
    {
        return $this->app($who)->call('api.verify_pin', p_digest: Pg::bytes(self::pinDigest($who)), p_purpose: $purpose, p_document: $document, p_doc_digest: Pg::bytes($digest), p_signature: Pg::bytes($digest === null ? null : 'signature'));
    }

    public static function pinDigest(string $who): string
    {
        return hash('sha256', 'pin-'.$who, true);
    }

    /** إيداع حقيقي في كشف البنك، يُطابق بطلب ويعتمده المحاسب. */
    public function fund(string $who, int $amount, string $bank = 'بنك عدن'): void
    {
        $reference = 'DEP-'.$who.'-'.bin2hex(random_bytes(4));
        $line = $this->deposit($bank, $amount, $reference);
        $funding = $this->panel('accountant')->call('panel.create_funding', p_account_no: $this->no($who), p_line: $line);
        $this->act('accountant', 'FND', $funding, ['line_id' => $line], 'accountant2', null);
    }

    /** يرفع كشفاً فيه سطر واحد، ويعيد رقم السطر. الرافع غير المحاسب الذي يعتمد. */
    public function deposit(string $bank, int $amount, string $reference): int
    {
        $money = $this->money($bank);
        $last = $this->rows('select closing, statement_at from treasury.bank_statements where money_id = ? order by statement_at desc limit 1', [$money])[0] ?? null;
        $opening = (int) ($last['closing'] ?? 0);
        $at = (string) $this->value('select greatest(clock_timestamp(), ?::timestamptz + interval \'1 millisecond\')', [$last['statement_at'] ?? '2020-01-01']);
        $this->panel('uploader')->call('panel.upload_statement', p_money: $money, p_opening: $opening, p_closing: $opening + $amount, p_at: $at,
            p_lines: [['booked_at' => $at, 'amount' => $amount, 'reference' => $reference, 'description' => 'إيداع']], p_file: null);

        return (int) $this->value('select id from treasury.bank_statement_lines where money_id = ? and reference = ? order by id desc limit 1', [$money, $reference]);
    }
}
