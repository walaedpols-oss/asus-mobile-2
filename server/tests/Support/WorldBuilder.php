<?php

namespace Tests\Support;

use App\Database\DbSession;
use App\Database\Pg;
use Illuminate\Support\Facades\DB;
use RuntimeException;

/**
 * يبني عالماً كاملاً بالإجراءات الحقيقية نفسها: المالك ومفتاحاه، والموظفون، والمناطق والحسابات البنكية والحدود،
 * ثم الشبكة والعملاء بجوالاتهم، ثم فتح الأقفال في بيئة التجربة. لا يضيف رصيداً: كل اختبار يضيف ما يحتاجه.
 */
final class WorldBuilder
{
    private const STAFF = ['accountant' => 'accountant', 'accountant2' => 'accountant', 'uploader' => 'accountant', 'operations' => 'operations', 'operations2' => 'operations', 'support' => 'support', 'support2' => 'support', 'executor' => 'executor', 'executor2' => 'executor', 'stock' => 'stock'];

    public function __construct(private readonly World $w) {}

    public function build(string $kind): void
    {
        $this->owner();
        foreach (self::STAFF as $who => $role) {
            $this->staff($who, $role);
        }
        // المحاسب هو «الشخص الثاني» الذي يختاره المالك: يمنحه الموافقة الثانية على رفع الحدود وسحب الأرباح
        foreach (['security.second', 'drawings.view', 'drawings.approve'] as $permission) {
            $this->w->act('owner', 'PERM.SET', $this->w->staffId('accountant'), ['permission' => $permission, 'allowed' => true]);
        }
        $this->places();
        $this->money();
        $this->limits();
        $this->terms();
        $this->network();
        $this->locks();
    }

    private function owner(): void
    {
        $migrator = new DbSession(DB::connection('migrator'));
        $migrator->tx(function (DbSession $db): void {
            $db->connection()->getPdo()->exec('set local role asas_owner_identity');
            $db->call('owner.create_owner', p_name: 'مالك الاختبار', p_email: 'owner@example.test', p_link_token: 'link-owner');
        });
        $page = $this->w->confirmPage('owner');
        $page->call('owner.c_use_link', p_token: 'link-owner', p_salt: Pg::bytes(str_repeat('s', 16)), p_digest: Pg::bytes(hash('sha256', 'password-owner', true)), p_version: 1, p_session_token: 't-confirm-owner', p_device_token: 'device-owner', p_ip: '127.0.0.1', p_agent: 'اختبار');
        $this->register('owner', 1, array_map(static fn (int $i): string => hash('sha256', "recovery-code-{$i}", true), range(1, 10)));
        $this->enter('owner');
        // المفتاح الثاني يُضاف بتوقيع من الأول
        $this->w->act('owner', 'KEY.ADD', null, [], null, null);
        $this->register('owner', 2);
    }

    private function staff(string $who, string $role): void
    {
        $roleId = (int) $this->w->value('select id from auth.roles where code = ?', [$role]);
        $added = $this->w->act('owner', 'STAFF.ADD', null, ['name' => 'موظف '.$who, 'email' => $who.'@example.test', 'role_id' => $roleId]);
        $this->w->panel('owner')->call('panel.create_staff_link', p_op: $added['op'], p_token: 'link-'.$who);
        $this->w->confirmPage($who)->call('confirm.use_link', p_token: 'link-'.$who, p_salt: Pg::bytes(str_repeat('s', 16)), p_digest: Pg::bytes(hash('sha256', 'password-'.$who, true)), p_version: 1, p_session_token: 't-confirm-'.$who, p_ip: '127.0.0.1', p_agent: 'اختبار');
        $registered = $this->register($who, 1);
        $key = (int) $this->w->value('select id from auth.staff_passkeys where staff_id = ?', [$this->w->staffId($who)]);
        $this->w->act('owner', 'KEY.APPROVE', $key, ['match_code' => $registered['match_code']], null, null);
        $login = $this->w->confirmPage($who)->call('confirm.login', p_email: $who.'@example.test', p_digest: Pg::bytes(hash('sha256', 'password-'.$who, true)), p_token: 't-confirm-'.$who.'-2', p_ip: '127.0.0.1', p_agent: 'اختبار');
        if (! $login['ok']) {
            throw new RuntimeException('تعذر دخول الموظف '.$who.': '.json_encode($login));
        }
        // جلسة التسجيل انتهت مع التسجيل، فتُنقل الجلسة الجديدة إلى الرمز الثابت الذي تعرفه الاختبارات
        $this->w->force('update auth.staff_sessions set token_hash = sha256(convert_to(?, \'UTF8\')) where id = (select min(id) from auth.staff_sessions where staff_id = ?)', ['expired-'.$who, $this->w->staffId($who)]);
        $this->w->force("update auth.staff_sessions set token_hash = auth.token_hash('staff-confirm', ?) where staff_id = ? and ended_at is null", ['t-confirm-'.$who, $this->w->staffId($who)]);
        $this->login($who);
        $this->enter($who);
    }

    private function register(string $who, int $key, array $codes = []): array
    {
        $page = $this->w->confirmPage($who);
        $prefix = $who === 'owner' ? 'owner.c_' : 'confirm.';
        $challenge = $page->call($prefix.'begin_register', p_origin: World::ORIGIN, p_rp: World::RP);
        $used = $page->call($prefix.'consume', p_challenge: Pg::bytes(hex2bin($challenge['challenge'])), p_credential: Pg::bytes("cred-{$who}-{$key}"));
        $arguments = ['p_id' => $used['id'], 'p_credential' => Pg::bytes("cred-{$who}-{$key}"), 'p_public_key' => Pg::bytes('public-key'), 'p_record' => (object) ['test' => true], 'p_count' => 0, 'p_name' => "مفتاح {$key}"];
        if ($who === 'owner') {
            $arguments['p_code_hashes'] = Pg::bytesList($codes);
        }

        return $page->call($prefix.'record_registration', ...$arguments);
    }

    private function login(string $who): void
    {
        $page = $this->w->confirmPage($who);
        $challenge = $page->call('confirm.begin_login', p_origin: World::ORIGIN, p_rp: World::RP);
        $used = $page->call('confirm.consume', p_challenge: Pg::bytes(hex2bin($challenge['challenge'])), p_credential: Pg::bytes("cred-{$who}-1"));
        $page->call('confirm.record', p_id: $used['id'], p_accepted: true, p_reason: null, p_passkey: $used['passkey_id'], p_count: 0, p_assertion: (object) ['test' => true], p_device: 'اختبار');
    }

    private function enter(string $who): void
    {
        $this->w->confirmPage($who)->call($who === 'owner' ? 'owner.c_handoff' : 'confirm.handoff', p_code: 'handoff-'.$who);
        if (! $this->w->panel($who)->call('panel.accept_handoff', p_code: 'handoff-'.$who, p_token: 't-panel-'.$who, p_ip: '127.0.0.1', p_agent: 'اختبار')) {
            throw new RuntimeException('تعذر دخول اللوحة: '.$who);
        }
    }

    private function places(): void
    {
        $owner = $this->w->panel('owner');
        foreach (['gov' => ['عدن', ['المنصورة', 'الشيخ عثمان', 'كريتر']], 'sanaa' => ['أمانة العاصمة', ['الوحدة', 'السبعين']]] as $region => [$governorate, $districts]) {
            $id = (int) $this->w->value('select id from core.governorates where name = ?', [$governorate]);
            foreach ($districts as $district) {
                $owner->call('panel.save_district', p_id: null, p_governorate: $id, p_name: $district, p_active: true, p_region: $this->w->region($region));
            }
            $owner->call('panel.set_region_active', p_id: $this->w->region($region), p_active: true, p_reason: 'بدء التجربة');
        }
    }

    private function money(): void
    {
        foreach (['gov' => ['بنك عدن', 'YER-A'], 'sanaa' => ['بنك صنعاء', 'YER-S']] as $region => [$bank, $currency]) {
            $this->w->act('owner', 'DEP.ACCOUNT', $this->w->region($region), ['name' => $bank, 'bank_name' => $bank, 'account_number' => '100200300'.($region === 'gov' ? 1 : 2), 'holder_name' => 'شركة الاختبار']);
            foreach ([['cashbox', 'company', 'صندوق '], ['bank', 'trust', 'ضمانات '], ['cashbox', 'trust', 'صندوق أمانات ']] as [$kind, $purpose, $name]) {
                $this->w->act('owner', 'MONEY.ACCOUNT', null, array_filter(['kind' => $kind, 'purpose' => $purpose, 'name' => $name.$currency, 'currency' => $currency, 'bank_name' => $kind === 'bank' ? 'بنك الضمان' : null, 'account_number' => $kind === 'bank' ? '900'.$region : null, 'holder_name' => 'شركة الاختبار']));
            }
        }
    }

    private function limits(): void
    {
        foreach ($this->w->rows('select distinct limit_group from auth.sensitive_action_types where limit_group is not null') as $row) {
            foreach (['YER-A', 'YER-S', 'USD', 'SAR'] as $currency) {
                $this->w->act('owner', 'LIMIT.APPROVAL', null, ['group' => $row['limit_group'], 'currency' => $currency, 'per_operation' => 100_000_000, 'per_day' => 1_000_000_000], 'accountant');
            }
        }
        foreach ($this->w->rows("select code, missing_means from core.limit_types where code not in ('CHILD_DAY','GUARANTEE_MIN','REFUND_TOTAL')") as $type) {
            foreach ($this->w->rows('select code from core.account_kinds') as $kind) {
                foreach (['YER-A', 'YER-S'] as $currency) {
                    $value = match (true) {
                        str_ends_with($type['code'], '_PER_OP') => 50_000_000, $type['code'] === 'MAX_BALANCE' => 100_000_000_000,
                        $type['code'] === 'NEW_DEVICE_DAY' => 5_000_000, default => 10_000_000_000,
                    };
                    $this->w->act('owner', 'LIMIT.SET', null, ['code' => $type['code'], 'kind' => $kind['code'], 'currency' => $currency, 'value' => $value]);
                }
            }
        }
    }

    private function terms(): void
    {
        foreach (['terms', 'privacy'] as $kind) {
            $id = $this->w->panel('owner')->call('panel.draft_terms', p_kind: $kind, p_body: 'نص تجريبي للاختبار وحده.', p_material: true);
            $this->w->act('owner', 'TERMS.PUBLISH', $id);
        }
    }

    private function network(): void
    {
        $this->seller('distributor', 'distributor', null, '770000001');
        $this->seller('agent', 'agent', 'distributor', '770000002');
        $this->seller('subagent', 'subagent', 'agent', '770000003');
        $this->seller('pos', 'pos', 'agent', '770000004');
        $this->seller('merchant', 'merchant', null, '770000005');
        $this->seller('agent2', 'agent', null, '770000006');
        $this->customer('customer', '771000001', 'gov');
        $this->customer('customer2', '771000002', 'gov');
        $this->seller('agentS', 'agent', null, '772000001', 'sanaa');
        $this->customer('customerS', '773000001', 'sanaa');
    }

    private function seller(string $who, string $kind, ?string $parent, string $phone, string $region = 'gov'): void
    {
        $this->w->panel('owner')->call('panel.create_account', p_kind: $kind, p_region: $this->w->region($region), p_district: $this->w->district($region), p_parent_no: $parent === null ? null : $this->w->no($parent), p_name: 'حساب '.$who, p_phone: $phone);
        $this->onboard($who, 'activation', $phone, null, null);
    }

    private function customer(string $who, string $phone, string $region): void
    {
        $this->onboard($who, 'customer', $phone, 'حساب '.$who, $this->w->district($region));
    }

    /** تسجيل أو تفعيل من جوال صاحبه، ويعتمده موظف برمز الطلب. */
    private function onboard(string $who, string $purpose, string $phone, ?string $name, ?int $district): void
    {
        $api = $this->w->guest();
        $api->call('api.start_request', p_purpose: $purpose, p_token: 'request-'.$who, p_phone: $phone, p_name: $name, p_district: $district, p_invite: null, p_public_key: str_repeat('k', 80).$who, p_device_name: 'جوال '.$who, p_fingerprint: 'install-fingerprint-'.$who, p_app_version: 1);
        $code = hash('sha256', 'code-'.$who, true);
        $api->call('api.request_show_code', p_token: 'request-'.$who, p_digest: Pg::bytes($code));
        $this->w->panel('support')->call('panel.approve_request', p_code_digest: Pg::bytes($code));
        $terms = array_map(intval(...), array_column($this->w->rows('select distinct on (kind) id from core.terms_versions where published_at is not null order by kind, version desc'), 'id'));
        $done = $api->call('api.request_complete', p_token: 'request-'.$who, p_session_token: 't-app-'.$who, p_pin_salt: Pg::bytes(str_repeat('s', 16)), p_pin_digest: Pg::bytes(World::pinDigest($who)), p_pepper_version: 1, p_terms: Pg::list($terms));
        if (! ($done['ok'] ?? false)) {
            throw new RuntimeException('تعذر تفعيل '.$who.': '.json_encode($done));
        }
        // رقم أكده الموظف برمز الطلب يبدأ بحد أقل، والاختبارات تحتاج رقماً مؤكداً برسالة
        $this->w->force('update core.accounts set phone_verified = true where id = ?', [$this->w->id($who)]);
    }

    private function locks(): void
    {
        // الأقفال الفردية مفتوحة من البداية في بيئة التجربة، والقفل العام يفتحه المالك
        $this->w->act('owner', 'LOCK.GENERAL');
    }
}
