-- وصف كل عملية حساسة وتنفيذها. الوصف يقرأ الصفوف الحقيقية الآن، فأي تغيير بعد الحفظ يغيّر البصمة.
-- لا يُبنى هنا أمر من نص: كل نوع سطر مكتوب في CASE.

create or replace function auth.ex(variadic p text[]) returns jsonb
  language sql immutable set search_path = pg_catalog, pg_temp as $$
  select coalesce(jsonb_agg(jsonb_build_array(p[i], p[i + 1]) order by i), '[]') from generate_series(1, cardinality(p), 2) i $$;
create or replace function auth.account_ref(p_account bigint, out no text, out name text)
  language sql stable security definer set search_path = pg_catalog, pg_temp as $$ select account_no, a.name from core.accounts a where id = p_account $$;

-- الحساب المتأثر بالعملية: لا يعتمدها موظف يخصه هذا الحساب (ق39)
create or replace function auth.action_account(p_action text, p_subject bigint, p jsonb) returns bigint
  language sql stable security definer set search_path = pg_catalog, pg_temp as $$
  select case
    when p_action in ('ACC.LIFT','ACC.CLOSE','ACC.MOVE','ACC.NAME','ACC.REGION','PHONE.REVEAL','DATA.HIDE') then p_subject
    when p_action in ('FND','FND.CANCEL') then (select account_id from treasury.company_fundings where id = p_subject)
    when p_action = 'ACC.RECOVER' then (select account_id from auth.recovery_cases where id = p_subject)
    when p_action in ('LIMIT.SET','ABILITY.SET') then (p->>'account_id')::bigint
    else auth.action_account_more(p_action, p_subject, p) end $$;

create or replace function auth.describe_action(p_action text, p_subject bigint, p jsonb, p_reason text) returns auth.action_doc
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare d auth.action_doc; a core.accounts; f treasury.company_fundings; l treasury.bank_statement_lines; s core.settings; st auth.staff; k auth.staff_passkeys; x jsonb; v_old text; v_bytes bytea; n int; c auth.recovery_cases; r core.releases;
begin
  if length(btrim(coalesce(p_reason,''))) < 3 and p_action not in ('FND','FND.BATCH','KEY.APPROVE','KEY.ADD','OWN.CODES','OWN.PASSWORD','OWN.TOTP') then perform core.fail('reason_required'); end if;
  case
  ---------------------------------------------------------------- تغذية الشركة
  when p_action = 'FND' then
    select * into f from treasury.company_fundings where id = p_subject;
    if f.id is null then perform core.fail('document_not_found'); end if;
    select * into l from treasury.bank_statement_lines where id = (p->>'line_id')::bigint;
    if l.id is null then perform core.fail('statement_line_unknown'); end if;
    select * into a from core.accounts where id = f.account_id;
    d := row(f.amount, f.currency, 'account', a.account_no, a.name, auth.ex('رقم التغذية', 'FND-' || f.id, 'مرجع الإيداع', f.reference, 'مرجع الكشف', l.reference, 'سطر الكشف', l.id::text, 'تاريخ السطر', to_char(l.booked_at at time zone 'Asia/Aden', 'YYYY-MM-DD')));
  when p_action = 'FND.BATCH' then
    -- بصمة المجموعة: عددها، ثم بصمات مستنداتها بترتيب أرقامها
    select count(*), sum(z.amount) into n, d.amount from treasury.company_fundings z where z.id in (select (e->>'id')::bigint from jsonb_array_elements(p->'items') e);
    if n = 0 or n <> jsonb_array_length(p->'items') or (select count(distinct currency) from treasury.company_fundings where id in (select (e->>'id')::bigint from jsonb_array_elements(p->'items') e)) <> 1 then perform core.fail('batch_invalid'); end if;
    select min(currency) into d.currency from treasury.company_fundings where id in (select (e->>'id')::bigint from jsonb_array_elements(p->'items') e);
    d.extras := jsonb_build_array(jsonb_build_array('العدد', n::text)) || (select jsonb_agg(jsonb_build_array(format('FND-%s · %s · %s', z.id, b.name, core.money_text(z.amount, z.currency)),
        encode(auth.doc_digest(core.environment(), 'FND', z.id::text, auth.describe_action('FND', z.id, e, null)), 'hex')) order by z.id)
      from jsonb_array_elements(p->'items') e join treasury.company_fundings z on z.id = (e->>'id')::bigint join core.accounts b on b.id = z.account_id);
  when p_action = 'FND.CANCEL' then
    select * into f from treasury.company_fundings where id = p_subject;
    if f.id is null then perform core.fail('document_not_found'); end if;
    select * into a from core.accounts where id = f.account_id;
    d := row(f.amount, f.currency, 'account', a.account_no, a.name, auth.ex('رقم التغذية', 'FND-' || f.id, 'الحالة', f.status, 'المتاح لدى الحساب الآن', core.money_text(ledger.balance('customer_available', f.currency, f.account_id), f.currency), 'السبب', p_reason));
  ---------------------------------------------------------------- الإعدادات والقرارات والأقفال
  when p_action = 'SETTING.SET' then
    select * into s from core.settings where key = p->>'key';
    if s.key is null then perform core.fail('setting_unknown', p->>'key'); end if;
    if s.decision is not null and not core.decision_enabled(s.decision) then perform core.fail('decision_pending', s.decision); end if;
    d.extras := auth.ex('الإعداد', s.label, 'المفتاح', s.key, 'القيمة الحالية', s.value::text, 'القيمة الجديدة', (p->'value')::text, 'السبب', p_reason);
  when p_action = 'DECISION.SET' then
    select enabled::text || ' · ' || title into v_old from core.decisions where code = p->>'code';
    d.extras := auth.ex('القرار', p->>'code', 'الحالي', v_old, 'الجديد', p->>'enabled', 'السبب أو المستند', p_reason);
  when p_action = 'LOCK.GENERAL' then
    d.extras := auth.ex('القفل', 'القفل العام', 'الحالة الآن', core.general_lock_state(), 'الجديدة', 'open', 'هوية القاعدة', core.db_identity(), 'الناقص', array_to_string(core.missing_for_general_lock(), ', '), 'السبب', p_reason);
  when p_action = 'LOCK.FEATURE' then
    d.extras := auth.ex('القفل', p->>'feature', 'المنطقة', (select name from core.regions where id = p_subject), 'الحالة الآن', core.feature_open(p->>'feature', p_subject)::text, 'الجديدة', 'true', 'السبب', p_reason);
  ---------------------------------------------------------------- الموظفون
  when p_action = 'STAFF.ADD' then
    d := row(null, null, 'staff', null, p->>'name', auth.ex('البريد', lower(btrim(p->>'email')), 'الدور', (select name from auth.roles where id = (p->>'role_id')::bigint), 'حساب يخصه', p->>'linked_account_no', 'السبب', p_reason));
  when p_action in ('STAFF.LIFT','STAFF.RESET_KEY','STAFF.RESET_PASSWORD','STAFF.ROLE','STAFF.LIMIT','PERM.SET') then
    select * into st from auth.staff where id = p_subject;
    if st.id is null then perform core.fail('staff_not_found'); end if;
    d := row(null, null, 'staff', st.id::text, st.name, case p_action
      when 'STAFF.ROLE' then auth.ex('الدور الحالي', (select name from auth.roles where id = st.role_id), 'الدور الجديد', (select name from auth.roles where id = (p->>'role_id')::bigint), 'السبب', p_reason)
      when 'PERM.SET' then auth.ex('الصلاحية', (select label from auth.permissions where code = p->>'permission'), 'رمزها', p->>'permission', 'الحالية', auth.staff_has(st.id, p->>'permission')::text, 'الجديدة', coalesce(p->>'allowed', 'حسب الدور'), 'السبب', p_reason)
      when 'STAFF.LIMIT' then auth.ex('نوع الحد', p->>'group', 'العملة', p->>'currency', 'للعملية', p->>'per_operation', 'لليوم', p->>'per_day', 'السبب', p_reason)
      else auth.ex('الحالة', st.status, 'المفاتيح العاملة', (select count(*)::text from auth.staff_passkeys where staff_id = st.id and status = 'active'), 'السبب', p_reason) end);
  when p_action = 'ROLE.SET' then
    d := row(null, null, 'role', p_subject::text, p->>'name', auth.ex('الصلاحيات الحالية', (select string_agg(permission, ',' order by permission) from auth.role_permissions where role_id = p_subject), 'الصلاحيات الجديدة', (select string_agg(v, ',' order by v) from jsonb_array_elements_text(p->'permissions') v), 'السبب', p_reason));
  when p_action = 'KEY.APPROVE' then
    select * into k from auth.staff_passkeys where id = p_subject;
    select * into st from auth.staff where id = k.staff_id;
    d := row(null, null, 'staff', st.id::text, st.name, auth.ex('المفتاح', k.name, 'رقم المفتاح', k.id::text, 'حالته', k.status, 'رقم المطابقة', p->>'match_code'));
  when p_action = 'LIMIT.APPROVAL' then
    d := row(null, null, null, null, null, auth.ex('النوع', p->>'group', 'العملة', p->>'currency', 'الحد الحالي للعملية', (select per_operation::text from auth.approval_limits where limit_group = p->>'group' and currency = p->>'currency'),
      'الحد الحالي لليوم', (select per_day::text from auth.approval_limits where limit_group = p->>'group' and currency = p->>'currency'), 'الجديد للعملية', p->>'per_operation', 'الجديد لليوم', p->>'per_day', 'السبب', p_reason));
  ---------------------------------------------------------------- حساب المالك
  when p_action in ('OWN.EMAIL','OWN.SECOND','OWN.PASSWORD','OWN.CODES','OWN.TOTP','KEY.ADD','KEY.REVOKE') then
    perform auth.require_owner();
    d := row(null, null, 'owner', '1', 'المالك', case p_action
      when 'OWN.EMAIL' then auth.ex('البريد الحالي', owner.email(), 'البريد الجديد', lower(btrim(p->>'email')), 'السبب', p_reason)
      when 'OWN.SECOND' then auth.ex('بريد الشخص الثاني', lower(btrim(p->>'email')), 'السبب', p_reason)
      when 'KEY.REVOKE' then auth.ex('المفتاح', owner.passkey_card(p_subject)->>'name', 'رقم المفتاح', p_subject::text, 'حالته', owner.passkey_card(p_subject)->>'status', 'السبب', p_reason)
      when 'OWN.PASSWORD' then auth.ex('التغيير', 'كلمة مرور المالك', 'بصمة الطلب', encode(sha256(convert_to((p - 'x')::text, 'UTF8')), 'hex'))
      when 'OWN.CODES' then auth.ex('التغيير', 'رموز استعادة جديدة', 'بصمة الطلب', encode(sha256(convert_to(p::text, 'UTF8')), 'hex'))
      when 'OWN.TOTP' then auth.ex('التغيير', 'تطبيق المصادقة', 'بصمة الطلب', encode(sha256(convert_to(p::text, 'UTF8')), 'hex'))
      else auth.ex('التغيير', 'إضافة مفتاح مرور جديد للمالك') end);
  when p_action = 'ALERT.CLOSE' then
    select case when (p->>'staff')::boolean then jsonb_build_object('key', q.name, 'stored', z.stored_count, 'received', z.received_count) end into x from auth.passkey_alerts z join auth.staff_passkeys q on q.id = z.passkey_id where z.id = p_subject and (p->>'staff')::boolean;
    d.extras := auth.ex('رقم التحقيق', p_subject::text, 'لموظف', p->>'staff', 'المفتاح', coalesce(x->>'key', 'مفتاح المالك'), 'المحفوظ', coalesce(x->>'stored', p->>'stored'), 'الواصل', coalesce(x->>'received', p->>'received'), 'القرار', p->>'decision', 'السبب', p_reason);
  ---------------------------------------------------------------- الحسابات
  when p_action in ('ACC.LIFT','ACC.CLOSE','ACC.MOVE','ACC.NAME','ACC.REGION','PHONE.REVEAL','DATA.HIDE') then
    select * into a from core.accounts where id = p_subject;
    if a.id is null then perform core.fail('account_not_found'); end if;
    d := row(null, null, 'account', a.account_no, a.name, case p_action
      when 'ACC.LIFT' then auth.ex('الحالة الآن', a.status, 'قيود سارية', (select string_agg(scope || ':' || reason_code, ', ' order by id) from core.account_restrictions where account_id = a.id and lifted_at is null and ends_at > now()), 'الجديدة', 'active', 'السبب', p_reason)
      when 'ACC.CLOSE' then auth.ex('الحالة الآن', a.status, 'الجديدة', 'closed', 'ما يمنع', core.closure_blockers(a.id)::text, 'السبب', p_reason)
      when 'ACC.MOVE' then auth.ex('من فوقه الآن', (auth.account_ref(a.parent_id)).no, 'الجديد', p->>'parent_no', 'اسمه', (select name from core.accounts where account_no = p->>'parent_no'), 'السبب', p_reason)
      when 'ACC.NAME' then auth.ex('الاسم الحالي', a.name, 'الاسم الجديد', btrim(p->>'name'), 'وثيقة', p->>'file_id', 'السبب', p_reason)
      when 'ACC.REGION' then auth.ex('المنطقة الآن', a.region_id::text, 'المديرية الجديدة', (select name from core.districts where id = (p->>'district_id')::bigint), 'منطقتها', core.region_of_district((p->>'district_id')::bigint)::text, 'السبب', p_reason)
      when 'DATA.HIDE' then auth.ex('البيان', p->>'field', 'رقم القرار القانوني', p->>'reference', 'السبب', p_reason)
      else auth.ex('السبب', p_reason) end);
  when p_action = 'ACC.RECOVER' then
    select * into c from auth.recovery_cases where id = p_subject;
    select * into a from core.accounts where id = c.account_id;
    d := row(null, null, 'account', a.account_no, a.name, auth.ex('رقم الطلب', c.id::text, 'الجهاز الجديد', (select device_name from auth.onboarding_requests where id = c.request_id), 'الأجهزة الحالية', (select string_agg(name, ', ' order by id) from auth.devices where account_id = a.id and status = 'active'),
      'الجوال الحالي', a.phone, 'جوال جديد', c.new_phone, 'وثيقة محفوظة', c.has_document::text, 'الوثيقة تطابق', c.document_matches::text, 'أثبت رقمه', c.phone_proved::text, 'الأجوبة صحيحة', c.answers_ok::text, 'السبب', p_reason));
  when p_action = 'LIMIT.SET' then
    d := row(null, null, case when p->>'account_id' is null then 'kind' else 'account' end, coalesce((auth.account_ref((p->>'account_id')::bigint)).no, p->>'kind'), (auth.account_ref((p->>'account_id')::bigint)).name,
      auth.ex('الحد', (select label from core.limit_types where code = p->>'code'), 'رمزه', p->>'code', 'العملة', p->>'currency', 'المستوى', p->>'level', 'المنطقة', p->>'region_id', 'الحالي', (select value::text from core.limits where limit_code = p->>'code' and currency = p->>'currency'
        and account_id is not distinct from (p->>'account_id')::bigint and kind is not distinct from p->>'kind' and level is not distinct from (p->>'level')::smallint and region_id is not distinct from (p->>'region_id')::bigint), 'الجديد', p->>'value', 'السبب', p_reason));
  when p_action = 'ABILITY.SET' then
    d := row(null, null, case when p->>'account_id' is null then 'kind' else 'account' end, coalesce((auth.account_ref((p->>'account_id')::bigint)).no, p->>'kind'), (auth.account_ref((p->>'account_id')::bigint)).name,
      auth.ex('الصلاحية', (select label from core.abilities where code = p->>'ability'), 'رمزها', p->>'ability', 'الجديدة', coalesce(p->>'allowed', 'حسب النوع'), 'السبب', p_reason));
  ---------------------------------------------------------------- المناطق وحسابات الإيداع والنصوص والإصدار والتصدير
  when p_action = 'DIST.REGION' then
    d.extras := auth.ex('المديرية', (select name from core.districts where id = p_subject), 'منطقتها الآن', (select name from core.regions where id = core.region_of_district(p_subject)), 'منطقتها الجديدة', (select name from core.regions where id = (p->>'region_id')::bigint), 'من تاريخ', p->>'from', 'السبب', p_reason);
  when p_action = 'DEP.ACCOUNT' then
    perform auth.require_owner();
    d := row(null, null, 'bank', p->>'account_number', p->>'holder_name', auth.ex('رقم الحساب', coalesce(p->>'account_number', (select account_number from treasury.money_accounts where id = (p->>'money_id')::bigint)), 'البنك', coalesce(p->>'bank_name', (select bank_name from treasury.money_accounts where id = (p->>'money_id')::bigint)),
      'المنطقة', (select name from core.regions where id = p_subject), 'المعروض الآن', (select string_agg(m.bank_name || ' ' || m.account_number, ', ' order by q.id) from core.deposit_accounts q join treasury.money_accounts m on m.id = q.money_id where q.region_id = p_subject and q.is_active), 'السبب', p_reason));
  when p_action = 'MONEY.ACCOUNT' then
    d := row(null, null, 'bank', p->>'account_number', p->>'holder_name', (select auth.ex('رقم الحساب', p->>'account_number', 'البنك', p->>'bank_name', 'الاسم', p->>'name', 'النوع', coalesce(p->>'kind', m.kind), 'الغرض', coalesce(p->>'purpose', m.purpose),
      'العملة', coalesce(p->>'currency', m.currency), 'يعمل', coalesce(p->>'is_active', 'true'), 'الاسم والرقم الآن', m.name || ' ' || coalesce(m.account_number, ''), 'السبب', p_reason) from (select 1) one left join treasury.money_accounts m on m.id = p_subject));
  when p_action = 'MSG.TEMPLATE' then
    d.extras := auth.ex('الرسالة', p->>'code', 'العنوان الحالي', (select title from core.message_templates where code = p->>'code'), 'النص الحالي', (select body from core.message_templates where code = p->>'code'), 'العنوان الجديد', p->>'title', 'النص الجديد', p->>'body', 'السبب', p_reason);
  when p_action = 'NEWS.ALL' then
    d.extras := auth.ex('الإعلان', p->>'title', 'النص', p->>'body', 'يصل إلى', 'كل الحسابات', 'من', p->>'starts_at', 'إلى', p->>'ends_at', 'السبب', p_reason);
  when p_action = 'TERMS.PUBLISH' then
    d.extras := (select auth.ex('المستند', t.kind, 'النسخة', t.version::text, 'جوهرية', t.is_material::text, 'بصمة النص', encode(sha256(convert_to(t.body, 'UTF8')), 'hex'), 'النسخة المنشورة الآن', (select max(version)::text from core.terms_versions where kind = t.kind and published_at is not null), 'السبب', p_reason) from core.terms_versions t where t.id = p_subject);
  when p_action = 'REL.APPROVE' then
    select * into r from core.releases where id = p_subject;
    d := row(null, null, 'release', r.version, r.commit_sha, auth.ex('الصور', r.images::text, 'بصمة التطبيق', r.app_sha256, 'نتيجة الفحص', r.scan_ok::text, 'ملخصه', r.scan_summary, 'وقته', r.scanned_at::text, 'السبب', p_reason));
  when p_action = 'DATA.EXPORT' then
    d.extras := auth.ex('التقرير', p->>'report', 'المرشحات', (p->'filters')::text, 'عدد الصفوف التقريبي', p->>'rows', 'السبب', p_reason);
  ---------------------------------------------------------------- القيد العكسي
  when p_action = 'LEDGER.REVERSE' then
    d := ledger.describe_reversal(p_subject, p_reason);
  else
    d := auth.describe_action_more(p_action, p_subject, p, p_reason);
  end case;
  if d is null or (d.extras is null and d.amount is null) then perform core.fail('document_not_found'); end if;
  return d;
end $$;

create or replace function ledger.describe_reversal(p_entry bigint, p_reason text) returns auth.action_doc
  language plpgsql stable security definer set search_path = pg_catalog, pg_temp as $$
declare e ledger.ledger_entries;
begin
  select * into e from ledger.ledger_entries where id = p_entry;
  if e.id is null then perform core.fail('entry_not_found'); end if;
  return row(e.amount, e.currency, null, null, null, auth.ex('القيد', e.id::text, 'القالب', 'د' || e.code, 'المستند', e.document_type || ':' || e.document_id, 'الحسابات', (select string_agg(format('%s %s %s', k.label, case when l.debit > 0 then 'مدين' else 'دائن' end, l.debit + l.credit), ' · ' order by l.id)
      from ledger.ledger_lines l join ledger.ledger_accounts a on a.id = l.ledger_account_id join ledger.account_kinds k on k.code = a.kind where l.entry_id = e.id), 'السبب', p_reason))::auth.action_doc;
end $$;

-- العكس المباشر لما لا دورة إلغاء له في مستنده. وما له دورة يُلغى من مستنده، فلا ينفصل القيد عن حالته
create or replace function ledger.do_reverse(p_entry bigint, p_reason text) returns bigint
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare e ledger.ledger_entries;
begin
  perform core.assert_general_lock_open();
  select * into e from ledger.ledger_entries where id = p_entry;
  if e.document_type not in ('reconciliation','stock_writeoff','compensation','receivable_payment','tax_due') then perform core.fail('reverse_from_document', e.document_type); end if;
  return ledger.reverse_entry(p_entry, p_reason);
end $$;

create or replace function auth.run_action(o auth.sensitive_operations, p_signer bigint) returns jsonb
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare p jsonb := o.payload; r jsonb := '{}'; e jsonb; a auth.actor := auth.current_actor(); v bigint;
begin
  perform set_config('asas.reason', coalesce(o.reason, ''), true);
  case o.action
  when 'FND' then r := jsonb_build_object('entry_id', treasury.post_funding(o.subject_id, (p->>'line_id')::bigint, o.id));
  when 'FND.BATCH' then for e in select x from jsonb_array_elements(p->'items') x order by (x->>'id')::bigint loop perform treasury.post_funding((e->>'id')::bigint, (e->>'line_id')::bigint, o.id); end loop;
  when 'FND.CANCEL' then r := treasury.cancel_funding(o.subject_id, o.reason, o.id);
  when 'SETTING.SET' then perform core.do_set_setting(p->>'key', p->'value');
  when 'DECISION.SET' then perform core.do_set_decision(p->>'code', (p->>'enabled')::boolean, o.reason);
  when 'LOCK.GENERAL' then r := core.do_open_general_lock(o.id);
  when 'LOCK.FEATURE' then perform core.do_open_feature(p->>'feature', o.subject_id);
  when 'STAFF.ADD' then r := jsonb_build_object('staff_id', auth.do_add_staff(p));
  when 'STAFF.LIFT' then perform auth.do_activate_staff(o.subject_id);
  when 'STAFF.ROLE' then update auth.staff set role_id = (p->>'role_id')::bigint, updated_at = now() where id = o.subject_id;
  when 'STAFF.LIMIT' then insert into auth.staff_amount_limits(staff_id, limit_group, currency, per_operation, per_day) values (o.subject_id, p->>'group', p->>'currency', (p->>'per_operation')::bigint, (p->>'per_day')::bigint)
      on conflict (staff_id, limit_group, currency) do update set per_operation = excluded.per_operation, per_day = excluded.per_day;
  when 'STAFF.RESET_KEY' then perform auth.do_reset_staff_key(o.subject_id);
  when 'STAFF.RESET_PASSWORD' then perform auth.end_staff_sessions(o.subject_id, 'password_reset');
  when 'PERM.SET' then perform auth.do_set_permission(o.subject_id, p->>'permission', (p->>'allowed')::boolean);
  when 'ROLE.SET' then r := jsonb_build_object('role_id', auth.do_save_role(o.subject_id, p->>'code', p->>'name', array(select jsonb_array_elements_text(p->'permissions'))));
  when 'KEY.APPROVE' then r := auth.do_approve_staff_key(o.subject_id, p->>'match_code');
  when 'LIMIT.APPROVAL' then perform auth.do_set_approval_limit(p->>'group', p->>'currency', (p->>'per_operation')::bigint, (p->>'per_day')::bigint);
  when 'OWN.EMAIL' then perform owner.do_change_email(p->>'email');
  when 'OWN.SECOND' then perform owner.do_set_second_person(p->>'email');
  when 'OWN.PASSWORD' then perform owner.do_change_password(decode(p->>'salt','hex'), decode(p->>'digest','hex'), (p->>'version')::smallint, a.session_id);
  when 'OWN.CODES' then perform owner.do_new_codes(array(select decode(x, 'hex') from jsonb_array_elements_text(p->'hashes') x));
  when 'OWN.TOTP' then perform owner.do_set_totp(decode(p->>'sealed', 'base64'));
  when 'KEY.ADD' then perform owner.do_allow_passkey(a.session_id);
  when 'KEY.REVOKE' then perform owner.do_revoke_passkey(o.subject_id, o.reason, p_signer);
  when 'ALERT.CLOSE' then
    if (p->>'staff')::boolean then perform auth.do_close_staff_alert(o.subject_id, p->>'decision', o.reason); else perform owner.close_passkey_alert(o.subject_id, p->>'decision', o.reason, p_signer); end if;
  when 'ACC.LIFT' then perform core.do_lift(o.subject_id, o.reason);
  when 'ACC.CLOSE' then perform core.do_close_account(o.subject_id, o.reason);
  when 'ACC.MOVE' then
    if p->>'parent_no' is not null then select id into v from core.accounts where account_no = p->>'parent_no'; if v is null then perform core.fail('account_not_found'); end if; end if;
    perform core.do_move_account(o.subject_id, v, o.reason);
  when 'ACC.NAME' then perform core.do_change_name(o.subject_id, p->>'name');
  when 'ACC.REGION' then perform core.do_change_region(o.subject_id, (p->>'district_id')::bigint);
  when 'ACC.RECOVER' then perform auth.do_approve_recovery(o.subject_id);
  when 'PHONE.REVEAL' then perform audit.access('phone', o.subject_id, 'account', 1, o.reason); r := (select jsonb_build_object('phone', phone) from core.accounts where id = o.subject_id);
  when 'DATA.HIDE' then r := jsonb_build_object('hidden', core.do_hide_value(o.subject_id, p->>'field', o.id));
  when 'LIMIT.SET' then perform core.do_set_limit(p);
  when 'ABILITY.SET' then perform core.do_set_ability(p);
  when 'DIST.REGION' then perform core.do_move_district(o.subject_id, (p->>'region_id')::bigint, (p->>'from')::timestamptz);
  when 'DEP.ACCOUNT' then r := jsonb_build_object('deposit_account_id', treasury.do_save_deposit_account(o.subject_id, p));
  when 'MONEY.ACCOUNT' then r := jsonb_build_object('money_id', treasury.do_save_money_account(o.subject_id, p));
  when 'MSG.TEMPLATE' then update core.message_templates set title = p->>'title', body = p->>'body', updated_at = now() where code = p->>'code'; if not found then perform core.fail('template_missing'); end if;
  when 'NEWS.ALL' then r := jsonb_build_object('id', core.do_save_news((p->>'id')::bigint, p->>'title', p->>'body', null, '{}', (p->>'starts_at')::timestamptz, (p->>'ends_at')::timestamptz, true));
  when 'TERMS.PUBLISH' then update core.terms_versions set published_at = clock_timestamp() where id = o.subject_id and published_at is null; if not found then perform core.fail('document_not_found'); end if;
  when 'REL.APPROVE' then perform core.do_approve_release(o.subject_id);
  when 'DATA.EXPORT' then insert into audit.exports(operation_id, report, filters) values (o.id, p->>'report', coalesce(p->'filters','{}')); r := jsonb_build_object('export', o.id);
  when 'LEDGER.REVERSE' then r := jsonb_build_object('entry_id', ledger.do_reverse(o.subject_id, o.reason));
  else r := auth.run_action_more(o, p_signer);
  end case;
  return coalesce(r, '{}');
end $$;

-- القيمة الكاملة الحالية لأي عنصر يعرضه التطبيق، للنسخة الكاملة
create or replace function sync.current_payload(p_account bigint, p_entity text, p_id text) returns jsonb
  language sql stable security definer set search_path = pg_catalog, pg_temp as $$
  select case p_entity
    when 'account' then core.account_card(p_account)
    when 'balance' then (select jsonb_build_object('kind', a.kind, 'currency', a.currency, 'amount', b.balance, 'source_id', a.source_id, 'at', b.updated_at) from ledger.ledger_accounts a join ledger.balances b on b.ledger_account_id = a.id where a.id = p_id::bigint and a.account_id = p_account)
    when 'hidden_account' then (select jsonb_build_object('hidden', is_hidden, 'hidden_at', hidden_at) from core.hidden_accounts where owner_id = p_account and account_id = p_id::bigint)
    when 'notification' then (select jsonb_build_object('template', template, 'title', title, 'body', body, 'document_type', document_type, 'document_id', document_id, 'created_at', created_at, 'read', read_at is not null) from core.notifications where id = p_id::bigint and account_id = p_account and created_at > now() - interval '90 days')
    when 'device' then (select jsonb_build_object('name', name, 'status', status, 'created_at', created_at, 'low_limit_until', low_limit_until) from auth.devices where id = p_id::bigint and account_id = p_account)
    when 'funding' then (select treasury.funding_card(id) from treasury.company_fundings where id = p_id::bigint and account_id = p_account)
    else sync.current_payload_more(p_account, p_entity, p_id) end $$;
