-- ترحيل القيود. لا يستدعي هذه الدوال أي حساب تعمل به المنصة مباشرة، بل الإجراءات المعتمدة لكل عملية.

create or replace function ledger.account_for(p_kind text, p_currency text, p_account bigint default null, p_provider bigint default null, p_money bigint default null,
                                              p_supplier bigint default null, p_expense bigint default null, p_source bigint default null) returns bigint
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare v_id bigint; k ledger.account_kinds;
begin
  select id into v_id from ledger.ledger_accounts
   where kind = p_kind and currency = p_currency and account_id is not distinct from p_account and provider_id is not distinct from p_provider
     and money_id is not distinct from p_money and supplier_id is not distinct from p_supplier and expense_id is not distinct from p_expense and source_id is not distinct from p_source;
  if v_id is not null then return v_id; end if;
  select * into k from ledger.account_kinds where code = p_kind;
  if k.code is null then perform core.fail('ledger_kind_unknown', p_kind); end if;
  if (k.dimension = 'account' and p_account is null) or (k.dimension = 'provider' and p_provider is null) or (k.dimension = 'money' and p_money is null)
     or (k.dimension = 'supplier' and p_supplier is null) or (k.dimension = 'expense' and p_expense is null) or (k.dimension = 'guarantee' and p_account is null)
     or (k.dimension = 'none' and coalesce(p_account, p_provider, p_money, p_supplier, p_expense) is not null) then
    perform core.fail('ledger_dimension_missing', p_kind);
  end if;
  insert into ledger.ledger_accounts(kind, currency, account_id, provider_id, money_id, supplier_id, expense_id, source_id)
  values (p_kind, p_currency, p_account, p_provider, p_money, p_supplier, p_expense, p_source)
  on conflict do nothing returning id into v_id;
  if v_id is null then
    select id into strict v_id from ledger.ledger_accounts
     where kind = p_kind and currency = p_currency and account_id is not distinct from p_account and provider_id is not distinct from p_provider
       and money_id is not distinct from p_money and supplier_id is not distinct from p_supplier and expense_id is not distinct from p_expense and source_id is not distinct from p_source;
  else
    insert into ledger.balances(ledger_account_id, non_negative) values (v_id, k.non_negative);
  end if;
  return v_id;
end $$;

-- تُقفل الأرصدة كلها في بداية الإجراء بترتيب واحد، ثم صفوف الترقيم لأصحابها بترتيب رقم الحساب
create or replace function ledger.lock_balances(p_ids bigint[], p_more_accounts bigint[] default '{}') returns void
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare v_accounts bigint[];
begin
  perform 1 from ledger.balances where ledger_account_id = any (p_ids) order by ledger_account_id for no key update;
  select array_agg(distinct account_id) into v_accounts from ledger.ledger_accounts where id = any (p_ids) and account_id is not null;
  perform sync.lock_accounts(coalesce(v_accounts, '{}') || p_more_accounts);
end $$;

create or replace function ledger.balance_of(p_ledger_account bigint) returns bigint
  language sql volatile security definer set search_path = pg_catalog, pg_temp as $$ select balance from ledger.balances where ledger_account_id = p_ledger_account $$;

create or replace function ledger.balance(p_kind text, p_currency text, p_account bigint default null) returns bigint
  language sql stable security definer set search_path = pg_catalog, pg_temp as $$
  select coalesce(sum(b.balance), 0)::bigint from ledger.ledger_accounts a join ledger.balances b on b.ledger_account_id = a.id
   where a.kind = p_kind and a.currency = p_currency and (p_account is null or a.account_id = p_account) $$;

create type ledger.line_in as (ledger_account_id bigint, side char(1), amount bigint);
create or replace function ledger.dr(p_account bigint, p_amount bigint) returns ledger.line_in
  language sql immutable set search_path = pg_catalog, pg_temp as $$ select row(p_account, 'D', p_amount)::ledger.line_in $$;
create or replace function ledger.cr(p_account bigint, p_amount bigint) returns ledger.line_in
  language sql immutable set search_path = pg_catalog, pg_temp as $$ select row(p_account, 'C', p_amount)::ledger.line_in $$;

-- الباب الوحيد للكتابة في الدفتر. p_key يمنع ترحيل الحدث نفسه مرتين
create or replace function ledger.post(p_code smallint, p_operation text, p_doc_type text, p_doc bigint, p_currency text, p_key text, p_lines ledger.line_in[],
                                       p_reason text default null, p_reverses bigint default null) returns bigint
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare a auth.actor := auth.current_actor(); v_id bigint; v_total bigint; l ledger.line_in; v_now timestamptz := clock_timestamp();
begin
  if a.kind is null then perform core.fail('not_authenticated', 'ledger'); end if;
  select coalesce(sum((x).amount), 0) into v_total from unnest(p_lines) x where (x).side = 'D';
  if v_total <= 0 or v_total <> (select coalesce(sum((x).amount), 0) from unnest(p_lines) x where (x).side = 'C') then
    perform core.fail('entry_unbalanced', p_key);
  end if;
  insert into ledger.ledger_entries(code, operation, document_type, document_id, currency, amount, posting_key, reverses_id, day, posted_at,
                                    actor_kind, actor_id, session_id, device_id, source, trace_id, reason)
  values (p_code, p_operation, p_doc_type, p_doc, p_currency, v_total, p_key, p_reverses, core.business_day(v_now), v_now,
          a.kind, a.id, a.session_id, a.device_id, session_user, auth.trace_id(), p_reason)
  on conflict (posting_key) do nothing returning id into v_id;
  if v_id is null then perform core.fail('already_posted', p_key); end if;
  foreach l in array p_lines loop
    if l.amount < 0 then perform core.fail('amount_invalid', p_key); end if;
    if l.amount > 0 then
      insert into ledger.ledger_lines(entry_id, ledger_account_id, debit, credit, balance_after)
      values (v_id, l.ledger_account_id, case when l.side = 'D' then l.amount else 0 end, case when l.side = 'C' then l.amount else 0 end, 0);
    end if;
  end loop;
  return v_id;
end $$;

-- عكس قيد كامل: يقلب سطوره كلها، ومرة واحدة فقط. ولا يُعكس قيد عكسي ولا جزء من قيد
create or replace function ledger.reverse_entry(p_entry bigint, p_reason text, p_doc_type text default null, p_doc bigint default null) returns bigint
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare e ledger.ledger_entries; v_lines ledger.line_in[];
begin
  select * into e from ledger.ledger_entries where id = p_entry;
  if e.id is null then perform core.fail('entry_not_found'); end if;
  if e.reverses_id is not null then perform core.fail('reversal_of_reversal'); end if;
  if length(btrim(coalesce(p_reason,''))) < 3 then perform core.fail('reason_required'); end if;
  select array_agg(row(ledger_account_id, case when debit > 0 then 'C' else 'D' end, debit + credit)::ledger.line_in order by id) into v_lines
    from ledger.ledger_lines where entry_id = p_entry;
  perform ledger.lock_balances((select array_agg((x).ledger_account_id) from unnest(v_lines) x));
  return ledger.post(e.code, e.operation, coalesce(p_doc_type, e.document_type), coalesce(p_doc, e.document_id), e.currency, 'REV:' || e.id, v_lines, p_reason, e.id);
end $$;

-- تُفتح مع كل حساب أرصدته الثلاثة، فتجدها الإجراءات جاهزة للقفل
create or replace function ledger.open_account_balances() returns trigger
  language plpgsql security definer set search_path = pg_catalog, pg_temp as $$
begin
  perform ledger.account_for('customer_available', new.currency, new.id);
  perform ledger.account_for('customer_reserved', new.currency, new.id);
  perform ledger.account_for('customer_commission', new.currency, new.id);
  return null;
end $$;

-- مجموع الدفتر لكل عملة، وكل رصيد مقابل قيوده. صف واحد لكل خلل
create or replace function ledger.find_problems() returns table (problem text, detail text)
  language sql stable security definer set search_path = pg_catalog, pg_temp as $$
  select 'ledger_not_zero', e.currency || ': ' || sum(l.debit - l.credit) from ledger.ledger_lines l join ledger.ledger_entries e on e.id = l.entry_id group by e.currency having sum(l.debit - l.credit) <> 0
  union all
  select 'balance_mismatch', format('%s %s: %s <> %s', a.id, a.kind, b.balance, coalesce(s.v, 0))
    from ledger.balances b join ledger.ledger_accounts a on a.id = b.ledger_account_id join ledger.account_kinds k on k.code = a.kind
    left join (select ledger_account_id, sum(debit - credit) v from ledger.ledger_lines group by 1) x on x.ledger_account_id = b.ledger_account_id
    cross join lateral (select case when k.normal_side = 'D' then coalesce(x.v, 0) else -coalesce(x.v, 0) end as v) s
   where b.balance <> s.v
  union all
  select 'entry_unbalanced', e.id::text from ledger.ledger_entries e join ledger.ledger_lines l on l.entry_id = e.id group by e.id having sum(l.debit) <> sum(l.credit)
  union all
  select 'guarantee_account_mismatch', c.currency || ': ' || c.trust || ' <> ' || c.owed from (
    select currency, coalesce(sum(b.balance) filter (where kind = 'trust_money'), 0) trust,
           coalesce(sum(b.balance) filter (where kind in ('guarantee_available','guarantee_reserved','customer_trust')), 0) owed
      from ledger.ledger_accounts a join ledger.balances b on b.ledger_account_id = a.id
     where kind in ('trust_money','guarantee_available','guarantee_reserved','customer_trust') group by currency) c where c.trust <> c.owed $$;

-- بصمة يوم كامل من الدفتر: تكشف أي تعديل لاحق، ولو من مدير القاعدة
create or replace function ledger.day_digest(p_day date) returns bytea
  language sql stable security definer set search_path = pg_catalog, pg_temp as $$
  select sha256(convert_to(coalesce(string_agg(
      e.id || '|' || e.code || '|' || e.operation || '|' || e.document_type || '|' || e.document_id || '|' || e.currency || '|' || e.amount || '|' || e.posting_key || '|'
      || coalesce(e.reverses_id::text,'') || '|' || extract(epoch from e.posted_at) || '|' || e.actor_kind || '|' || coalesce(e.actor_id::text,'') || '|' || coalesce(e.reason,'') || '|'
      || (select string_agg(l.id || ':' || l.ledger_account_id || ':' || l.debit || ':' || l.credit || ':' || l.balance_after, ',' order by l.id) from ledger.ledger_lines l where l.entry_id = e.id),
      E'\n' order by e.id), ''), 'UTF8'))
    from ledger.ledger_entries e where e.day = p_day $$;

create or replace function audit.day_digest(p_day date) returns bytea
  language sql stable security definer set search_path = pg_catalog, pg_temp as $$
  select sha256(convert_to(coalesce(string_agg(
      id || '|' || extract(epoch from at) || '|' || actor_kind || '|' || coalesce(actor_id::text,'') || '|' || action || '|' || entity || '|' || coalesce(entity_id,'') || '|'
      || coalesce(old_values::text,'') || '|' || coalesce(new_values::text,'') || '|' || coalesce(reason,''), E'\n' order by id), ''), 'UTF8'))
    from audit.audit_log where day = p_day $$;

-- فحص كل ليلة: الأرصدة، وعدد الحسابات وبصمة أرقامها. ونقص حساب واحد يغلق القفل العام (ق59)
create or replace function ledger.nightly_check() returns jsonb
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare v_problems jsonb; v_prev ledger.nightly_checks; v_count bigint; v_sha bytea; v_prev_sha bytea; v_missing boolean := false; v_entries bigint;
begin
  if session_user not in ('asas_worker') and (auth.current_actor()).kind not in ('dba','migrator') then perform core.fail('permission_denied'); end if;
  select coalesce(jsonb_agg(jsonb_build_object('problem', problem, 'detail', detail)), '[]') into v_problems from ledger.find_problems();
  select * into v_prev from ledger.nightly_checks order by id desc limit 1;
  select count(*) into v_entries from ledger.ledger_entries;
  select count(*), sha256(convert_to(coalesce(string_agg(account_no, ',' order by id), ''), 'UTF8')) into v_count, v_sha from core.accounts;
  if v_prev.id is not null then
    -- الحسابات التي كانت في الليلة السابقة ما زالت كلها هنا؟
    select sha256(convert_to(coalesce(string_agg(account_no, ',' order by id), ''), 'UTF8')) into v_prev_sha
      from (select account_no, id from core.accounts order by id limit v_prev.accounts_count) x;
    v_missing := v_count < v_prev.accounts_count or v_prev_sha <> v_prev.accounts_sha;
  end if;
  if v_missing then
    v_problems := v_problems || jsonb_build_array(jsonb_build_object('problem', 'accounts_missing', 'detail', v_prev.accounts_count || ' -> ' || v_count));
    perform core.close_general_lock_internal('نقص عدد الحسابات عن الليلة السابقة');
    perform core.alert('critical', 'accounts_missing', 'حساب ناقص عن الليلة السابقة. أُغلق القفل العام', jsonb_build_object('before', v_prev.accounts_count, 'now', v_count));
  end if;
  if jsonb_array_length(v_problems) > 0 then
    perform core.alert('critical', 'ledger_problem', 'فحص الدفتر الليلي وجد خللاً', jsonb_build_object('problems', v_problems), 'owner', 'ledger_problem');
    -- يتوقف الحساب المعني وحده
    insert into core.account_restrictions(account_id, scope, reason_code, ends_at, actor)
    select distinct a.account_id, 'MONEY', 'ledger_mismatch', now() + interval '30 days', 'system:nightly'
      from ledger.find_problems() p join ledger.ledger_accounts a on a.id = split_part(p.detail, ' ', 1)::bigint
     where p.problem = 'balance_mismatch' and a.account_id is not null;
  end if;
  insert into ledger.nightly_checks(day, ok, accounts_count, accounts_sha, entries_count, problems)
  values (core.business_day(), jsonb_array_length(v_problems) = 0, v_count, v_sha, v_entries, v_problems);
  return jsonb_build_object('ok', jsonb_array_length(v_problems) = 0, 'problems', v_problems, 'accounts', v_count, 'entries', v_entries);
end $$;
