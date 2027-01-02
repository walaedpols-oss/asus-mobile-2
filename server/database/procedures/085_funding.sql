-- كشف البنك وتغذية الشركة FND (ع5). لا يُضاف رصيد إلا مقابل سطر كشف حقيقي لم يُستخدم.

-- رفع كشف: يبدأ برصيد نهاية السابق، ومجموع سطوره يساوي الفرق بين الرصيدين، وكل سطر بترتيبه
create or replace function panel.upload_statement(p_money bigint, p_opening bigint, p_closing bigint, p_at timestamptz, p_lines jsonb, p_file bigint) returns bigint
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare a auth.actor; m treasury.money_accounts; v_prev treasury.bank_statements; v_id bigint; v_sum bigint; n int;
begin
  a := auth.require_permission('funding.statement');
  select * into m from treasury.money_accounts where id = p_money for update;
  if m.id is null or not m.is_active then perform core.fail('money_account_unknown'); end if;
  if p_at > clock_timestamp() + interval '5 minutes' then perform core.fail('date_in_future'); end if;
  select * into v_prev from treasury.bank_statements where money_id = p_money order by statement_at desc limit 1;
  if v_prev.id is not null then
    if p_at <= v_prev.statement_at then perform core.fail('statement_not_newer'); end if;
    if p_opening <> v_prev.closing then perform core.fail('statement_opening_mismatch', v_prev.closing::text); end if;
  end if;
  select coalesce(sum((x->>'amount')::bigint), 0), count(*) into v_sum, n from jsonb_array_elements(p_lines) x;
  if p_opening + v_sum <> p_closing then perform core.fail('statement_sum_mismatch', (p_closing - p_opening - v_sum)::text); end if;
  insert into treasury.bank_statements(money_id, opening, closing, statement_at, file_id, lines_count, uploaded_kind, uploaded_by)
  values (p_money, p_opening, p_closing, p_at, p_file, n, a.kind, a.id) returning id into v_id;
  insert into treasury.bank_statement_lines(statement_id, money_id, line_no, booked_at, amount, reference, description)
  select v_id, p_money, o, (x->>'booked_at')::timestamptz, (x->>'amount')::bigint, btrim(x->>'reference'), left(x->>'description', 300) from jsonb_array_elements(p_lines) with ordinality t(x, o);
  perform treasury.refresh_reconciled(v_id);
  return v_id;
end $$;

create or replace function treasury.refresh_reconciled(p_statement bigint) returns void
  language sql volatile security definer set search_path = pg_catalog, pg_temp as $$
  update treasury.bank_statements s set reconciled_at = case when exists (select 1 from treasury.bank_statement_lines where statement_id = s.id and used_type is null) then null else coalesce(s.reconciled_at, clock_timestamp()) end
   where s.id = p_statement $$;

-- يقفل السطر ويربطه بمستند واحد. والشرط على المبلغ والاتجاه والخزينة هنا، لا في الشاشة
create or replace function treasury.use_line(p_line bigint, p_type text, p_id bigint, p_money bigint, p_amount bigint) returns treasury.bank_statement_lines
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare l treasury.bank_statement_lines;
begin
  select * into l from treasury.bank_statement_lines where id = p_line for update;
  if l.id is null then perform core.fail('statement_line_unknown'); end if;
  if l.used_type is not null then perform core.fail('statement_line_used', l.used_type || ':' || l.used_id); end if;
  if l.money_id <> p_money then perform core.fail('statement_line_other_account'); end if;
  if l.amount <> p_amount then perform core.fail('statement_line_amount', l.amount::text); end if;
  update treasury.bank_statement_lines set used_type = p_type, used_id = p_id, used_at = clock_timestamp() where id = l.id returning * into l;
  perform treasury.refresh_reconciled(l.statement_id);
  return l;
end $$;
create or replace function treasury.release_line(p_line bigint) returns void
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare v bigint;
begin
  update treasury.bank_statement_lines set used_type = null, used_id = null, used_at = null where id = p_line returning statement_id into v;
  perform treasury.refresh_reconciled(v);
end $$;
-- من رفع الكشف لا يعتمد إيداعاً منه (ق39). والمالك لا يُستثنى إن كان هو الرافع
create or replace function treasury.assert_not_uploader(p_line bigint, p_op bigint) returns void
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare s treasury.bank_statements;
begin
  select b.* into s from treasury.bank_statements b join treasury.bank_statement_lines l on l.statement_id = b.id where l.id = p_line;
  if exists (select 1 from auth.operation_approvals where operation_id = p_op and person_kind = s.uploaded_kind and person_id = s.uploaded_by) then perform core.fail('statement_uploader'); end if;
end $$;

-- طلب من التطبيق: المبلغ والرقم المرجعي. لا رصيد قبل المطابقة، وصورة الإيصال وحدها لا تكفي
create or replace function api.request_funding(p_key text, p_deposit_account bigint, p_amount bigint, p_reference text, p_date date, p_file bigint) returns jsonb
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare v_me bigint := api.me_id(); a core.accounts; d core.deposit_accounts; f treasury.company_fundings;
begin
  select * into f from treasury.company_fundings where account_id = v_me and client_key = p_key;
  if f.id is not null then
    if (f.amount, f.reference) is distinct from (p_amount, btrim(p_reference)) then perform core.fail('key_reused'); end if;
    return treasury.funding_card(f.id);
  end if;
  a := core.assert_can_operate(v_me, null, '{}');
  perform core.assert_general_lock_open();
  select * into d from core.deposit_accounts where id = p_deposit_account and region_id = a.region_id and is_active;
  if d.id is null then perform core.fail('deposit_account_unknown'); end if;
  if p_amount is null or p_amount <= 0 then perform core.fail('amount_invalid'); end if;
  if p_date > core.business_day() or p_date < core.business_day() - 60 then perform core.fail('date_invalid'); end if;
  if (select count(*) from treasury.company_fundings where account_id = v_me and status = 'waiting') >= 10 then perform core.fail('too_many_waiting'); end if;
  insert into treasury.company_fundings(account_id, region_id, currency, amount, money_id, reference, deposited_on, file_id, requested_by, client_key)
  values (a.id, a.region_id, a.currency, p_amount, d.money_id, btrim(p_reference), p_date, p_file, 'customer', p_key) returning * into f;
  return treasury.funding_card(f.id);
end $$;

create or replace function treasury.funding_card(p_id bigint) returns jsonb
  language sql stable security definer set search_path = pg_catalog, pg_temp as $$
  select jsonb_build_object('id', f.id, 'number', 'FND-' || f.id, 'amount', f.amount, 'currency', f.currency, 'reference', f.reference, 'deposited_on', f.deposited_on, 'status', f.status, 'note', f.note,
    'bank', m.bank_name, 'created_at', f.created_at, 'closed_at', f.closed_at) from treasury.company_fundings f join treasury.money_accounts m on m.id = f.money_id where f.id = p_id $$;

create or replace function sync.funding_changed() returns trigger
  language plpgsql security definer set search_path = pg_catalog, pg_temp as $$
begin perform sync.emit(new.account_id, 'funding', new.id::text, 'upsert', treasury.funding_card(new.id)); return null; end $$;

-- طلب يسجله المحاسب من سطر الكشف نفسه
create or replace function panel.create_funding(p_account_no text, p_line bigint) returns bigint
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare a core.accounts; l treasury.bank_statement_lines; v bigint;
begin
  perform auth.require_permission('funding.approve');
  select * into a from core.accounts where account_no = p_account_no;
  if a.id is null then perform core.fail('account_not_found'); end if;
  select * into l from treasury.bank_statement_lines where id = p_line;
  if l.id is null or l.amount <= 0 then perform core.fail('statement_line_unknown'); end if;
  insert into treasury.company_fundings(account_id, region_id, currency, amount, money_id, reference, deposited_on, requested_by)
  values (a.id, a.region_id, a.currency, l.amount, l.money_id, l.reference, core.business_day(l.booked_at), 'staff') returning id into v;
  return v;
end $$;

create or replace function panel.reject_funding(p_id bigint, p_note text) returns void
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare f treasury.company_fundings;
begin
  perform auth.require_permission('funding.approve');
  if length(btrim(coalesce(p_note,''))) < 3 then perform core.fail('reason_required'); end if;
  update treasury.company_fundings set status = 'rejected', note = p_note, closed_at = clock_timestamp() where id = p_id and status = 'waiting' returning * into f;
  if f.id is null then perform core.fail('document_not_found'); end if;
  perform core.notify(f.account_id, 'funding.rejected', jsonb_build_object('amount', core.money_text(f.amount, f.currency), 'reference', f.reference, 'reason', p_note), 'funding', f.id);
end $$;

-- سطور كشف تطابق طلباً: المبلغ نفسه والمرجع نفسه
create or replace function panel.matching_lines(p_id bigint) returns jsonb
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare f treasury.company_fundings;
begin
  perform auth.require_permission('funding.view');
  select * into f from treasury.company_fundings where id = p_id;
  return (select coalesce(jsonb_agg(jsonb_build_object('id', l.id, 'booked_at', l.booked_at, 'amount', l.amount, 'reference', l.reference, 'description', l.description, 'unknown', u.id is not null,
            'exact', l.reference = f.reference) order by (l.reference = f.reference) desc, l.booked_at desc), '[]')
    from treasury.bank_statement_lines l left join treasury.unknown_deposits u on u.line_id = l.id and u.status = 'open'
   where l.money_id = f.money_id and l.amount = f.amount and (l.used_type is null or u.id is not null) and l.booked_at > f.created_at - interval '90 days');
end $$;

-- د16 أو د18: إضافة الرصيد. ومن إيداع مجهول يُغلق السطر المجهول نفسه
create or replace function treasury.post_funding(p_id bigint, p_line bigint, p_op bigint) returns bigint
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare f treasury.company_fundings; u treasury.unknown_deposits; l treasury.bank_statement_lines; v_to bigint; v_from bigint; v_entry bigint; m treasury.money_accounts;
begin
  select * into f from treasury.company_fundings where id = p_id for update;
  if f.id is null then perform core.fail('document_not_found'); end if;
  if f.status <> 'waiting' then perform core.fail('status_not_allowed', f.status); end if;
  perform core.assert_general_lock_open();
  perform treasury.assert_not_uploader(p_line, p_op);
  select * into m from treasury.money_accounts where id = f.money_id;
  if m.purpose <> 'company' then perform core.fail('money_account_purpose'); end if;
  select * into u from treasury.unknown_deposits where line_id = p_line and status = 'open' for update;
  perform pg_advisory_xact_lock(hashtextextended('treasury:' || f.currency, 0));
  v_to := ledger.account_for('customer_available', f.currency, f.account_id);
  if u.id is null then
    l := treasury.use_line(p_line, 'FND', f.id, f.money_id, f.amount);
    v_from := ledger.account_for(case m.kind when 'bank' then 'bank' else 'cash' end, f.currency, null, null, f.money_id);
    perform ledger.lock_balances(array[v_from, v_to]);
    v_entry := ledger.post(16::smallint, 'FND', 'funding', f.id, f.currency, 'FND:' || f.id, array[ledger.dr(v_from, f.amount), ledger.cr(v_to, f.amount)]);
  else
    if u.amount <> f.amount or u.currency <> f.currency then perform core.fail('statement_line_amount', u.amount::text); end if;
    update treasury.bank_statement_lines set used_type = 'FND', used_id = f.id, used_at = clock_timestamp() where id = p_line;
    v_from := ledger.account_for('unknown_deposits', f.currency);
    perform ledger.lock_balances(array[v_from, v_to]);
    v_entry := ledger.post(18::smallint, 'FND', 'funding', f.id, f.currency, 'FND:' || f.id, array[ledger.dr(v_from, f.amount), ledger.cr(v_to, f.amount)]);
    update treasury.unknown_deposits set status = 'resolved', resolved_at = clock_timestamp() where id = u.id;
  end if;
  update treasury.company_fundings set status = 'posted', line_id = p_line, unknown_id = u.id, entry_id = v_entry, closed_at = clock_timestamp() where id = f.id;
  perform core.touch_operation(f.account_id);
  perform core.notify(f.account_id, 'funding.posted', jsonb_build_object('amount', core.money_text(f.amount, f.currency), 'reference', f.reference), 'funding', f.id);
  return v_entry;
end $$;

-- د17: إيداع في الكشف لم يُعرف صاحبه
create or replace function treasury.post_unknown(p_line bigint) returns bigint
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare l treasury.bank_statement_lines; m treasury.money_accounts; v_id bigint; v_entry bigint; v_bank bigint; v_un bigint;
begin
  select * into l from treasury.bank_statement_lines where id = p_line;
  if l.id is null or l.amount <= 0 then perform core.fail('statement_line_unknown'); end if;
  select * into m from treasury.money_accounts where id = l.money_id;
  if m.purpose <> 'company' then perform core.fail('money_account_purpose'); end if;
  perform core.assert_general_lock_open();
  v_id := nextval(pg_get_serial_sequence('treasury.unknown_deposits', 'id'));
  perform treasury.use_line(p_line, 'UNKNOWN', v_id, l.money_id, l.amount);
  perform pg_advisory_xact_lock(hashtextextended('treasury:' || m.currency, 0));
  v_bank := ledger.account_for(case m.kind when 'bank' then 'bank' else 'cash' end, m.currency, null, null, m.id);
  v_un := ledger.account_for('unknown_deposits', m.currency);
  perform ledger.lock_balances(array[v_bank, v_un]);
  v_entry := ledger.post(17::smallint, 'FND', 'unknown_deposit', v_id, m.currency, 'UNK:' || v_id, array[ledger.dr(v_bank, l.amount), ledger.cr(v_un, l.amount)]);
  insert into treasury.unknown_deposits(id, line_id, amount, currency, entry_id) overriding system value values (v_id, p_line, l.amount, m.currency, v_entry);
  return v_id;
end $$;
create or replace function panel.mark_unknown_deposit(p_line bigint) returns bigint
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
begin perform auth.require_permission('funding.approve'); return treasury.post_unknown(p_line); end $$;

-- د31: إلغاء إضافة خاطئة. المتاح يعود، والباقي ذمة على الحساب. ويعود الإيداع نفسه «لم يُعرف صاحبه» بقيد د17
create or replace function treasury.cancel_funding(p_id bigint, p_reason text, p_op bigint) returns jsonb
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare f treasury.company_fundings; v_avail bigint; v_recv bigint; v_bank bigint; v_other bigint; v_back bigint; v_rest bigint; m treasury.money_accounts; e ledger.ledger_entries;
begin
  select * into f from treasury.company_fundings where id = p_id for update;
  if f.id is null or f.status <> 'posted' then perform core.fail('status_not_allowed'); end if;
  perform core.assert_general_lock_open();
  select * into m from treasury.money_accounts where id = f.money_id;
  select * into e from ledger.ledger_entries where id = f.entry_id;
  perform pg_advisory_xact_lock(hashtextextended('treasury:' || f.currency, 0));
  v_avail := ledger.account_for('customer_available', f.currency, f.account_id);
  v_recv := ledger.account_for('receivable', f.currency, f.account_id);
  v_bank := ledger.account_for(case m.kind when 'bank' then 'bank' else 'cash' end, f.currency, null, null, m.id);
  v_other := case e.code when 16 then v_bank else ledger.account_for('unknown_deposits', f.currency) end;
  perform ledger.lock_balances(array[v_avail, v_recv, v_bank, v_other, ledger.account_for('unknown_deposits', f.currency)]);
  v_back := least(ledger.balance_of(v_avail), f.amount); v_rest := f.amount - v_back;
  perform ledger.post(31::smallint, 'FND', 'funding', f.id, f.currency, 'FND:' || f.id || ':CANCEL', array[ledger.dr(v_avail, v_back), ledger.dr(v_recv, v_rest), ledger.cr(v_other, f.amount)], p_reason);
  update treasury.company_fundings set status = 'cancelled', note = p_reason, cancelled_recovered = v_back, cancelled_receivable = v_rest, closed_at = clock_timestamp() where id = f.id;
  if e.code = 16 then
    perform treasury.release_line(f.line_id);
    perform treasury.post_unknown(f.line_id);
  else
    update treasury.bank_statement_lines set used_type = 'UNKNOWN', used_id = f.unknown_id where id = f.line_id;
    update treasury.unknown_deposits set status = 'open', resolved_at = null where id = f.unknown_id;
  end if;
  perform core.notify(f.account_id, 'funding.cancelled', jsonb_build_object('amount', core.money_text(f.amount, f.currency), 'back', core.money_text(v_back, f.currency), 'rest', core.money_text(v_rest, f.currency), 'reason', p_reason), 'funding_cancel', f.id);
  return jsonb_build_object('recovered', v_back, 'receivable', v_rest);
end $$;
