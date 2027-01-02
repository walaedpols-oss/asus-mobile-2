-- الحسابات: بطاقة العرض، والحالات، والتقييد، والشبكة، والقفل العام من الداخل.

-- ما يعرضه التطبيق لصاحب الحساب عن نفسه
create or replace function core.account_card(p_account bigint) returns jsonb
  language sql stable security definer set search_path = pg_catalog, pg_temp as $$
  select jsonb_build_object(
    'id', a.id, 'account_no', a.account_no, 'kind', a.kind, 'kind_label', k.label, 'name', a.name, 'name_verified', a.name_verified,
    'phone', a.phone, 'phone_verified', a.phone_verified, 'level', a.level, 'status', a.status,
    'region_id', a.region_id, 'region', r.name, 'currency', a.currency, 'currency_name', c.name, 'district_id', a.district_id,
    'is_seller', k.is_seller, 'is_network', k.is_network, 'parent_id', a.parent_id,
    'restrictions', (select coalesce(jsonb_agg(jsonb_build_object('scope', x.scope, 'reason', x.reason_code, 'until', x.ends_at) order by x.ends_at), '[]')
                       from core.account_restrictions x where x.account_id = a.id and x.lifted_at is null and x.ends_at > now()),
    'created_at', a.created_at)
  from core.accounts a join core.account_kinds k on k.code = a.kind join core.regions r on r.id = a.region_id join core.currencies c on c.code = a.currency
  where a.id = p_account $$;

create or replace function core.mask_phone(p text) returns text
  language sql immutable set search_path = pg_catalog, pg_temp as $$ select case when p is null then null else '•••••' || right(p, 3) end $$;

-- «غير نشط» وصف يُحسب من آخر عملية، لا حالة تُكتب
create or replace function core.is_inactive(p_last timestamptz, p_created timestamptz) returns boolean
  language sql stable security definer set search_path = pg_catalog, pg_temp as $$
  select coalesce(p_last, p_created) < now() - core.setting_interval('account.inactive_after') $$;

create or replace function core.touch_operation(p_account bigint) returns void
  language sql volatile security definer set search_path = pg_catalog, pg_temp as $$
  update core.accounts set last_operation_at = clock_timestamp() where id = p_account $$;

-- هل يستطيع الحساب بدء عملية مالية جديدة من هذا النوع؟
create or replace function core.assert_can_operate(p_account bigint, p_ability text, p_scopes text[]) returns core.accounts
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare a core.accounts; r core.regions;
begin
  select * into a from core.accounts where id = p_account;
  if a.id is null then perform core.fail('account_not_found'); end if;
  if a.status = 'suspended' then perform core.fail('account_suspended'); end if;
  if a.status = 'closed' then perform core.fail('account_closed'); end if;
  if a.activated_at is null then perform core.fail('account_not_activated'); end if;
  if core.is_restricted(p_account, array['MONEY'] || p_scopes) then
    perform core.fail('account_restricted', (select reason_code from core.account_restrictions where account_id = p_account and lifted_at is null and ends_at > now()
       and scope = any (array['ALL','MONEY'] || p_scopes) order by ends_at desc limit 1));
  end if;
  if p_ability is not null and not core.has_ability(p_account, p_ability) then perform core.fail('ability_missing', p_ability); end if;
  select * into r from core.regions where id = a.region_id;
  if not r.is_active then perform core.fail('region_stopped'); end if;
  if core.environment() = 'live' and not r.legal_opinion_covers then perform core.fail('region_not_covered'); end if;
  if not core.has_consented(p_account) then perform core.fail('terms_not_accepted'); end if;
  return a;
end $$;

create or replace function core.set_account_status(p_account bigint, p_new text, p_reason text, p_rank smallint default null, p_by_account bigint default null) returns void
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare a core.accounts;
begin
  select * into a from core.accounts where id = p_account for no key update;
  if a.id is null then perform core.fail('account_not_found'); end if;
  if length(btrim(coalesce(p_reason,''))) < 3 then perform core.fail('reason_required'); end if;
  if a.status = p_new then perform core.fail('status_unchanged', p_new); end if;
  if p_new = 'closed' and not core.decision_enabled('Q68') then perform core.fail('decision_pending', 'Q68'); end if;
  update core.accounts set status = p_new,
         suspended_by_rank = case when p_new = 'suspended' then coalesce(p_rank, 0) end,
         suspended_by_account = case when p_new = 'suspended' then p_by_account end
   where id = p_account;
  insert into core.account_status_events(account_id, old_status, new_status, reason, actor) values (p_account, a.status, p_new, p_reason, auth.actor_text());
  perform core.notify(p_account, 'account.status', jsonb_build_object('status', case p_new when 'active' then 'نشط' when 'restricted' then 'مقيّد مؤقتاً' when 'suspended' then 'موقوف' else 'مغلق بطلبك' end, 'reason', p_reason),
                      'account_status', (select max(id) from core.account_status_events where account_id = p_account));
end $$;

create or replace function core.restrict_account(p_account bigint, p_scope text, p_reason_code text, p_for interval, p_note text default null) returns bigint
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare v_id bigint; v_status text;
begin
  insert into core.account_restrictions(account_id, scope, reason_code, note, ends_at, actor)
  values (p_account, p_scope, p_reason_code, p_note, clock_timestamp() + p_for, auth.actor_text()) returning id into v_id;
  select status into v_status from core.accounts where id = p_account;
  insert into core.account_status_events(account_id, old_status, new_status, reason, until, actor)
  values (p_account, v_status, 'restricted', p_reason_code, clock_timestamp() + p_for, auth.actor_text());
  perform sync.emit(p_account, 'account', p_account::text, 'upsert', core.account_card(p_account));
  return v_id;
end $$;

-- إغلاق القفل العام من داخل القاعدة: فحص ليلي وجد نقصاً، أو أرشيف رفض ملفاً، أو استعادة حساب المالك أُلغيت
create or replace function core.close_general_lock_internal(p_reason text) returns void
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
begin
  update core.platform_state set general_lock_open = false, closed_at = clock_timestamp(), closed_reason = p_reason, updated_at = now() where id = 1 and general_lock_open;
  if found then
    perform audit.write('close', 'core.general_lock', '1', jsonb_build_object('open', true), jsonb_build_object('open', false), p_reason);
    perform core.alert('critical', 'general_lock_closed', 'أُغلق القفل العام: ' || p_reason, '{}', 'owner');
  end if;
end $$;

-- كل ما يجب أن يصير صفراً قبل إغلاق حساب بطلب صاحبه. تُضاف بنوده مع كل مرحلة
create or replace function core.closure_blockers(p_account bigint) returns jsonb
  language plpgsql stable security definer set search_path = pg_catalog, pg_temp as $$
declare r jsonb := '[]'; x record;
begin
  for x in select a.kind, k.label, b.balance from ledger.ledger_accounts a join ledger.balances b on b.ledger_account_id = a.id join ledger.account_kinds k on k.code = a.kind
            where a.account_id = p_account and b.balance <> 0 loop
    r := r || jsonb_build_array(jsonb_build_object('what', x.kind, 'label', x.label, 'amount', x.balance));
  end loop;
  return r || core.closure_blockers_more(p_account);
end $$;
