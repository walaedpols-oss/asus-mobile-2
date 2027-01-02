-- إدارة المنصة من اللوحتين: الإعدادات، والأقفال، والقرارات، والمناطق، والموظفون، والحسابات.
-- كل دالة تفحص صلاحية صاحبها بنفسها. وما يلزمه تأكيد خاص تنفذه دوال do_ التي لا يصل إليها أي حساب اتصال مباشرة.

------------------------------------------------------------------ الإعدادات والمدد
create or replace function panel.set_setting(p_key text, p_value jsonb, p_reason text default null) returns void
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare s core.settings;
begin
  select * into s from core.settings where key = p_key for update;
  if s.key is null then perform core.fail('setting_unknown', p_key); end if;
  if s.owner_only then perform auth.require_owner(); else perform auth.require_permission('settings.edit'); end if;
  if s.sensitive then perform core.fail('confirmation_required', p_key); end if;
  if s.decision is not null and not core.decision_enabled(s.decision) then perform core.fail('decision_pending', s.decision); end if;
  perform set_config('asas.reason', coalesce(p_reason, ''), true);
  update core.settings set value = p_value where key = p_key;
end $$;
create or replace function core.do_set_setting(p_key text, p_value jsonb) returns void
  language sql volatile security definer set search_path = pg_catalog, pg_temp as $$ update core.settings set value = p_value where key = p_key $$;

create or replace function core.do_set_decision(p_code text, p_enabled boolean, p_note text) returns void
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare d core.decisions;
begin
  select * into d from core.decisions where code = p_code for update;
  if d.code is null or d.status = 'superseded' then perform core.fail('decision_unknown', p_code); end if;
  if length(btrim(coalesce(p_note,''))) < 5 then perform core.fail('reason_required'); end if;
  update core.decisions set status = case when p_enabled then 'approved' else status end, enabled = p_enabled, enabled_at = case when p_enabled then clock_timestamp() end, note = p_note, updated_at = now() where code = p_code;
end $$;

------------------------------------------------------------------ القفل العام والأقفال الفردية
create or replace function core.missing_for_general_lock() returns text[]
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare m text[] := '{}'; k text;
begin
  foreach k in array array['legal_general','commercial'] loop
    if not exists (select 1 from core.review_documents where kind = k and revoked_at is null) then m := m || k; end if;
  end loop;
  -- شروط فنية قبل الفتح الأول في التشغيل الفعلي (ق27)
  if core.environment() = 'live' and not (select ever_opened from core.platform_state where id = 1) then
    foreach k in array array['isolation_test','log_leak_test','security_scan','restore_drill'] loop
      if not exists (select 1 from core.review_documents where kind = k and revoked_at is null) then m := m || k; end if;
    end loop;
    if owner.active_passkeys() < 2 then m := m || 'two_owner_devices'::text; end if;
  end if;
  return m;
end $$;
create or replace function core.do_open_general_lock(p_op bigint) returns jsonb
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare m text[] := core.missing_for_general_lock();
begin
  perform auth.require_owner();
  if core.environment() = 'live' and cardinality(m) > 0 then perform core.fail('lock_conditions_missing', array_to_string(m, ',')); end if;
  update core.platform_state set general_lock_open = true, ever_opened = true, db_identity = core.db_identity(), opened_at = clock_timestamp(), opened_by = auth.actor_text(), opened_op_id = p_op, closed_reason = null, updated_at = now() where id = 1;
  perform audit.write('open', 'core.general_lock', '1', jsonb_build_object('open', false), jsonb_build_object('open', true), null);
  return jsonb_build_object('identity', core.db_identity());
end $$;
create or replace function panel.close_general_lock(p_reason text) returns void
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
begin
  perform auth.require_permission('locks.close');
  if length(btrim(coalesce(p_reason,''))) < 3 then perform core.fail('reason_required'); end if;
  perform core.close_general_lock_internal(p_reason);
end $$;

create or replace function core.missing_for_feature(p_feature text, p_region bigint) returns text[]
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare m text[] := '{}'; k text := case p_feature when 'TRF' then 'legal_trf' when 'TOP' then 'legal_top' when 'XREG' then 'legal_xreg' else 'legal_guarantee' end;
begin
  if not exists (select 1 from core.review_documents where kind = k and revoked_at is null and (region_id is null or region_id = p_region)) then m := m || k; end if;
  if p_feature = 'CASH' then
    -- شروط قفل البيع النقدي (ق72)، وخامسها مزوّد رسائل نجح اختباره (ق76)
    if not exists (select 1 from core.review_documents where kind = 'seller_contract' and revoked_at is null) then m := m || 'seller_contract'::text; end if;
    if not exists (select 1 from treasury.money_accounts where purpose = 'trust' and is_active and currency = (select currency from core.regions where id = p_region)) then m := m || 'trust_account'::text; end if;
    if not exists (select 1 from core.limits where limit_code in ('GUARANTEE_CEILING','GUARANTEE_MIN') and currency = (select currency from core.regions where id = p_region)) then m := m || 'guarantee_limits'::text; end if;
    if not exists (select 1 from core.review_documents where kind = 'sms_provider_test' and revoked_at is null) then m := m || 'sms_provider_test'::text; end if;
  end if;
  return m;
end $$;
create or replace function core.do_open_feature(p_feature text, p_region bigint) returns void
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare m text[] := core.missing_for_feature(p_feature, p_region);
begin
  perform auth.require_owner();
  if core.environment() = 'live' and cardinality(m) > 0 then perform core.fail('lock_conditions_missing', array_to_string(m, ',')); end if;
  update core.feature_locks set is_open = true, opened_at = clock_timestamp(), reason = null, updated_at = now() where feature = p_feature and region_id = p_region;
  if not found then perform core.fail('region_unknown'); end if;
  perform sync.emit_catalog('feature', p_feature || ':' || p_region, 'upsert');
end $$;
create or replace function panel.close_feature(p_feature text, p_region bigint, p_reason text) returns void
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
begin
  perform auth.require_permission('locks.close');
  if length(btrim(coalesce(p_reason,''))) < 3 then perform core.fail('reason_required'); end if;
  update core.feature_locks set is_open = false, closed_at = clock_timestamp(), reason = p_reason, updated_at = now() where feature = p_feature and region_id = p_region;
  if not found then perform core.fail('region_unknown'); end if;
  perform sync.emit_catalog('feature', p_feature || ':' || p_region, 'hide');
end $$;
create or replace function panel.lock_overview() returns jsonb
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
begin
  perform auth.require_permission('locks.view');
  return jsonb_build_object('state', core.general_lock_state(), 'missing', core.missing_for_general_lock(), 'platform', (select to_jsonb(p) - 'restore_nonce' from core.platform_state p where id = 1),
    'features', (select jsonb_agg(jsonb_build_object('feature', f.feature, 'region_id', f.region_id, 'region', r.name, 'is_open', f.is_open, 'opened_at', f.opened_at, 'closed_at', f.closed_at, 'reason', f.reason,
                   'missing', core.missing_for_feature(f.feature, f.region_id)) order by f.region_id, f.feature) from core.feature_locks f join core.regions r on r.id = f.region_id));
end $$;

create or replace function panel.add_review_document(p_kind text, p_title text, p_issued_by text, p_issued_on date, p_region bigint, p_reference text, p_file bigint, p_notes text) returns bigint
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare v bigint;
begin
  perform auth.require_owner();
  insert into core.review_documents(kind, title, issued_by, issued_on, region_id, reference, file_id, notes, created_by)
  values (p_kind, p_title, p_issued_by, p_issued_on, p_region, p_reference, p_file, p_notes, auth.actor_text()) returning id into v;
  if p_kind = 'legal_general' then
    update core.regions set legal_opinion_covers = true where (p_region is null or id = p_region) and not legal_opinion_covers;
  end if;
  return v;
end $$;
-- تقرير اختبار فني يكتبه خادم المهام بعد النشر، فلا يكتبه إنسان
create or replace function worker.add_test_report(p_kind text, p_title text, p_reference text, p_notes text) returns bigint
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare v bigint;
begin
  if p_kind not in ('isolation_test','log_leak_test','security_scan','restore_drill') then perform core.fail('request_invalid'); end if;
  update core.review_documents set revoked_at = clock_timestamp(), revoked_reason = 'تقرير أحدث' where kind = p_kind and revoked_at is null;
  insert into core.review_documents(kind, title, issued_by, issued_on, reference, notes, created_by) values (p_kind, p_title, 'المنصة', core.business_day(), p_reference, p_notes, auth.actor_text()) returning id into v;
  return v;
end $$;
create or replace function panel.revoke_review_document(p_id bigint, p_reason text) returns void
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
begin
  perform auth.require_owner();
  if length(btrim(coalesce(p_reason,''))) < 3 then perform core.fail('reason_required'); end if;
  update core.review_documents set revoked_at = clock_timestamp(), revoked_reason = p_reason where id = p_id and revoked_at is null;
end $$;

------------------------------------------------------------------ المناطق والعملات والمديريات وحسابات الإيداع
create or replace function panel.save_region(p_id bigint, p_code text, p_name text, p_currency text, p_sort int) returns bigint
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare v bigint;
begin
  perform auth.require_permission('regions.edit');
  if p_id is null then
    insert into core.regions(code, name, currency, sort) values (p_code, p_name, p_currency, coalesce(p_sort, 100)) returning id into v;
  else
    if (select currency from core.regions where id = p_id) <> p_currency then perform core.fail('region_currency_fixed'); end if;
    update core.regions set name = p_name, sort = coalesce(p_sort, sort) where id = p_id returning id into v;
  end if;
  return v;
end $$;
create or replace function panel.set_region_active(p_id bigint, p_active boolean, p_reason text) returns void
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
begin
  perform auth.require_permission('regions.edit');
  if p_active then
    if core.environment() = 'live' and not (select legal_opinion_covers from core.regions where id = p_id) then perform core.fail('region_not_covered'); end if;
    if not exists (select 1 from core.districts d where core.region_of_district(d.id) = p_id and d.is_active) then perform core.fail('region_without_districts'); end if;
  end if;
  perform set_config('asas.reason', coalesce(p_reason, ''), true);
  update core.regions set is_active = p_active where id = p_id;
end $$;
create or replace function panel.save_governorate(p_id bigint, p_name text, p_sort int) returns bigint
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare v bigint;
begin
  perform auth.require_permission('regions.edit');
  if p_id is null then insert into core.governorates(name, sort) values (p_name, coalesce(p_sort,100)) returning id into v;
  else update core.governorates set name = p_name, sort = coalesce(p_sort, sort) where id = p_id returning id into v; end if;
  return v;
end $$;
-- مديرية جديدة تأخذ منطقتها من أول يوم. وتغيير المنطقة بعدها عملية حساسة بتاريخ
create or replace function panel.save_district(p_id bigint, p_governorate bigint, p_name text, p_active boolean, p_region bigint) returns bigint
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare v bigint;
begin
  perform auth.require_permission('regions.edit');
  if p_id is null then
    insert into core.districts(governorate_id, name, is_active) values (p_governorate, p_name, coalesce(p_active, true)) returning id into v;
    insert into core.district_regions(district_id, region_id, valid_from) values (v, p_region, now());
  else update core.districts set name = p_name, is_active = coalesce(p_active, is_active) where id = p_id returning id into v; end if;
  return v;
end $$;
create or replace function core.do_move_district(p_district bigint, p_region bigint, p_from timestamptz) returns void
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
begin
  if p_from < now() - interval '1 minute' then perform core.fail('date_in_past'); end if;
  if core.region_of_district(p_district, p_from) = p_region then perform core.fail('region_same'); end if;
  insert into core.district_regions(district_id, region_id, valid_from) values (p_district, p_region, greatest(p_from, now()));
end $$;
create or replace function panel.save_currency(p_code text, p_name text, p_symbol text, p_active boolean) returns void
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
begin
  perform auth.require_permission('regions.edit');
  insert into core.currencies(code, name, symbol, is_active) values (p_code, p_name, p_symbol, coalesce(p_active, true))
  on conflict (code) do update set name = excluded.name, symbol = excluded.symbol, is_active = excluded.is_active;
end $$;
create or replace function treasury.do_save_deposit_account(p_region bigint, p jsonb) returns bigint
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare v_money bigint := (p->>'money_id')::bigint; v bigint;
begin
  perform auth.require_owner();
  if v_money is null then
    insert into treasury.money_accounts(kind, purpose, name, bank_name, account_number, holder_name, currency)
    values ('bank', 'company', p->>'name', p->>'bank_name', p->>'account_number', p->>'holder_name', (select currency from core.regions where id = p_region)) returning id into v_money;
  end if;
  if (select currency from treasury.money_accounts where id = v_money and purpose = 'company') is distinct from (select currency from core.regions where id = p_region) then perform core.fail('currency_mismatch'); end if;
  insert into core.deposit_accounts(region_id, money_id, note, is_active) values (p_region, v_money, p->>'note', coalesce((p->>'is_active')::boolean, true))
  on conflict (region_id, money_id) do update set note = excluded.note, is_active = excluded.is_active returning id into v;
  return v;
end $$;
-- حساب بنكي أو صندوق لنا. الغرض والعملة والنوع لا تتغير بعد الإنشاء، فلا يختلط مال الشركة بمال الضمانات
create or replace function treasury.do_save_money_account(p_id bigint, p jsonb) returns bigint
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare v bigint;
begin
  perform auth.require_owner();
  if p_id is null then
    insert into treasury.money_accounts(kind, purpose, name, bank_name, account_number, holder_name, currency)
    values (p->>'kind', p->>'purpose', btrim(p->>'name'), p->>'bank_name', p->>'account_number', p->>'holder_name', p->>'currency') returning id into v;
  else
    update treasury.money_accounts set name = coalesce(btrim(p->>'name'), name), bank_name = coalesce(p->>'bank_name', bank_name), account_number = coalesce(p->>'account_number', account_number),
           holder_name = coalesce(p->>'holder_name', holder_name), is_active = coalesce((p->>'is_active')::boolean, is_active) where id = p_id returning id into v;
    if v is null then perform core.fail('money_account_unknown'); end if;
  end if;
  return v;
end $$;

create or replace function panel.hide_deposit_account(p_id bigint) returns void
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
begin perform auth.require_owner(); update core.deposit_accounts set is_active = false where id = p_id; end $$;

------------------------------------------------------------------ الموظفون والأدوار
create or replace function auth.do_save_role(p_role bigint, p_code text, p_name text, p_permissions text[]) returns bigint
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare v bigint := p_role;
begin
  perform auth.require_owner();
  if exists (select 1 from auth.permissions where code = any (p_permissions) and owner_only) then perform core.fail('permission_owner_only'); end if;
  if v is null then insert into auth.roles(code, name) values (p_code, p_name) returning id into v; else update auth.roles set name = p_name where id = v; end if;
  delete from auth.role_permissions where role_id = v and permission <> all (p_permissions);
  insert into auth.role_permissions(role_id, permission) select v, unnest(p_permissions) on conflict do nothing;
  return v;
end $$;
create or replace function auth.do_add_staff(p jsonb) returns bigint
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare v bigint;
begin
  perform auth.require_owner();
  insert into auth.staff(name, email, phone, role_id, linked_account_id) values (btrim(p->>'name'), lower(btrim(p->>'email')), p->>'phone', (p->>'role_id')::bigint, (select id from core.accounts where account_no = p->>'linked_account_no')) returning id into v;
  return v;
exception when unique_violation then perform core.fail('email_in_use'); return null;
end $$;
create or replace function auth.do_set_permission(p_staff bigint, p_permission text, p_allowed boolean) returns void
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
begin
  perform auth.require_owner();
  if (select owner_only from auth.permissions where code = p_permission) is not false then perform core.fail('permission_owner_only', p_permission); end if;
  if p_allowed is null then delete from auth.staff_permissions where staff_id = p_staff and permission = p_permission;
  else insert into auth.staff_permissions(staff_id, permission, allowed) values (p_staff, p_permission, p_allowed) on conflict (staff_id, permission) do update set allowed = excluded.allowed; end if;
end $$;
-- رابط لمرة واحدة تأذن به عملية حساسة نُفّذت خلال آخر يوم. الرابط الجديد يلغي السابق
create or replace function panel.create_staff_link(p_op bigint, p_token text) returns jsonb
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare o auth.sensitive_operations; v_staff bigint; v_purpose text;
begin
  perform auth.require_owner();
  select * into o from auth.sensitive_operations where id = p_op;
  v_purpose := case o.action when 'STAFF.ADD' then 'setup' when 'STAFF.RESET_KEY' then 'passkey' when 'STAFF.RESET_PASSWORD' then 'password' end;
  if v_purpose is null or o.status <> 'executed' or o.executed_at < clock_timestamp() - interval '24 hours' then perform core.fail('operation_closed'); end if;
  if exists (select 1 from auth.staff_links where operation_id = p_op and used_at is not null and purpose = v_purpose and expires_at > used_at) then perform core.fail('link_used'); end if;
  v_staff := coalesce((o.result->>'staff_id')::bigint, o.subject_id);
  update auth.staff_links set expires_at = clock_timestamp() where operation_id = p_op and used_at is null;
  insert into auth.staff_links(staff_id, purpose, operation_id, token_hash, expires_at) values (v_staff, v_purpose, p_op, auth.token_hash('link', p_token), clock_timestamp() + interval '15 minutes');
  return jsonb_build_object('purpose', v_purpose, 'minutes', 15);
end $$;
create or replace function panel.suspend_staff(p_staff bigint, p_reason text) returns void
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
begin
  perform auth.require_owner();
  if length(btrim(coalesce(p_reason,''))) < 3 then perform core.fail('reason_required'); end if;
  perform set_config('asas.reason', p_reason, true);
  update auth.staff set status = 'suspended', suspended_at = clock_timestamp(), updated_at = now() where id = p_staff and status <> 'suspended';
  if not found then perform core.fail('staff_not_found'); end if;
  perform auth.end_staff_sessions(p_staff, 'suspended');
end $$;
create or replace function auth.do_activate_staff(p_staff bigint) returns void
  language sql volatile security definer set search_path = pg_catalog, pg_temp as $$
  update auth.staff set status = case when exists (select 1 from auth.staff_passkeys where staff_id = p_staff and status = 'active') then 'active' else 'invited' end, suspended_at = null, updated_at = now() where id = p_staff $$;
create or replace function auth.do_reset_staff_key(p_staff bigint) returns void
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
begin
  perform auth.require_owner();
  update auth.staff_passkeys set status = 'revoked', revoked_at = clock_timestamp(), revoked_reason = 'reset' where staff_id = p_staff and status <> 'revoked';
  perform auth.end_staff_sessions(p_staff, 'key_reset');
end $$;
-- الاعتماد: يقرأ الموظف رقم المطابقة للمالك. وتتوقف عمليات الموظف الحساسة 24 ساعة إن كان المفتاح بديلاً
create or replace function auth.do_approve_staff_key(p_key bigint, p_match text) returns jsonb
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare k auth.staff_passkeys; v_reset boolean;
begin
  perform auth.require_owner();
  select * into k from auth.staff_passkeys where id = p_key and status = 'pending' for update;
  if k.id is null then perform core.fail('passkey_owner'); end if;
  if k.match_code is distinct from p_match then perform core.fail('match_code_wrong'); end if;
  v_reset := exists (select 1 from auth.staff_passkeys where staff_id = k.staff_id and id <> k.id and status = 'revoked');
  update auth.staff_passkeys set status = 'active', approved_at = clock_timestamp(), match_code = null where id = k.id;
  update auth.staff set status = 'active', sensitive_hold_until = case when v_reset then clock_timestamp() + greatest(core.setting_interval('recovery.owner_hold'), interval '24 hours') end, updated_at = now() where id = k.staff_id and status in ('invited','active');
  update core.alerts set resolved_at = clock_timestamp(), resolved_by = 'owner' where dedupe_key = 'passkey_pending:' || k.id and resolved_at is null;
  return jsonb_build_object('staff_id', k.staff_id, 'hold', v_reset);
end $$;
create or replace function auth.do_close_staff_alert(p_alert bigint, p_decision text, p_note text) returns void
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare x auth.passkey_alerts; k auth.staff_passkeys;
begin
  perform auth.require_owner();
  select * into x from auth.passkey_alerts where id = p_alert and closed_at is null for update;
  if x.id is null then perform core.fail('alert_not_found'); end if;
  select * into k from auth.staff_passkeys where id = x.passkey_id;
  if p_decision = 'benign' then
    if length(btrim(coalesce(p_note,''))) < 5 then perform core.fail('reason_required'); end if;
    if x.reviewed_at is null then perform core.fail('alert_not_reviewed'); end if;
    if exists (select 1 from auth.passkey_alerts where passkey_id = k.id and id <> x.id and closed_at > clock_timestamp() - interval '90 days') then perform core.fail('alert_repeated'); end if;
    update auth.staff_passkeys set sign_count = x.received_count where id = k.id;
  elsif p_decision in ('unknown','suspicion') then
    update auth.staff_passkeys set status = 'revoked', revoked_at = clock_timestamp(), revoked_reason = 'alert:' || p_decision where id = k.id;
    if p_decision = 'suspicion' then perform auth.end_staff_sessions(k.staff_id, 'suspicion'); perform core.close_general_lock_internal('اشتباه في مفتاح مرور موظف'); end if;
  else perform core.fail('request_invalid'); end if;
  update auth.passkey_alerts set closed_at = clock_timestamp(), decision = p_decision, note = p_note where id = x.id;
  update core.alerts set resolved_at = clock_timestamp(), resolved_by = 'owner' where dedupe_key = 'passkey:' || k.id and resolved_at is null;
end $$;
-- حد الموافقة: خفضه فوري، ورفعه يحتاج إلى شخص ثانٍ (ق3)
create or replace function auth.approval_limit_raises(p_group text, p_currency text, p_op bigint, p_day bigint) returns boolean
  language sql stable security definer set search_path = pg_catalog, pg_temp as $$
  select coalesce((select p_op > per_operation or p_day > per_day from auth.approval_limits where limit_group = p_group and currency = p_currency), true) $$;
create or replace function auth.do_set_approval_limit(p_group text, p_currency text, p_op bigint, p_day bigint) returns void
  language sql volatile security definer set search_path = pg_catalog, pg_temp as $$
  insert into auth.approval_limits(limit_group, currency, per_operation, per_day) values (p_group, p_currency, p_op, p_day)
  on conflict (limit_group, currency) do update set per_operation = excluded.per_operation, per_day = excluded.per_day, updated_at = now() $$;
create or replace function panel.lower_approval_limit(p_group text, p_currency text, p_op bigint, p_day bigint) returns void
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
begin
  perform auth.require_owner();
  if auth.approval_limit_raises(p_group, p_currency, p_op, p_day) then perform core.fail('confirmation_required'); end if;
  perform auth.do_set_approval_limit(p_group, p_currency, p_op, p_day);
end $$;

------------------------------------------------------------------ صلاحيات الحسابات وحدودها
create or replace function core.limit_raises(p jsonb) returns boolean
  language sql stable security definer set search_path = pg_catalog, pg_temp as $$
  select case when p->>'code' in ('GUARANTEE_MIN') then
      coalesce((p->>'value')::bigint < (select value from core.limits where limit_code = p->>'code' and currency = p->>'currency' and account_id is not distinct from (p->>'account_id')::bigint and kind is not distinct from p->>'kind'
         and level is not distinct from (p->>'level')::smallint and region_id is not distinct from (p->>'region_id')::bigint), false)
    else coalesce((p->>'value')::bigint > (select value from core.limits where limit_code = p->>'code' and currency = p->>'currency' and account_id is not distinct from (p->>'account_id')::bigint and kind is not distinct from p->>'kind'
         and level is not distinct from (p->>'level')::smallint and region_id is not distinct from (p->>'region_id')::bigint), true) end $$;
create or replace function core.do_set_limit(p jsonb) returns void
  language sql volatile security definer set search_path = pg_catalog, pg_temp as $$
  insert into core.limits(limit_code, currency, account_id, kind, level, region_id, value)
  values (p->>'code', p->>'currency', (p->>'account_id')::bigint, p->>'kind', (p->>'level')::smallint, (p->>'region_id')::bigint, (p->>'value')::bigint)
  on conflict (limit_code, currency, account_id, kind, level, region_id) do update set value = excluded.value, updated_at = now() $$;
create or replace function panel.lower_limit(p jsonb) returns void
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
begin
  perform auth.require_permission(case when p->>'account_id' is null then 'kinds.edit' else 'accounts.limits' end);
  if core.limit_raises(p) then perform core.fail('confirmation_required'); end if;
  perform core.do_set_limit(p);
end $$;
create or replace function core.do_set_ability(p jsonb) returns void
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
begin
  if p->>'account_id' is not null then
    if p->>'allowed' is null then delete from core.account_abilities where account_id = (p->>'account_id')::bigint and ability = p->>'ability';
    else insert into core.account_abilities(account_id, ability, allowed) values ((p->>'account_id')::bigint, p->>'ability', (p->>'allowed')::boolean) on conflict (account_id, ability) do update set allowed = excluded.allowed; end if;
    perform sync.emit((p->>'account_id')::bigint, 'account', p->>'account_id', 'upsert', core.account_card((p->>'account_id')::bigint));
  else insert into core.kind_abilities(kind, ability, allowed) values (p->>'kind', p->>'ability', (p->>'allowed')::boolean) on conflict (kind, ability) do update set allowed = excluded.allowed; end if;
end $$;

------------------------------------------------------------------ الحسابات من الإدارة
-- صف قابل للتفعيل من جوال صاحبه. لا رمز سري ولا جهاز قبل ذلك
create or replace function core.create_account(p_kind text, p_region bigint, p_district bigint, p_parent bigint, p_name text, p_phone text) returns bigint
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare v bigint; r core.regions;
begin
  if p_kind = 'customer' then perform core.fail('customer_self_registers'); end if;
  select * into r from core.regions where id = p_region;
  if r.id is null or core.region_of_district(p_district) is distinct from p_region then perform core.fail('district_unavailable'); end if;
  if coalesce(p_phone,'') !~ '^7[0-9]{8}$' then perform core.fail('phone_invalid'); end if;
  if length(btrim(coalesce(p_name,''))) not between 3 and 80 then perform core.fail('name_invalid'); end if;
  if core.name_is_reserved(p_name) then perform core.fail('name_reserved'); end if;
  if exists (select 1 from core.accounts where region_id = p_region and phone = p_phone and status in ('active','restricted') and (phone_verified or activated_at is null)) then perform core.fail('phone_in_use'); end if;
  insert into core.accounts(account_no, kind, region_id, district_id, currency, parent_id, name, phone, created_by)
  values (core.next_account_no(), p_kind, p_region, p_district, r.currency, p_parent, btrim(p_name), p_phone, auth.actor_text()) returning id into v;
  return v;
end $$;
create or replace function panel.create_account(p_kind text, p_region bigint, p_district bigint, p_parent_no text, p_name text, p_phone text) returns bigint
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare v_parent bigint;
begin
  perform auth.require_permission('network.edit');
  if p_parent_no is not null then
    select id into v_parent from core.accounts where account_no = p_parent_no;
    if v_parent is null then perform core.fail('account_not_found'); end if;
  end if;
  return core.create_account(p_kind, p_region, p_district, v_parent, p_name, p_phone);
end $$;
create or replace function panel.approve_request(p_code_digest bytea) returns jsonb
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare r auth.onboarding_requests;
begin
  perform auth.require_permission('accounts.edit');
  r := auth.request_by_code(p_code_digest);
  if r.id is null or r.purpose not in ('customer','activation') then return jsonb_build_object('ok', false, 'code', 'code_wrong'); end if;
  update auth.onboarding_requests set status = 'verified', approved_by = auth.actor_text() where id = r.id;
  return jsonb_build_object('ok', true, 'name', coalesce(r.name, (select name from core.accounts where id = r.account_id)), 'phone', core.mask_phone(r.phone));
end $$;
-- الإيقاف والتقييد فوريان، لأنهما يحميان ولا يحركان مالاً. ورفعهما عملية حساسة
create or replace function panel.suspend_account(p_account bigint, p_reason text) returns void
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
begin perform auth.require_permission('accounts.status'); perform core.set_account_status(p_account, 'suspended', p_reason, 0::smallint); end $$;
create or replace function panel.restrict_account(p_account bigint, p_scope text, p_reason text, p_hours int) returns bigint
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
begin
  perform auth.require_permission('accounts.status');
  if p_hours not between 1 and 8760 then perform core.fail('request_invalid'); end if;
  return core.restrict_account(p_account, p_scope, 'admin', make_interval(hours => p_hours), p_reason);
end $$;
create or replace function core.do_lift(p_account bigint, p_reason text) returns void
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare a core.accounts;
begin
  select * into a from core.accounts where id = p_account for no key update;
  update core.account_restrictions set lifted_at = clock_timestamp(), lifted_by = auth.actor_text() where account_id = p_account and lifted_at is null and ends_at > now();
  update auth.pins set failed_count = 0, locked_until = null, hard_locked = false where account_id = p_account;
  if a.status <> 'active' then perform core.set_account_status(p_account, 'active', p_reason);
  else
    insert into core.account_status_events(account_id, old_status, new_status, reason, actor) values (p_account, 'restricted', 'active', p_reason, auth.actor_text());
    perform sync.emit(p_account, 'account', p_account::text, 'upsert', core.account_card(p_account));
    perform core.notify(p_account, 'account.status', jsonb_build_object('status', 'نشط', 'reason', p_reason), 'account_status', (select max(id) from core.account_status_events where account_id = p_account));
  end if;
end $$;
create or replace function core.do_close_account(p_account bigint, p_reason text) returns void
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
begin
  if not exists (select 1 from core.closure_requests where account_id = p_account and status = 'open') then perform core.fail('closure_not_requested'); end if;
  if jsonb_array_length(core.closure_blockers(p_account)) > 0 then perform core.fail('closure_blocked'); end if;
  perform core.set_account_status(p_account, 'closed', p_reason);
  update core.closure_requests set status = 'completed', closed_at = clock_timestamp() where account_id = p_account and status = 'open';
  perform auth.end_sessions(p_account, 'closed');
end $$;
create or replace function core.do_move_account(p_account bigint, p_parent bigint, p_reason text) returns void
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare a core.accounts;
begin
  select * into a from core.accounts where id = p_account for no key update;
  if a.parent_id is not distinct from p_parent then perform core.fail('status_unchanged'); end if;
  update core.accounts set parent_id = p_parent where id = p_account;
  insert into core.account_parent_events(account_id, old_parent_id, new_parent_id, actor, reason) values (p_account, a.parent_id, p_parent, auth.actor_text(), p_reason);
  perform core.notify(p_account, 'account.moved', jsonb_build_object('parent', coalesce((select name from core.accounts where id = p_parent), 'الإدارة')), 'account_moved', currval(pg_get_serial_sequence('core.account_parent_events','id')));
end $$;
create or replace function core.do_change_name(p_account bigint, p_name text) returns void
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
begin
  if core.name_is_reserved(p_name) then perform core.fail('name_reserved'); end if;
  update core.accounts set name = btrim(p_name), name_verified = true, name_changed_at = clock_timestamp() where id = p_account;
  perform core.notify(p_account, 'account.name_changed', jsonb_build_object('name', btrim(p_name)), 'name', extract(epoch from clock_timestamp())::bigint);
end $$;
-- الانتقال إلى منطقة أخرى: رصيد صفر وبلا أي التزام أو شبكة (ق44)
create or replace function core.do_change_region(p_account bigint, p_district bigint) returns void
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare v_region bigint := core.region_of_district(p_district); a core.accounts;
begin
  select * into a from core.accounts where id = p_account for update;
  if v_region is null or v_region = a.region_id then perform core.fail('region_same'); end if;
  if jsonb_array_length(core.closure_blockers(p_account)) > 0 or a.parent_id is not null or exists (select 1 from core.accounts where parent_id = a.id) then perform core.fail('region_change_blocked'); end if;
  update core.accounts set region_id = v_region, district_id = p_district, referrer_id = null where id = p_account returning * into a;
  perform ledger.account_for('customer_available', a.currency, a.id);
  perform ledger.account_for('customer_reserved', a.currency, a.id);
  perform ledger.account_for('customer_commission', a.currency, a.id);
end $$;
create or replace function panel.review_identity(p_document bigint, p_approve boolean, p_note text, p_expires date, p_confirm_name text) returns void
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare d core.identity_documents; a core.accounts;
begin
  perform auth.require_permission('accounts.identity');
  select * into d from core.identity_documents where id = p_document and status = 'submitted' for update;
  if d.id is null then perform core.fail('document_not_found'); end if;
  select * into a from core.accounts where id = d.account_id for no key update;
  perform auth.assert_not_own_account(a.id);
  if p_approve then
    if exists (select 1 from core.identity_documents x join core.accounts b on b.id = x.account_id where x.number_hash = d.number_hash and x.status = 'approved' and b.kind = a.kind and b.region_id = a.region_id and b.id <> a.id) then perform core.fail('identity_in_use'); end if;
    if btrim(coalesce(p_confirm_name,'')) <> a.name then perform core.fail('identity_name_mismatch'); end if;
    update core.accounts set name_verified = true, level = greatest(level, 2) where id = a.id;
  elsif length(btrim(coalesce(p_note,''))) < 3 then perform core.fail('reason_required'); end if;
  update core.identity_documents set status = case when p_approve then 'approved' else 'rejected' end, reviewed_by = auth.actor_text(), reviewed_at = clock_timestamp(), review_note = p_note, expires_on = coalesce(p_expires, expires_on) where id = d.id;
  perform core.notify(a.id, case when p_approve then 'account.verified' else 'account.verify_rejected' end, jsonb_build_object('reason', coalesce(p_note,'')), 'identity', d.id);
end $$;
create or replace function panel.record_agreement(p_account bigint, p_reference text, p_signed_on date, p_file bigint) returns void
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
begin
  perform auth.require_permission('network.edit');
  if (select level from core.accounts where id = p_account) < 2 then perform core.fail('identity_required'); end if;
  insert into core.account_agreements(account_id, reference, signed_on, file_id, recorded_by) values (p_account, p_reference, p_signed_on, p_file, auth.actor_text());
  update core.accounts set level = 3 where id = p_account;
end $$;
create or replace function panel.decide_recovery(p_case bigint, p_document_matches boolean, p_answers_ok boolean, p_reject boolean, p_note text) returns void
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
begin
  perform auth.require_permission('accounts.recover');
  update auth.recovery_cases set document_matches = coalesce(p_document_matches, document_matches), answers_ok = coalesce(p_answers_ok, answers_ok), note = coalesce(p_note, note),
         status = case when p_reject then 'rejected' else status end, decided_at = case when p_reject then clock_timestamp() end where id = p_case and status = 'open';
  if not found then perform core.fail('document_not_found'); end if;
end $$;
-- مع وثيقة محفوظة: يكفي تطابقها. ودونها ثلاثة أدلة معاً
create or replace function auth.do_approve_recovery(p_case bigint) returns void
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare c auth.recovery_cases;
begin
  select * into c from auth.recovery_cases where id = p_case and status = 'open' for update;
  if c.id is null then perform core.fail('document_not_found'); end if;
  if c.document_matches is not true then perform core.fail('recovery_evidence_missing'); end if;
  if not c.has_document and not (c.phone_proved and c.answers_ok is true) then perform core.fail('recovery_evidence_missing'); end if;
  update auth.recovery_cases set status = 'approved', decided_at = clock_timestamp() where id = c.id;
  update auth.onboarding_requests set expires_at = greatest(expires_at, clock_timestamp() + interval '24 hours'), status = 'verified' where id = c.request_id;
  perform core.notify(c.account_id, 'security.recovery_approved', '{}', 'recovery_approved', c.id);
end $$;
create or replace function core.do_hide_value(p_account bigint, p_field text, p_op bigint) returns int
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare n int;
begin
  perform auth.require_owner();
  update core.personal_values set value = null, hidden_at = clock_timestamp(), hidden_by_decision = p_op where account_id = p_account and field = p_field and hidden_at is null;
  get diagnostics n = row_count;
  if p_field = 'name' then update core.accounts set name = 'بيان مخفي', name_verified = false where id = p_account; end if;
  if p_field = 'phone' then update core.accounts set phone = null, phone_verified = false where id = p_account; end if;
  update core.personal_values set value = null, hidden_at = clock_timestamp(), hidden_by_decision = p_op where account_id = p_account and field = p_field and hidden_at is null;
  return n;
end $$;
create or replace function panel.answer_closure(p_account bigint, p_note text) returns void
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
begin
  perform auth.require_permission('accounts.status');
  update core.closure_requests set status = 'rejected', note = p_note, closed_at = clock_timestamp() where account_id = p_account and status = 'open';
  perform core.notify(p_account, 'account.closure_rejected', jsonb_build_object('reason', p_note), 'closure', (select max(id) from core.closure_requests where account_id = p_account));
end $$;

------------------------------------------------------------------ الشروط والنصوص والأخبار والأسماء المرفوضة والملفات والإصدارات
create or replace function panel.draft_terms(p_kind text, p_body text, p_material boolean) returns bigint
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare v bigint;
begin
  perform auth.require_owner();
  insert into core.terms_versions(kind, version, body, is_material) values (p_kind, (select coalesce(max(version), 0) + 1 from core.terms_versions where kind = p_kind), p_body, p_material) returning id into v;
  return v;
end $$;
create or replace function panel.save_news(p_id bigint, p_title text, p_body text, p_region bigint, p_kinds text[], p_starts timestamptz, p_ends timestamptz, p_active boolean) returns bigint
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare v bigint;
begin
  perform auth.require_permission('notifications.edit');
  -- إعلان يصل إلى الجميع عملية حساسة (ق81)
  if p_active and p_region is null and cardinality(coalesce(p_kinds,'{}')) = 0 then perform core.fail('confirmation_required'); end if;
  return core.do_save_news(p_id, p_title, p_body, p_region, p_kinds, p_starts, p_ends, p_active);
end $$;
create or replace function core.do_save_news(p_id bigint, p_title text, p_body text, p_region bigint, p_kinds text[], p_starts timestamptz, p_ends timestamptz, p_active boolean) returns bigint
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare v bigint;
begin
  if p_id is null then insert into core.news(title, body, region_id, kinds, starts_at, ends_at, is_active) values (p_title, p_body, p_region, coalesce(p_kinds,'{}'), coalesce(p_starts, now()), p_ends, p_active) returning id into v;
  else update core.news set title = p_title, body = p_body, region_id = p_region, kinds = coalesce(p_kinds,'{}'), starts_at = coalesce(p_starts, starts_at), ends_at = p_ends, is_active = p_active where id = p_id returning id into v; end if;
  return v;
end $$;
create or replace function panel.hide_news(p_id bigint) returns void
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
begin perform auth.require_permission('notifications.edit'); update core.news set is_active = false where id = p_id; end $$;
create or replace function panel.save_reserved_name(p_pattern text, p_remove boolean) returns void
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
begin
  perform auth.require_owner();
  if p_remove then delete from core.reserved_names where pattern = p_pattern; else insert into core.reserved_names(pattern) values (p_pattern) on conflict do nothing; end if;
end $$;
create or replace function core.store_file(p_purpose text, p_mime text, p_content bytea, p_encrypted boolean, p_name text, p_account bigint) returns bigint
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare a auth.actor := auth.require_actor(); v bigint;
begin
  insert into core.files(purpose, mime, content, sha256, size_bytes, is_encrypted, original_name, uploaded_kind, uploaded_by, account_id)
  values (p_purpose, p_mime, p_content, sha256(p_content), length(p_content), p_encrypted, left(p_name, 120), a.kind, a.id, p_account) returning id into v;
  return v;
end $$;
create or replace function panel.store_file(p_purpose text, p_mime text, p_content bytea, p_encrypted boolean, p_name text) returns bigint
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
begin
  if (auth.require_actor()).kind not in ('staff','owner') then perform core.fail('permission_denied'); end if;
  return core.store_file(p_purpose, p_mime, p_content, p_encrypted, p_name, null);
end $$;
create or replace function panel.file(p_id bigint, p_reason text default null) returns jsonb
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare f core.files;
begin
  select * into f from core.files where id = p_id;
  if f.id is null then perform core.fail('file_not_found'); end if;
  perform auth.require_permission(case f.purpose when 'product' then 'catalog.view' when 'brand' then 'home.view' when 'proof' then 'pending.view' when 'dispute' then 'disputes.view' when 'identity' then 'accounts.identity'
     when 'statement' then 'funding.view' when 'invoice' then 'reports.finance' when 'guarantee' then 'guarantee.view' when 'agreement' then 'network.view' else 'locks.view' end);
  if f.purpose = 'identity' then perform audit.access('identity_image', f.account_id, 'file:' || f.id, 1, p_reason); end if;
  return jsonb_build_object('mime', f.mime, 'name', f.original_name, 'encrypted', f.is_encrypted, 'content', encode(f.content, 'base64'));
end $$;
create or replace function worker.propose_release(p_version text, p_commit text, p_images jsonb, p_app text, p_summary text, p_ok boolean, p_scanned timestamptz) returns bigint
  language sql volatile security definer set search_path = pg_catalog, pg_temp as $$
  insert into core.releases(version, commit_sha, images, app_sha256, scan_summary, scan_ok, scanned_at) values (p_version, p_commit, p_images, p_app, p_summary, p_ok, p_scanned) returning id $$;
create or replace function core.do_approve_release(p_id bigint) returns void
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare r core.releases;
begin
  perform auth.require_owner();
  select * into r from core.releases where id = p_id for update;
  if not r.scan_ok then perform core.fail('release_scan_failed'); end if;
  if r.scanned_at < clock_timestamp() - interval '24 hours' then perform core.fail('release_scan_old'); end if;
  update core.releases set approved_at = clock_timestamp() where id = p_id;
end $$;

------------------------------------------------------------------ تنبيهات اللوحة
create or replace function panel.resolve_alert(p_id bigint) returns void
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare a auth.actor := auth.require_actor(); x core.alerts;
begin
  select * into x from core.alerts where id = p_id;
  if not core.alert_visible(x.audience) then perform core.fail('permission_denied'); end if;
  update core.alerts set resolved_at = clock_timestamp(), resolved_by = auth.actor_label(a) where id = p_id and resolved_at is null;
end $$;
create or replace function core.alert_visible(p_audience text) returns boolean
  language sql stable security definer set search_path = pg_catalog, pg_temp as $$
  select case p_audience when 'owner' then (auth.current_actor()).kind in ('owner','dba') when 'finance' then auth.can('funding.view') when 'operations' then auth.can('orders.view') else auth.can('disputes.view') end $$;
create or replace function core.take_alerts_for_email() returns setof core.alerts
  language sql volatile security definer set search_path = pg_catalog, pg_temp as $$
  update core.alerts set emailed_at = clock_timestamp() where emailed_at is null and (severity = 'critical' or (audience = 'owner' and severity = 'warning') or code = 'sensitive_done') returning * $$;
create or replace function core.day_digests(p_day date) returns jsonb
  language sql volatile security definer set search_path = pg_catalog, pg_temp as $$
  select jsonb_build_object('ledger', encode(ledger.day_digest(p_day), 'hex'), 'audit', encode(audit.day_digest(p_day), 'hex'),
    'entries', (select count(*) from ledger.ledger_entries where day = p_day), 'audit_rows', (select count(*) from audit.audit_log where day = p_day)) $$;
