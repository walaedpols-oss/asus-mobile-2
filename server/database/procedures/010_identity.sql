-- الهوية: تُستنتج من حساب الاتصال session_user ثم من رمز الجلسة، ولا يُقبل أي رقم يرسله البرنامج.
-- كل دالة هوية تفحص session_user بنفسها ولا تثق بمن استدعاها.

-- بصمة الرمز مع اسم نطاقه: لا يصلح رمز نطاق في نطاق آخر
create or replace function auth.token_hash(p_domain text, p_token text) returns bytea
  language sql immutable set search_path = pg_catalog, pg_temp as $$
  select sha256(convert_to('asas-session-v1:' || p_domain || ':' || p_token, 'UTF8')) $$;

create or replace function auth.request_token() returns text
  language sql stable set search_path = pg_catalog, pg_temp as $$
  select nullif(current_setting('asas.session_token', true), '') $$;

create or replace function auth.trace_id() returns text
  language sql stable set search_path = pg_catalog, pg_temp as $$
  select left(nullif(current_setting('asas.trace_id', true), ''), 64) $$;

create or replace function auth.change_reason() returns text
  language sql stable set search_path = pg_catalog, pg_temp as $$
  select left(nullif(current_setting('asas.reason', true), ''), 1000) $$;

create or replace function auth.current_customer() returns auth.actor
  language plpgsql stable security definer set search_path = pg_catalog, pg_temp as $$
declare t text := auth.request_token(); r auth.actor;
begin
  if session_user <> 'asas_api' then perform core.fail('identity_wrong_connection', session_user); end if;
  if t is null then return null; end if;
  select 'customer', s.account_id, s.id, s.device_id into r
    from auth.app_sessions s
    join auth.devices d on d.id = s.device_id and d.status = 'active'
    join core.accounts a on a.id = s.account_id and a.status <> 'closed'
   where s.token_hash = auth.token_hash('app', t)
     and s.ended_at is null
     and s.last_used_at > clock_timestamp() - core.setting_interval('session.app_idle');
  return case when r.id is null then null else r end;
end $$;

create or replace function auth.current_staff() returns auth.actor
  language plpgsql stable security definer set search_path = pg_catalog, pg_temp as $$
declare t text := auth.request_token(); r auth.actor; v_stage text;
begin
  if session_user not in ('asas_panel','asas_confirm') then perform core.fail('identity_wrong_connection', session_user); end if;
  if t is null then return null; end if;
  v_stage := case session_user when 'asas_panel' then 'panel' else 'confirm' end;
  select 'staff', s.staff_id, s.id, null into r
    from auth.staff_sessions s
    join auth.staff m on m.id = s.staff_id and m.status = 'active'
   where s.token_hash = auth.token_hash('staff-' || v_stage, t)
     and s.stage = v_stage and s.ended_at is null and s.passkey_ok
     and s.last_used_at > clock_timestamp() - core.setting_interval('session.panel_idle')
     and s.created_at  > clock_timestamp() - interval '12 hours';
  return case when r.id is null then null else r end;
end $$;

-- الهوية الحالية: نوع ورقم معاً. والمهام والترقيات «نظام» تُعرف من حساب الاتصال نفسه
create or replace function auth.current_actor() returns auth.actor
  language plpgsql stable security definer set search_path = pg_catalog, pg_temp as $$
declare r auth.actor;
begin
  case session_user
    when 'asas_api'                                then r := auth.current_customer();
    when 'asas_panel', 'asas_confirm'              then r := auth.current_staff();
    when 'asas_owner_panel', 'asas_owner_confirm'  then r := owner.current_owner();
    when 'asas_worker'                             then r := row('worker', null, null, null)::auth.actor;
    when 'asas_migrator'                           then r := row('migrator', null, null, null)::auth.actor;
    else r := row('dba', null, null, null)::auth.actor;
  end case;
  return r;
end $$;

create or replace function auth.require_actor() returns auth.actor
  language plpgsql stable security definer set search_path = pg_catalog, pg_temp as $$
declare r auth.actor := auth.current_actor();
begin
  if r.kind is null then perform core.fail('not_authenticated'); end if;
  return r;
end $$;

-- صاحب العمل لسجل التدقيق وحده: صاحب الجلسة، أو من تحقق رمزه في هذه المعاملة قبل أن تكون له جلسة
create or replace function auth.act_as(p_kind text, p_id bigint) returns void
  language sql volatile security definer set search_path = pg_catalog, pg_temp as $$
  insert into auth.acting(txid, kind, id) values (txid_current(), p_kind, p_id) on conflict (txid) do update set kind = excluded.kind, id = excluded.id $$;
create or replace function auth.audit_actor() returns auth.actor
  language plpgsql stable security definer set search_path = pg_catalog, pg_temp as $$
declare r auth.actor := auth.current_actor();
begin
  if r.kind is null then select kind, id, null::bigint, null::bigint into r from auth.acting where txid = txid_current_if_assigned(); end if;
  return r;
end $$;
create or replace function auth.actor_label(p auth.actor) returns text
  language sql immutable set search_path = pg_catalog, pg_temp as $$
  select coalesce((p).kind || coalesce(':' || (p).id, ''), 'anonymous') $$;

create or replace function auth.actor_text() returns text
  language sql stable security definer set search_path = pg_catalog, pg_temp as $$ select auth.actor_label(auth.audit_actor()) $$;

-- صلاحية الموظف تُفحص هنا في كل إجراء، لا في الشاشة وحدها. وللمالك كل شيء
create or replace function auth.staff_has(p_staff bigint, p_permission text) returns boolean
  language sql stable security definer set search_path = pg_catalog, pg_temp as $$
  select exists (select 1 from auth.staff s where s.id = p_staff and s.status = 'active')
     and not coalesce((select owner_only from auth.permissions where code = p_permission), true)
     and coalesce(
       (select allowed from auth.staff_permissions where staff_id = p_staff and permission = p_permission),
       exists (select 1 from auth.staff s join auth.role_permissions r on r.role_id = s.role_id where s.id = p_staff and r.permission = p_permission)) $$;

create or replace function auth.can(p_permission text) returns boolean
  language plpgsql stable security definer set search_path = pg_catalog, pg_temp as $$
declare a auth.actor := auth.current_actor();
begin
  return case a.kind
    when 'owner' then true
    when 'staff' then auth.staff_has(a.id, p_permission)
    when 'dba' then true when 'migrator' then true
    else false end;
end $$;

create or replace function auth.require_permission(p_permission text) returns auth.actor
  language plpgsql stable security definer set search_path = pg_catalog, pg_temp as $$
declare a auth.actor := auth.require_actor();
begin
  if not auth.can(p_permission) then perform core.fail('permission_denied', p_permission); end if;
  return a;
end $$;

create or replace function auth.require_owner() returns auth.actor
  language plpgsql stable security definer set search_path = pg_catalog, pg_temp as $$
declare a auth.actor := auth.require_actor();
begin
  if a.kind <> 'owner' then perform core.fail('owner_only'); end if;
  return a;
end $$;

-- لا يعتمد موظف عملية على حساب يخصه (ق39)
create or replace function auth.assert_not_own_account(p_account bigint) returns void
  language plpgsql stable security definer set search_path = pg_catalog, pg_temp as $$
declare a auth.actor := auth.current_actor();
begin
  if a.kind = 'staff' and p_account is not null and exists (
      select 1 from auth.staff s where s.id = a.id and s.linked_account_id is not null
         and (s.linked_account_id = p_account or core.in_network(s.linked_account_id, p_account))) then
    perform core.fail('own_account_operation');
  end if;
end $$;

-- صلاحية تعديل جداول الإعداد بمشغّل: لا يكفي أن يملك حساب الاتصال حق الكتابة
create or replace function auth.guard_config() returns trigger
  language plpgsql security definer set search_path = pg_catalog, pg_temp as $$
declare a auth.actor := auth.current_actor();
begin
  if a.kind in ('dba','migrator','worker') then return case when tg_op = 'DELETE' then old else new end; end if;
  perform auth.require_permission(tg_argv[case tg_op when 'INSERT' then 0 when 'UPDATE' then 1 else 2 end]);
  return case when tg_op = 'DELETE' then old else new end;
end $$;

------------------------------------------------------------------ حدود الطلبات: نافذة متحركة من عشر شرائح. يُعيد ثواني الانتظار، أو صفراً
create or replace function auth.hit(p_bucket text, p_limit bigint, p_window int) returns integer
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare w int := greatest(p_window / 10, 1); s bigint := floor(extract(epoch from clock_timestamp()) / w); n bigint; f bigint;
begin
  perform pg_advisory_xact_lock(hashtextextended('rate:' || p_bucket, 0));
  select coalesce(sum(hits), 0), min(slot) into n, f from auth.rate_buckets where bucket = p_bucket and slot > s - 10;
  if n >= p_limit then
    return greatest(1, ((f + 10) * w - floor(extract(epoch from clock_timestamp())))::int);
  end if;
  insert into auth.rate_buckets(bucket, slot, hits, expires_at) values (p_bucket, s, 1, clock_timestamp() + make_interval(secs => p_window * 2))
    on conflict (bucket, slot) do update set hits = auth.rate_buckets.hits + 1;
  return 0;
end $$;
