-- دخول العميل والوكيل: التسجيل من جوال صاحبه، والأجهزة، والرمز السري، والاستعادة.
-- ما يجب أن يبقى عدّه بعد الرفض (محاولة خاطئة مثلاً) يُعاد نتيجةً لا خطأً، حتى لا يتراجع العدّ مع المعاملة.

create or replace function auth.key_hash(p_public_key text) returns bytea
  language sql immutable set search_path = pg_catalog, pg_temp as $$ select sha256(convert_to(p_public_key, 'UTF8')) $$;

create or replace function auth.request_by_token(p_token text) returns auth.onboarding_requests
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare r auth.onboarding_requests;
begin
  select * into r from auth.onboarding_requests where token_hash = auth.token_hash('request', p_token) for update;
  if r.id is null or r.status in ('expired','cancelled') or r.expires_at <= clock_timestamp() then perform core.fail('request_expired'); end if;
  perform auth.act_as('request', r.id);
  return r;
end $$;

create or replace function api.ping() returns jsonb
  language sql volatile security definer set search_path = pg_catalog, pg_temp as $$
  select jsonb_build_object('environment', environment, 'maintenance', maintenance, 'maintenance_text', maintenance_text,
    'money_open', core.general_lock_state() = 'open', 'ever_opened', ever_opened, 'min_app_version', core.setting_int('app.min_version'),
    'update_url', core.setting_text('app.update_url'), 'support_phones', core.setting_text('support.phones'), 'server_time', clock_timestamp())
  from core.platform_state where id = 1 $$;

create or replace function api.hit(p_bucket text, p_limit bigint, p_window int) returns integer
  language sql volatile security definer set search_path = pg_catalog, pg_temp as $$ select auth.hit('api:' || p_bucket, p_limit, p_window) $$;

create or replace function api.registration_form() returns jsonb
  language sql stable security definer set search_path = pg_catalog, pg_temp as $$
  select jsonb_build_object(
    'districts', (select coalesce(jsonb_agg(jsonb_build_object('id', d.id, 'name', d.name, 'governorate', g.name, 'region_id', core.region_of_district(d.id)) order by g.sort, g.name, d.name), '[]')
                    from core.districts d join core.governorates g on g.id = d.governorate_id join core.regions r on r.id = core.region_of_district(d.id) where d.is_active and r.is_active),
    'terms', (select coalesce(jsonb_agg(jsonb_build_object('id', id, 'kind', kind, 'version', version, 'body', body)), '[]')
                from (select distinct on (kind) * from core.terms_versions where published_at is not null and published_at <= now() order by kind, version desc) t),
    'sms_available', core.setting_bool('sms.enabled'), 'self_registration', core.setting_bool('module.self_registration')) $$;

-- جهاز عليه حساب بائع أو موظف لا يُفعَّل عليه حساب عميل. ومن أراد ذلك لنفسه فبطلب من الدعم وبهويته
create or replace function auth.assert_device_allowed(p_kind text, p_account bigint, p_fingerprint text, p_key text) returns void
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare n int;
begin
  if p_kind = 'customer' and exists (
      select 1 from auth.devices d join core.accounts a on a.id = d.account_id join core.account_kinds k on k.code = a.kind
       where d.status = 'active' and (d.fingerprint = p_fingerprint or d.key_hash = auth.key_hash(p_key)) and k.is_seller)
     and not exists (select 1 from core.account_abilities where account_id = p_account and ability = 'SHARED_DEVICE' and allowed) then
    perform core.fail('device_has_seller');
  end if;
  if p_account is not null then
    select count(*) into n from auth.devices where account_id = p_account and status = 'active';
    if n >= (select coalesce(core.setting_int('device.max_' || case when k.is_seller then 'seller' else 'customer' end), k.max_devices)
               from core.account_kinds k where k.code = p_kind) then
      perform core.fail('device_limit_reached');
    end if;
  end if;
end $$;

create or replace function api.start_request(p_purpose text, p_token text, p_phone text, p_name text, p_district bigint, p_invite text,
                                             p_public_key text, p_device_name text, p_fingerprint text, p_app_version int) returns jsonb
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare v_id bigint; v_region bigint; v_account core.accounts; v_wait int;
begin
  if p_purpose not in ('customer','activation','device','recovery') then perform core.fail('request_invalid'); end if;
  if p_purpose <> 'device' and coalesce(p_phone, '') !~ '^7[0-9]{8}$' then perform core.fail('phone_invalid'); end if;
  if length(coalesce(p_public_key,'')) < 80 or length(coalesce(p_fingerprint,'')) < 16 or length(btrim(coalesce(p_device_name,''))) = 0 then perform core.fail('device_invalid'); end if;
  if p_app_version < core.setting_int('app.min_version') then perform core.fail('app_outdated'); end if;
  v_wait := auth.hit('onboard:' || p_fingerprint, 20, 86400);
  if v_wait > 0 then return jsonb_build_object('ok', false, 'code', 'rate_limited', 'retry_after', v_wait); end if;

  if p_purpose = 'customer' then
    if not core.setting_bool('module.self_registration') then perform core.fail('registration_stopped'); end if;
    if length(btrim(coalesce(p_name,''))) not between 3 and 80 then perform core.fail('name_invalid'); end if;
    if core.name_is_reserved(p_name) then perform core.fail('name_reserved'); end if;
    v_region := core.region_of_district(p_district);
    if v_region is null or not exists (select 1 from core.regions r join core.districts d on d.id = p_district where r.id = v_region and r.is_active and d.is_active) then perform core.fail('district_unavailable'); end if;
    if p_invite is not null and not exists (select 1 from core.invites i join core.accounts a on a.id = i.account_id where i.code = upper(p_invite) and i.expires_at > now() and a.region_id = v_region and a.status = 'active') then
      perform core.fail('invite_invalid');
    end if;
    perform auth.assert_device_allowed('customer', null, p_fingerprint, p_public_key);
    if (select count(*) from auth.onboarding_requests where fingerprint = p_fingerprint and purpose = 'customer' and status = 'completed' and created_at > now() - interval '24 hours') >= 3 then
      perform core.fail('device_accounts_today');
    end if;
  elsif p_purpose = 'activation' then
    select * into v_account from core.accounts where phone = p_phone and activated_at is null and kind <> 'customer' and status <> 'closed' order by id desc limit 1;
    if v_account.id is null then perform core.fail('activation_not_found'); end if;
  end if;

  insert into auth.onboarding_requests(purpose, token_hash, account_id, phone, name, district_id, invite_code, public_key, device_name, fingerprint, app_version)
  values (p_purpose, auth.token_hash('request', p_token), v_account.id, p_phone, btrim(p_name), p_district, upper(p_invite), p_public_key, btrim(p_device_name), p_fingerprint, p_app_version)
  returning id into v_id;
  return jsonb_build_object('ok', true, 'request_id', v_id);
end $$;

-- تُحسب البصمة في الخادم بمفتاح خارج القاعدة. والنص نفسه مختوم لخادم المهام وحده
create or replace function auth.issue_otp(p_purpose text, p_subject bigint, p_phone text, p_digest bytea, p_sealed_sms bytea, p_sms_purpose text, p_template text) returns jsonb
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare w int; v_used bigint; v_budget bigint;
begin
  w := auth.hit('otp-h:' || p_phone, 3, 3600);
  if w = 0 then w := auth.hit('otp-d:' || p_phone, 5, 86400); end if;
  if w > 0 then return jsonb_build_object('ok', false, 'code', 'rate_limited', 'retry_after', w); end if;
  if not core.setting_bool('sms.enabled') then return jsonb_build_object('ok', false, 'code', 'sms_unavailable'); end if;
  -- الميزانية اليومية: عند بلوغها تتوقف رسائل الحسابات الجديدة وحدها
  select count(*) into v_used from core.sms_messages where created_at >= (core.business_day()::timestamp at time zone 'Asia/Aden') and status <> 'blocked';
  v_budget := core.setting_int('sms.daily_budget');
  if v_used >= coalesce(v_budget, 500) * 8 / 10 then
    perform core.alert('warning', 'sms_budget', 'رسائل اليوم بلغت 80% من ميزانيتها', jsonb_build_object('used', v_used, 'budget', v_budget), 'owner', 'sms_budget:' || core.business_day());
  end if;
  if v_budget is not null and v_used >= v_budget and p_sms_purpose = 'register' then
    return jsonb_build_object('ok', false, 'code', 'sms_budget_reached');
  end if;
  update auth.otp_codes set used_at = clock_timestamp() where purpose = p_purpose and subject_id = p_subject and used_at is null;
  insert into auth.otp_codes(purpose, subject_id, target, digest, expires_at) values (p_purpose, p_subject, p_phone, p_digest, clock_timestamp() + interval '10 minutes');
  insert into core.sms_messages(purpose, phone, template, sealed_body, document_type, document_id) values (p_sms_purpose, p_phone, p_template, p_sealed_sms, 'otp', p_subject);
  perform jobs.push('message.sms', currval(pg_get_serial_sequence('core.sms_messages','id')));
  return jsonb_build_object('ok', true, 'expires_in', 600);
end $$;

-- خمس محاولات، وعشر دقائق، ومرة واحدة
create or replace function auth.check_otp(p_purpose text, p_subject bigint, p_digest bytea) returns jsonb
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare o auth.otp_codes;
begin
  select * into o from auth.otp_codes where purpose = p_purpose and subject_id = p_subject order by id desc limit 1 for update;
  if o.id is null or o.used_at is not null or o.expires_at <= clock_timestamp() then return jsonb_build_object('ok', false, 'code', 'code_expired'); end if;
  if o.attempts >= 5 then return jsonb_build_object('ok', false, 'code', 'code_locked'); end if;
  if o.digest <> p_digest then
    update auth.otp_codes set attempts = attempts + 1 where id = o.id;
    return jsonb_build_object('ok', false, 'code', case when o.attempts + 1 >= 5 then 'code_locked' else 'code_wrong' end, 'remaining', greatest(0, 4 - o.attempts));
  end if;
  update auth.otp_codes set used_at = clock_timestamp() where id = o.id;
  return jsonb_build_object('ok', true);
end $$;

create or replace function api.request_send_code(p_token text, p_digest bytea, p_sealed_sms bytea) returns jsonb
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare r auth.onboarding_requests := auth.request_by_token(p_token); v jsonb;
begin
  if r.purpose = 'device' then perform core.fail('request_invalid'); end if;
  -- الاستعادة: لا يُقال إن كان للرقم حساب أم لا، ولا تُرسل رسالة إلى رقم بلا حساب
  if r.purpose = 'recovery' and not exists (select 1 from core.accounts where phone = r.phone and phone_verified and status <> 'closed') then
    return jsonb_build_object('ok', true, 'expires_in', 600);
  end if;
  return auth.issue_otp('register', r.id, r.phone, p_digest, p_sealed_sms, case when r.purpose = 'recovery' then 'recover' else 'register' end, 'sms.code');
end $$;

create or replace function api.request_verify_code(p_token text, p_digest bytea) returns jsonb
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare r auth.onboarding_requests := auth.request_by_token(p_token); v jsonb;
begin
  if r.status <> 'open' then return jsonb_build_object('ok', r.status = 'verified'); end if;
  v := auth.check_otp('register', r.id, p_digest);
  if (v->>'ok')::boolean then update auth.onboarding_requests set phone_verified = true, status = 'verified' where id = r.id; end if;
  return v;
end $$;

-- رمز الطلب: ثمانية أرقام تظهر على جوال العميل، ويدخلها الوكيل أو الإدارة، أو جهاز آخر لصاحب الحساب نفسه
create or replace function api.request_show_code(p_token text, p_digest bytea) returns jsonb
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare r auth.onboarding_requests := auth.request_by_token(p_token); w int;
begin
  w := auth.hit('reqcode:' || r.fingerprint, 10, 3600);
  if w > 0 then return jsonb_build_object('ok', false, 'code', 'rate_limited', 'retry_after', w); end if;
  if r.purpose = 'recovery' then perform core.fail('request_invalid'); end if;
  if exists (select 1 from auth.otp_codes where purpose = 'request_code' and digest = p_digest and used_at is null and expires_at > clock_timestamp()) then
    return jsonb_build_object('ok', false, 'code', 'try_again');
  end if;
  update auth.otp_codes set used_at = clock_timestamp() where purpose = 'request_code' and subject_id = r.id and used_at is null;
  insert into auth.otp_codes(purpose, subject_id, target, digest, expires_at) values ('request_code', r.id, r.fingerprint, p_digest, clock_timestamp() + interval '10 minutes');
  return jsonb_build_object('ok', true, 'expires_in', 600);
end $$;

create or replace function auth.request_by_code(p_digest bytea) returns auth.onboarding_requests
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare r auth.onboarding_requests; o auth.otp_codes;
begin
  select * into o from auth.otp_codes where purpose = 'request_code' and digest = p_digest and used_at is null and expires_at > clock_timestamp() for update;
  if o.id is null then return null; end if;
  select * into r from auth.onboarding_requests where id = o.subject_id and status = 'open' and expires_at > clock_timestamp() for update;
  if r.id is not null then update auth.otp_codes set used_at = clock_timestamp() where id = o.id; end if;
  return r;
end $$;

create or replace function api.request_status(p_token text) returns jsonb
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare r auth.onboarding_requests := auth.request_by_token(p_token);
begin
  return jsonb_build_object('status', r.status, 'purpose', r.purpose, 'phone_verified', r.phone_verified, 'approved', r.approved_by is not null);
end $$;

create or replace function auth.open_device(p_account core.accounts, r auth.onboarding_requests, p_session_token text, p_low_limit boolean) returns bigint
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare v_device bigint;
begin
  insert into auth.devices(account_id, name, public_key, key_hash, fingerprint, app_version, low_limit_until)
  values (p_account.id, r.device_name, r.public_key, auth.key_hash(r.public_key), r.fingerprint, r.app_version,
          case when p_low_limit then clock_timestamp() + core.setting_interval('device.low_limit_for') end) returning id into v_device;
  insert into auth.app_sessions(account_id, device_id, token_hash) values (p_account.id, v_device, auth.token_hash('app', p_session_token));
  update auth.onboarding_requests set status = 'completed', device_id = v_device, account_id = p_account.id where id = r.id;
  -- أكثر من ثلاثة حسابات عملاء على جهاز واحد يفتح مراجعة
  if (select count(distinct d.account_id) from auth.devices d join core.accounts a on a.id = d.account_id where d.fingerprint = r.fingerprint and d.status = 'active' and a.kind = 'customer') > 3 then
    perform core.alert('warning', 'device_many_accounts', 'أكثر من ثلاثة حسابات عملاء على جهاز واحد', jsonb_build_object('account_no', p_account.account_no, 'device_id', v_device), 'operations', 'device_many:' || r.fingerprint);
  end if;
  return v_device;
end $$;

create or replace function auth.set_pin(p_account bigint, p_salt bytea, p_digest bytea, p_version smallint) returns void
  language sql volatile security definer set search_path = pg_catalog, pg_temp as $$
  insert into auth.pins(account_id, salt, digest, pepper_version) values (p_account, p_salt, p_digest, p_version)
  on conflict (account_id) do update set salt = excluded.salt, digest = excluded.digest, pepper_version = excluded.pepper_version, failed_count = 0, locked_until = null, hard_locked = false, changed_at = now() $$;

create or replace function auth.record_consents(p_account bigint, p_terms bigint[], p_device bigint) returns void
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
begin
  insert into core.consents(account_id, terms_id, device_id)
  select p_account, t.id, p_device from core.terms_versions t where t.id = any (p_terms) and t.published_at is not null on conflict do nothing;
end $$;

-- إتمام التسجيل أو التفعيل من جوال صاحبه نفسه. الخادم تحقق قبلها من توقيع مفتاح الجهاز
create or replace function api.request_complete(p_token text, p_session_token text, p_pin_salt bytea, p_pin_digest bytea, p_pepper_version smallint, p_terms bigint[]) returns jsonb
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare r auth.onboarding_requests := auth.request_by_token(p_token); a core.accounts; v_device bigint; v_region core.regions; v_ref bigint; v_old core.accounts;
begin
  if r.status <> 'verified' then perform core.fail('request_not_verified'); end if;
  if r.purpose not in ('customer','activation') then perform core.fail('request_invalid'); end if;
  if length(p_pin_salt) <> 16 or length(p_pin_digest) <> 32 then perform core.fail('pin_invalid'); end if;
  perform pg_advisory_xact_lock(hashtextextended('phone:' || r.phone, 0));

  if r.purpose = 'customer' then
    select * into v_region from core.regions where id = core.region_of_district(r.district_id);
    perform auth.assert_device_allowed('customer', null, r.fingerprint, r.public_key);
    if r.phone_verified then
      select * into v_old from core.accounts where region_id = v_region.id and phone = r.phone and phone_verified and status in ('active','restricted') for update;
      if v_old.id is not null then
        -- رقم انتقل إلى شخص آخر (ق71): قبل اعتماده يُرفض. وبعده يُوقف القديم للمراجعة، ويبقى رصيده لصاحبه
        if not core.decision_enabled('Q71') then perform core.fail('phone_in_use'); end if;
        perform core.set_account_status(v_old.id, 'suspended', 'انتقل رقم الجوال إلى شخص آخر');
        update core.accounts set phone = null, phone_verified = false where id = v_old.id;
      end if;
      -- من فعّل حساباً بهذا الرقم دون رسالة يفقده لصاحبه الحقيقي، ويبقى له رصيده ورقم حسابه
      update core.accounts set phone = null where region_id = v_region.id and phone = r.phone and not phone_verified and activated_at is not null;
    end if;
    select account_id into v_ref from core.invites where code = r.invite_code;
    v_ref := coalesce(v_ref, case when r.approver_account_id is not null then r.approver_account_id end);
    insert into core.accounts(account_no, kind, region_id, district_id, currency, referrer_id, name, phone, phone_verified, activated_at, created_by)
    values (core.next_account_no(), 'customer', v_region.id, r.district_id, v_region.currency, v_ref, r.name, r.phone, r.phone_verified, clock_timestamp(), coalesce(r.approved_by, 'self'))
    returning * into a;
  else
    select * into a from core.accounts where id = r.account_id for update;
    if a.activated_at is not null then perform core.fail('already_activated'); end if;
    if r.phone_verified and exists (select 1 from core.accounts where region_id = a.region_id and phone = r.phone and phone_verified and status in ('active','restricted') and id <> a.id) then
      perform core.fail('phone_in_use');
    end if;
    update core.accounts set activated_at = clock_timestamp(), phone_verified = r.phone_verified where id = a.id returning * into a;
  end if;
  v_device := auth.open_device(a, r, p_session_token, false);
  perform auth.set_pin(a.id, p_pin_salt, p_pin_digest, p_pepper_version);
  perform auth.record_consents(a.id, p_terms, v_device);
  if not core.has_consented(a.id) then perform core.fail('terms_not_accepted'); end if;
  insert into core.account_status_events(account_id, old_status, new_status, reason, actor) values (a.id, null, 'active', 'تفعيل الحساب', 'customer:' || a.id);
  insert into auth.login_attempts(actor_kind, subject, ok, reason, device) values ('customer', a.account_no, true, 'activated', r.device_name);
  perform core.notify(a.id, 'account.welcome', jsonb_build_object('account_no', a.account_no), 'account', a.id);
  return jsonb_build_object('ok', true, 'account', core.account_card(a.id), 'device_id', v_device);
end $$;

-- الجهاز الإضافي يستلم جلسته بعد موافقة جهاز يعمل
create or replace function api.request_claim_device(p_token text, p_session_token text) returns jsonb
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare r auth.onboarding_requests := auth.request_by_token(p_token); a core.accounts; v_device bigint;
begin
  if r.purpose <> 'device' or r.status <> 'verified' or r.account_id is null then perform core.fail('request_not_verified'); end if;
  select * into a from core.accounts where id = r.account_id for update;
  perform auth.assert_device_allowed(a.kind, a.id, r.fingerprint, r.public_key);
  v_device := auth.open_device(a, r, p_session_token, true);
  insert into auth.login_attempts(actor_kind, subject, ok, reason, device) values ('customer', a.account_no, true, 'device_added', r.device_name);
  perform core.notify(a.id, 'security.device_added', jsonb_build_object('device', r.device_name), 'device', v_device);
  return jsonb_build_object('ok', true, 'account', core.account_card(a.id), 'device_id', v_device);
end $$;

------------------------------------------------------------------ بعد الدخول
create or replace function api.me_id() returns bigint
  language plpgsql stable security definer set search_path = pg_catalog, pg_temp as $$
declare a auth.actor := auth.current_customer();
begin
  if a.id is null then perform core.fail('not_authenticated'); end if;
  return a.id;
end $$;

create or replace function api.touch(p_app_version int) returns jsonb
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare a auth.actor := auth.current_customer();
begin
  if a.id is null then return null; end if;
  update auth.app_sessions set last_used_at = clock_timestamp() where id = a.session_id and last_used_at < clock_timestamp() - interval '1 minute';
  update auth.devices set last_seen_at = clock_timestamp(), app_version = p_app_version where id = a.device_id and (last_seen_at < clock_timestamp() - interval '5 minutes' or app_version <> p_app_version);
  return jsonb_build_object('account_id', a.id, 'session_id', a.session_id, 'device_id', a.device_id,
    'public_key', (select public_key from auth.devices where id = a.device_id),
    'outdated', p_app_version < core.setting_int('app.min_version'),
    'is_seller', (select k.is_seller from core.accounts c join core.account_kinds k on k.code = c.kind where c.id = a.id));
end $$;

create or replace function api.pin_parameters() returns jsonb
  language sql stable security definer set search_path = pg_catalog, pg_temp as $$
  select jsonb_build_object('salt', encode(salt, 'hex'), 'version', pepper_version) from auth.pins where account_id = api.me_id() $$;

-- المقارنة والعدّ داخل القاعدة. خمس محاولات تجمّد 15 دقيقة، وعشر حتى الاستعادة (ق43)
create or replace function auth.compare_pin(p_account bigint, p_digest bytea) returns jsonb
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare p auth.pins; n int;
begin
  select * into p from auth.pins where account_id = p_account for update;
  if p.account_id is null then return jsonb_build_object('ok', false, 'code', 'pin_missing'); end if;
  if p.hard_locked then return jsonb_build_object('ok', false, 'code', 'pin_hard_locked'); end if;
  if p.locked_until > clock_timestamp() then return jsonb_build_object('ok', false, 'code', 'pin_locked', 'retry_after', ceil(extract(epoch from p.locked_until - clock_timestamp()))); end if;
  if p.digest = p_digest then
    if p.failed_count > 0 then update auth.pins set failed_count = 0, locked_until = null where account_id = p_account; end if;
    return jsonb_build_object('ok', true);
  end if;
  n := p.failed_count + 1;
  update auth.pins set failed_count = n, hard_locked = n >= 10, locked_until = case when n = 5 then clock_timestamp() + interval '15 minutes' end where account_id = p_account;
  insert into auth.login_attempts(actor_kind, subject, ok, reason) select 'customer', account_no, false, 'pin_wrong' from core.accounts where id = p_account;
  if n = 5 then
    perform core.restrict_account(p_account, 'MONEY', 'pin_wrong', interval '15 minutes');
    perform core.notify(p_account, 'security.pin_locked', '{}', 'pin_lock', extract(epoch from clock_timestamp())::bigint);
  elsif n >= 10 then
    perform core.restrict_account(p_account, 'MONEY', 'pin_hard_locked', interval '3650 days');
    perform core.notify(p_account, 'security.pin_hard_locked', '{}', 'pin_lock', extract(epoch from clock_timestamp())::bigint);
  end if;
  return jsonb_build_object('ok', false, 'code', case when n >= 10 then 'pin_hard_locked' when n = 5 then 'pin_locked' else 'pin_wrong' end,
                            'remaining', case when n < 5 then 5 - n else greatest(0, 10 - n) end);
end $$;

-- إثبات رمز سري لمستند واحد: يبقى دقيقة ويُستهلك مرة. ومعه توقيع الجهاز الذي تحقق منه الخادم
create or replace function api.verify_pin(p_digest bytea, p_purpose text, p_document bigint, p_doc_digest bytea, p_signature bytea) returns jsonb
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare a auth.actor := auth.current_customer(); v jsonb; v_id bigint;
begin
  if a.id is null then perform core.fail('not_authenticated'); end if;
  v := auth.compare_pin(a.id, p_digest);
  if (v->>'ok')::boolean then
    insert into auth.pin_proofs(account_id, session_id, purpose, document_id, digest, signature) values (a.id, a.session_id, p_purpose, p_document, p_doc_digest, p_signature) returning id into v_id;
  end if;
  return v;
end $$;

create or replace function auth.use_pin_proof(p_purpose text, p_document bigint, p_doc_digest bytea default null) returns void
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare a auth.actor := auth.current_customer(); p auth.pin_proofs;
begin
  select * into p from auth.pin_proofs where session_id = a.session_id and purpose = p_purpose and document_id is not distinct from p_document and used_at is null
   order by id desc limit 1 for update;
  if p.id is null or p.created_at < clock_timestamp() - interval '60 seconds' then perform core.fail('pin_required'); end if;
  if p_doc_digest is not null then
    if p.digest is distinct from p_doc_digest then perform core.fail('document_changed'); end if;
    if p.signature is null then perform core.fail('device_signature_required'); end if;
  end if;
  update auth.pin_proofs set used_at = clock_timestamp() where id = p.id;
end $$;

create or replace function auth.end_sessions(p_account bigint, p_reason text, p_except bigint default null) returns int
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare n int;
begin
  update auth.app_sessions set ended_at = clock_timestamp(), end_reason = p_reason where account_id = p_account and ended_at is null and id is distinct from p_except;
  get diagnostics n = row_count;
  return n;
end $$;

create or replace function api.change_pin(p_salt bytea, p_digest bytea, p_version smallint) returns jsonb
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare a auth.actor := auth.current_customer();
begin
  perform auth.use_pin_proof('change_pin', null);
  perform auth.set_pin(a.id, p_salt, p_digest, p_version);
  perform auth.end_sessions(a.id, 'pin_changed', a.session_id);
  perform core.notify(a.id, 'security.pin_changed', '{}', 'pin', extract(epoch from clock_timestamp())::bigint);
  return jsonb_build_object('ok', true);
end $$;

-- إضافة جهاز: من جهاز يعمل، بالرمز السري ورمز الطلب الظاهر على الجديد
create or replace function api.approve_device(p_code_digest bytea) returns jsonb
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare a auth.actor := auth.current_customer(); r auth.onboarding_requests; c core.accounts; w int;
begin
  if a.id is null then perform core.fail('not_authenticated'); end if;
  w := auth.hit('approve-code:' || a.id, 10, 3600);
  if w > 0 then return jsonb_build_object('ok', false, 'code', 'rate_limited', 'retry_after', w); end if;
  perform auth.use_pin_proof('add_device', null);
  r := auth.request_by_code(p_code_digest);
  if r.id is null or r.purpose <> 'device' then return jsonb_build_object('ok', false, 'code', 'code_wrong'); end if;
  select * into c from core.accounts where id = a.id;
  if core.is_restricted(a.id, array['LOGIN']) then perform core.fail('account_restricted'); end if;
  perform auth.assert_device_allowed(c.kind, c.id, r.fingerprint, r.public_key);
  update auth.onboarding_requests set status = 'verified', account_id = a.id, approved_by = 'customer:' || a.id where id = r.id;
  return jsonb_build_object('ok', true, 'device', r.device_name);
end $$;

-- قبل توفر مزوّد الرسائل: الوكيل يدخل رمز الطلب الظاهر على جوال العميل. ولا يرى رمز تفعيل ولا رمزاً سرياً (ق78)
create or replace function api.approve_customer(p_code_digest bytea) returns jsonb
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare a auth.actor := auth.current_customer(); r auth.onboarding_requests; c core.accounts; w int;
begin
  if a.id is null then perform core.fail('not_authenticated'); end if;
  w := auth.hit('approve-code:' || a.id, 20, 3600);
  if w > 0 then return jsonb_build_object('ok', false, 'code', 'rate_limited', 'retry_after', w); end if;
  c := core.assert_can_operate(a.id, 'INVITE', '{}');
  r := auth.request_by_code(p_code_digest);
  if r.id is null or r.purpose not in ('customer','activation') then return jsonb_build_object('ok', false, 'code', 'code_wrong'); end if;
  if exists (select 1 from auth.devices where account_id = a.id and (fingerprint = r.fingerprint or key_hash = auth.key_hash(r.public_key))) then perform core.fail('device_has_seller'); end if;
  if r.purpose = 'customer' and core.region_of_district(r.district_id) <> c.region_id then perform core.fail('region_mismatch'); end if;
  if r.purpose = 'activation' and not exists (select 1 from core.accounts where id = r.account_id and parent_id = a.id) then perform core.fail('not_in_network'); end if;
  update auth.onboarding_requests set status = 'verified', approved_by = 'customer:' || a.id, approver_account_id = a.id where id = r.id;
  return jsonb_build_object('ok', true, 'name', r.name);
end $$;

create or replace function auth.remove_device(p_device bigint, p_reason text) returns void
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
begin
  update auth.devices set status = 'removed', removed_at = clock_timestamp(), removed_reason = p_reason, push_token = null where id = p_device and status <> 'removed';
  update auth.app_sessions set ended_at = clock_timestamp(), end_reason = p_reason where device_id = p_device and ended_at is null;
end $$;

create or replace function api.logout() returns jsonb
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare a auth.actor := auth.current_customer();
begin
  if a.id is null then return jsonb_build_object('ok', true); end if;
  perform auth.remove_device(a.device_id, 'logout');
  return jsonb_build_object('ok', true);
end $$;

create or replace function api.remove_device(p_device bigint) returns jsonb
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare a auth.actor := auth.current_customer(); d auth.devices;
begin
  perform auth.use_pin_proof('remove_device', p_device);
  select * into d from auth.devices where id = p_device and account_id = a.id and status = 'active';
  if d.id is null then perform core.fail('device_not_found'); end if;
  perform auth.remove_device(d.id, 'removed_by_owner');
  perform core.notify(a.id, 'security.device_removed', jsonb_build_object('device', d.name), 'device', d.id);
  return jsonb_build_object('ok', true);
end $$;

create or replace function api.rename_device(p_device bigint, p_name text) returns jsonb
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
begin
  update auth.devices set name = btrim(p_name) where id = p_device and account_id = api.me_id() and status = 'active';
  if not found then perform core.fail('device_not_found'); end if;
  return jsonb_build_object('ok', true);
end $$;

create or replace function api.set_push_token(p_token text) returns void
  language sql volatile security definer set search_path = pg_catalog, pg_temp as $$
  update auth.devices set push_token = left(p_token, 400) where id = (select device_id from auth.current_customer()) $$;

create or replace function api.security_overview() returns jsonb
  language sql stable security definer set search_path = pg_catalog, pg_temp as $$
  select jsonb_build_object(
    'devices', (select coalesce(jsonb_agg(jsonb_build_object('id', d.id, 'name', d.name, 'created_at', d.created_at, 'last_seen_at', d.last_seen_at, 'current', d.id = (auth.current_customer()).device_id,
                 'low_limit_until', d.low_limit_until) order by d.id), '[]') from auth.devices d where d.account_id = api.me_id() and d.status = 'active'),
    'pin_changed_at', (select changed_at from auth.pins where account_id = api.me_id()),
    'recent', (select coalesce(jsonb_agg(x order by x.at desc), '[]') from (select l.at, l.ok, l.reason, l.device from auth.login_attempts l where l.actor_kind = 'customer'
                 and l.subject = (select account_no from core.accounts where id = api.me_id()) order by l.at desc limit 20) x)) $$;

------------------------------------------------------------------ استعادة الحساب (ق42)
-- بعد إثبات الرقم: حسابات هذا الرقم، باسم مختصر ومنطقة. ومعها ما يلزم لحساب الرمز السري
create or replace function api.recovery_accounts(p_token text) returns jsonb
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare r auth.onboarding_requests := auth.request_by_token(p_token);
begin
  if r.purpose <> 'recovery' or r.status <> 'verified' then perform core.fail('request_not_verified'); end if;
  return (select coalesce(jsonb_agg(jsonb_build_object('id', a.id, 'name', split_part(a.name, ' ', 1), 'region', g.name, 'kind', a.kind,
            'salt', encode(p.salt, 'hex'), 'version', p.pepper_version, 'pin_usable', not p.hard_locked) order by a.id), '[]')
            from core.accounts a join core.regions g on g.id = a.region_id join auth.pins p on p.account_id = a.id
           where a.phone = r.phone and a.phone_verified and a.status <> 'closed');
end $$;

create or replace function auth.finish_recovery(c auth.recovery_cases, r auth.onboarding_requests, p_session_token text, p_hold interval) returns jsonb
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare a core.accounts; v_device bigint; v_hold timestamptz := clock_timestamp() + p_hold;
begin
  select * into a from core.accounts where id = c.account_id for update;
  -- تنتهي الجلسات كلها، وتُعلَّق الأجهزة القديمة: لا تستطيع غير إلغاء الاستعادة
  perform auth.end_sessions(a.id, 'recovered');
  update auth.devices set status = 'suspended' where account_id = a.id and status = 'active';
  perform auth.assert_device_allowed(a.kind, a.id, r.fingerprint, r.public_key);
  v_device := auth.open_device(a, r, p_session_token, true);
  update auth.devices set low_limit_until = v_hold where id = v_device;
  perform core.restrict_account(a.id, 'TRF', 'after_recovery', p_hold);
  perform core.restrict_account(a.id, 'TOP', 'after_recovery', p_hold);
  update auth.recovery_cases set status = 'completed', completed_at = clock_timestamp(), hold_until = v_hold where id = c.id;
  insert into auth.login_attempts(actor_kind, subject, ok, reason, device) values ('customer', a.account_no, true, 'recovered', r.device_name);
  perform core.notify(a.id, 'security.recovered', jsonb_build_object('device', r.device_name), 'recovery', c.id);
  return jsonb_build_object('ok', true, 'account', core.account_card(a.id), 'device_id', v_device, 'hold_until', v_hold);
end $$;

create or replace function auth.recovery_hold(p_has_document boolean) returns interval
  language sql stable security definer set search_path = pg_catalog, pg_temp as $$
  select case when p_has_document then greatest(core.setting_interval('recovery.customer_hold'), interval '24 hours') else greatest(core.setting_interval('recovery.customer_hold'), interval '72 hours') end $$;

-- الطريق الأول: رمز يصل إلى رقمه، ومعه الرمز السري الصحيح
create or replace function api.recover_with_pin(p_token text, p_account bigint, p_digest bytea, p_session_token text) returns jsonb
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare r auth.onboarding_requests := auth.request_by_token(p_token); a core.accounts; c auth.recovery_cases; v jsonb;
begin
  if r.purpose <> 'recovery' or r.status <> 'verified' then perform core.fail('request_not_verified'); end if;
  select * into a from core.accounts where id = p_account and phone = r.phone and phone_verified and status <> 'closed';
  if a.id is null then perform core.fail('account_not_found'); end if;
  v := auth.compare_pin(a.id, p_digest);
  if not (v->>'ok')::boolean then return v; end if;
  insert into auth.recovery_cases(account_id, request_id, method, phone_proved) values (a.id, r.id, 'pin', true) returning * into c;
  return auth.finish_recovery(c, r, p_session_token, greatest(core.setting_interval('recovery.customer_hold'), interval '24 hours'));
end $$;

-- الطريق الثاني: موظفان يتحققان من هويته
create or replace function api.recover_with_staff(p_token text, p_account_no text, p_document_file bigint, p_new_phone text) returns jsonb
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare r auth.onboarding_requests := auth.request_by_token(p_token); a core.accounts; v_id bigint;
begin
  if r.purpose <> 'recovery' then perform core.fail('request_invalid'); end if;
  select * into a from core.accounts where account_no = p_account_no and status <> 'closed';
  -- الجواب نفسه سواء وُجد الحساب أم لا
  if a.id is not null and not exists (select 1 from auth.recovery_cases where account_id = a.id and status = 'open') then
    insert into auth.recovery_cases(account_id, request_id, method, has_document, phone_proved, document_file_id, new_phone)
    values (a.id, r.id, 'staff', exists (select 1 from core.identity_documents where account_id = a.id and status = 'approved'),
            r.phone_verified and a.phone = r.phone and a.phone_verified, p_document_file, p_new_phone) returning id into v_id;
    perform core.alert('info', 'recovery_case', 'طلب استعادة حساب ينتظر المراجعة', jsonb_build_object('case', v_id, 'account_no', a.account_no), 'support', 'recovery:' || v_id);
  end if;
  return jsonb_build_object('ok', true);
end $$;

create or replace function api.recovery_complete(p_token text, p_session_token text, p_salt bytea, p_digest bytea, p_version smallint) returns jsonb
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare r auth.onboarding_requests := auth.request_by_token(p_token); c auth.recovery_cases;
begin
  select * into c from auth.recovery_cases where request_id = r.id for update;
  if c.id is null or c.status = 'open' then return jsonb_build_object('ok', false, 'code', 'recovery_waiting'); end if;
  if c.status <> 'approved' then return jsonb_build_object('ok', false, 'code', 'recovery_rejected'); end if;
  perform auth.set_pin(c.account_id, p_salt, p_digest, p_version);
  update core.account_restrictions set lifted_at = clock_timestamp(), lifted_by = 'recovery:' || c.id where account_id = c.account_id and lifted_at is null and reason_code in ('pin_wrong','pin_hard_locked');
  if c.new_phone is not null then
    update core.accounts set phone = c.new_phone, phone_verified = false where id = c.account_id;
  end if;
  return auth.finish_recovery(c, r, p_session_token, auth.recovery_hold(c.has_document));
end $$;

-- «لست أنا» من الجهاز القديم: هويته مفتاحه وحده، فجلسته انتهت
create or replace function api.suspended_device_key(p_device bigint) returns text
  language sql stable security definer set search_path = pg_catalog, pg_temp as $$
  select d.public_key from auth.devices d where d.id = p_device and d.status = 'suspended'
     and exists (select 1 from auth.recovery_cases c where c.account_id = d.account_id and c.status = 'completed' and c.hold_until > clock_timestamp()) $$;

create or replace function api.cancel_recovery(p_device bigint) returns jsonb
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare d auth.devices; c auth.recovery_cases; v_new bigint;
begin
  select * into d from auth.devices where id = p_device and status = 'suspended' for update;
  select * into c from auth.recovery_cases where account_id = d.account_id and status = 'completed' and hold_until > clock_timestamp() order by id desc limit 1 for update;
  if c.id is null then perform core.fail('recovery_not_cancellable'); end if;
  perform auth.act_as('device', d.id);
  select device_id into v_new from auth.onboarding_requests where id = c.request_id;
  perform auth.remove_device(v_new, 'recovery_cancelled');
  update auth.recovery_cases set status = 'cancelled' where id = c.id;
  update auth.devices set status = 'active' where account_id = d.account_id and status = 'suspended';
  perform core.restrict_account(d.account_id, 'MONEY', 'recovery_disputed', interval '30 days');
  perform core.alert('critical', 'recovery_disputed', 'صاحب حساب أوقف استعادة لم يطلبها', jsonb_build_object('account_id', d.account_id, 'case', c.id), 'support');
  return jsonb_build_object('ok', true);
end $$;

-- بعد انتهاء مدة التوقف تُزال الأجهزة المعلّقة نهائياً
create or replace function auth.expire_recoveries() returns int
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare x record; n int := 0;
begin
  for x in select d.id from auth.devices d where d.status = 'suspended'
     and not exists (select 1 from auth.recovery_cases c where c.account_id = d.account_id and c.status = 'completed' and c.hold_until > clock_timestamp()) loop
    perform auth.remove_device(x.id, 'recovery_finished'); n := n + 1;
  end loop;
  return n;
end $$;
