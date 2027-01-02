-- دخول المالك وتأكيده واستعادته. يملك هذه الدوال الدور asas_owner_identity، وتُمنح لحسابي المالك وحدهما.
-- تسبقها في الاسم c_ لصفحة التأكيد (asas_owner_confirm) وp_ للوحة (asas_owner_panel).

create or replace function owner.notify_owner(p_template text, p_data jsonb default '{}', p_sealed bytea default null, p_second_person boolean default false) returns void
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare o owner.platform_owner;
begin
  select * into o from owner.platform_owner where id = 1;
  insert into owner.outbox(template, recipient, data, secret_sealed) values (p_template, o.email, p_data, p_sealed);
  if p_second_person and o.second_person_email is not null then
    insert into owner.outbox(template, recipient, data) values (p_template, o.second_person_email, p_data);
  end if;
  if o.previous_email is not null and o.email_usable_for_recovery_at > clock_timestamp() then
    insert into owner.outbox(template, recipient, data) values (p_template, o.previous_email, p_data);
  end if;
end $$;

create or replace function owner.audit(p_action text, p_entity text, p_id text, p_new jsonb) returns void
  language sql volatile security definer set search_path = pg_catalog, pg_temp as $$ select audit.write(p_action, p_entity, p_id, null, p_new, null) $$;

------------------------------------------------------------------ الإنشاء مرة واحدة، والاستعادة من الخادم. بحساب الترقيات وحده
create or replace function owner.create_owner(p_name text, p_email text, p_link_token text) returns void
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
begin
  if session_user in ('asas_api','asas_worker','asas_panel','asas_confirm','asas_owner_panel','asas_owner_confirm') then perform core.fail('identity_wrong_connection'); end if;
  if exists (select 1 from owner.platform_owner) then perform core.fail('owner_exists'); end if;
  insert into owner.platform_owner(name, email) values (btrim(p_name), lower(btrim(p_email)));
  insert into owner.links(purpose, token_hash, expires_at) values ('setup', owner.token_hash('link', p_link_token), clock_timestamp() + interval '15 minutes');
  perform owner.audit('create', 'owner.platform_owner', '1', jsonb_build_object('name', p_name));
end $$;

create or replace function owner.server_recover(p_link_token text) returns void
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare v_hold timestamptz := clock_timestamp() + greatest(core.setting_interval('recovery.owner_hold'), interval '24 hours');
begin
  if session_user in ('asas_api','asas_worker','asas_panel','asas_confirm','asas_owner_panel','asas_owner_confirm') then perform core.fail('identity_wrong_connection'); end if;
  if not exists (select 1 from owner.platform_owner) then perform core.fail('owner_missing'); end if;
  update owner.passkeys set status = 'revoked', revoked_at = clock_timestamp(), revoked_reason = 'server_recovery' where status <> 'revoked';
  update owner.sessions set ended_at = clock_timestamp(), end_reason = 'server_recovery' where ended_at is null;
  update owner.recovery_codes set revoked_at = clock_timestamp() where used_at is null and revoked_at is null;
  update owner.links set used_at = clock_timestamp() where used_at is null;
  update owner.recovery_requests set completed_at = clock_timestamp() where cancelled_at is null and completed_at is null;
  insert into owner.recovery_requests(kind, hold_until, completed_at) values ('server', v_hold, clock_timestamp());
  update owner.platform_owner set sensitive_hold_until = v_hold, recovery_failures = 0, recovery_blocked_until = null, failed_count = 0, locked_until = null, updated_at = now() where id = 1;
  insert into owner.links(purpose, token_hash, expires_at) values ('setup', owner.token_hash('link', p_link_token), clock_timestamp() + interval '15 minutes');
  perform core.close_general_lock_internal('استعادة حساب المالك من الخادم');
  perform owner.audit('server_recover', 'owner.platform_owner', '1', '{}');
  perform owner.notify_owner('owner.server_recovered', '{}', null, true);
end $$;

------------------------------------------------------------------ الدخول: كلمة المرور، ثم البريد للجهاز الجديد، ثم مفتاح المرور
create or replace function owner.c_guard() returns void
  language plpgsql stable set search_path = pg_catalog, pg_temp as $$
begin
  if session_user <> 'asas_owner_confirm' then perform core.fail('identity_wrong_connection', session_user); end if;
end $$;

create or replace function owner.c_password_parameters() returns jsonb
  language sql volatile security definer set search_path = pg_catalog, pg_temp as $$
  select owner.c_guard();
  select jsonb_build_object('salt', encode(coalesce(password_salt, substr(sha256(convert_to('asas-salt', 'UTF8')), 1, 16)), 'hex'), 'version', coalesce(pepper_version, 1)) from owner.platform_owner where id = 1 $$;

create or replace function owner.check_password(p_digest bytea) returns jsonb
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare o owner.platform_owner; n int;
begin
  select * into o from owner.platform_owner where id = 1 for update;
  if o.id is null or o.password_digest is null then return jsonb_build_object('ok', false, 'code', 'login_failed'); end if;
  if o.locked_until > clock_timestamp() then return jsonb_build_object('ok', false, 'code', 'login_locked', 'retry_after', ceil(extract(epoch from o.locked_until - clock_timestamp()))); end if;
  if o.password_digest = p_digest then update owner.platform_owner set failed_count = 0, locked_until = null where id = 1; return jsonb_build_object('ok', true); end if;
  n := o.failed_count + 1;
  update owner.platform_owner set failed_count = case when n >= 5 then 0 else n end, locked_until = case when n >= 5 then clock_timestamp() + interval '15 minutes' end where id = 1;
  if n >= 5 then perform owner.notify_owner('owner.login_locked'); end if;
  return jsonb_build_object('ok', false, 'code', case when n >= 5 then 'login_locked' else 'login_failed' end);
end $$;

create or replace function owner.c_login(p_email text, p_digest bytea, p_token text, p_device_token text, p_ip text, p_agent text) returns jsonb
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare v jsonb; w int; d bytea := owner.token_hash('device', p_device_token); v_known boolean;
begin
  perform owner.c_guard();
  w := auth.hit('owner-login-ip:' || coalesce(p_ip,''), 20, 900);
  if w > 0 then return jsonb_build_object('ok', false, 'code', 'rate_limited', 'retry_after', w); end if;
  if lower(btrim(p_email)) is distinct from (select email from owner.platform_owner where id = 1) then v := jsonb_build_object('ok', false, 'code', 'login_failed'); else v := owner.check_password(p_digest); end if;
  insert into owner.login_attempts(ok, reason, ip, device) values ((v->>'ok')::boolean, 'password:' || coalesce(v->>'code','ok'), p_ip, left(p_agent, 200));
  if not (v->>'ok')::boolean then return v; end if;
  v_known := exists (select 1 from owner.known_devices where device_hash = d and revoked_at is null);
  insert into owner.sessions(stage, token_hash, device_hash, device_ok, ip, user_agent) values ('confirm', owner.token_hash('owner-confirm', p_token), d, v_known, p_ip, left(p_agent, 300));
  return jsonb_build_object('ok', true, 'next', case when v_known then 'passkey' else 'email_code' end);
end $$;

create or replace function owner.confirm_session() returns owner.sessions
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare s owner.sessions;
begin
  perform owner.c_guard();
  select * into s from owner.sessions where token_hash = owner.token_hash('owner-confirm', nullif(current_setting('asas.session_token', true), '')) and stage = 'confirm' and ended_at is null
     and last_used_at > clock_timestamp() - core.setting_interval('session.panel_idle') and created_at > clock_timestamp() - interval '12 hours';
  if s.id is null then perform core.fail('not_authenticated'); end if;
  if not s.passkey_ok then perform auth.act_as('owner-link', 1); end if;
  return s;
end $$;

create or replace function owner.c_whoami() returns jsonb
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare s owner.sessions := owner.confirm_session(); r owner.recovery_requests;
begin
  update owner.sessions set last_used_at = clock_timestamp() where id = s.id and last_used_at < clock_timestamp() - interval '1 minute';
  select * into r from owner.recovery_requests where cancelled_at is null and completed_at is null;
  return (select jsonb_build_object('name', name, 'passkey_ok', s.passkey_ok, 'totp', s.used_totp, 'device_ok', s.device_ok, 'link', s.link_purpose, 'has_totp', totp_sealed is not null,
            'recovery_until', r.hold_until, 'setup_done', setup_completed_at is not null) from owner.platform_owner where id = 1);
end $$;

-- رمز البريد: عشر دقائق وخمس محاولات ومرة واحدة. والنص مختوم، يرسله خادم المالك بنفسه
create or replace function owner.c_send_email_code(p_purpose text, p_digest bytea, p_sealed bytea) returns jsonb
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare s owner.sessions := owner.confirm_session(); w int; o owner.platform_owner;
begin
  if p_purpose not in ('new_device','recovery') then perform core.fail('request_invalid'); end if;
  w := auth.hit('owner-email', 5, 3600);
  if w > 0 then return jsonb_build_object('ok', false, 'code', 'rate_limited', 'retry_after', w); end if;
  select * into o from owner.platform_owner where id = 1;
  if p_purpose = 'recovery' and o.email_usable_for_recovery_at > clock_timestamp() then return jsonb_build_object('ok', false, 'code', 'email_too_new'); end if;
  update owner.email_codes set used_at = clock_timestamp() where purpose = p_purpose and used_at is null;
  insert into owner.email_codes(purpose, session_id, digest, expires_at) values (p_purpose, s.id, p_digest, clock_timestamp() + interval '10 minutes');
  perform owner.notify_owner('owner.email_code', jsonb_build_object('purpose', p_purpose, 'ip', s.ip), p_sealed);
  return jsonb_build_object('ok', true);
end $$;

create or replace function owner.check_email_code(p_purpose text, p_session bigint, p_digest bytea) returns jsonb
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare c owner.email_codes;
begin
  select * into c from owner.email_codes where purpose = p_purpose and session_id = p_session order by id desc limit 1 for update;
  if c.id is null or c.used_at is not null or c.expires_at <= clock_timestamp() then return jsonb_build_object('ok', false, 'code', 'code_expired'); end if;
  if c.attempts >= 5 then return jsonb_build_object('ok', false, 'code', 'code_locked'); end if;
  if c.digest <> p_digest then update owner.email_codes set attempts = attempts + 1 where id = c.id; return jsonb_build_object('ok', false, 'code', 'code_wrong'); end if;
  update owner.email_codes set used_at = clock_timestamp() where id = c.id;
  return jsonb_build_object('ok', true);
end $$;

create or replace function owner.c_confirm_device(p_digest bytea) returns jsonb
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare s owner.sessions := owner.confirm_session(); v jsonb;
begin
  v := owner.check_email_code('new_device', s.id, p_digest);
  if (v->>'ok')::boolean then
    update owner.sessions set device_ok = true where id = s.id;
    insert into owner.known_devices(device_hash, label) values (s.device_hash, left(s.user_agent, 120)) on conflict (device_hash) do update set revoked_at = null, confirmed_at = now();
    perform owner.notify_owner('owner.new_device', jsonb_build_object('device', s.user_agent, 'ip', s.ip));
  end if;
  return v;
end $$;

------------------------------------------------------------------ التحديات
create or replace function owner.start_challenge(s owner.sessions, p_purpose text, p_operation bigint, p_digest bytea, p_origin text, p_rp text, p_with_suspended boolean default false) returns jsonb
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare v_nonce bytea := auth.nonce(); v_exp timestamptz; v_c bytea; v_id bigint;
begin
  if (select count(*) from owner.action_confirmations where outcome = 'rejected' and consumed_at > clock_timestamp() - interval '15 minutes') >= 5 then
    perform owner.notify_owner('owner.passkey_attempts') where not exists (select 1 from owner.outbox where template = 'owner.passkey_attempts' and created_at > clock_timestamp() - interval '15 minutes');
    return jsonb_build_object('ok', false, 'code', 'challenge_paused');
  end if;
  v_exp := date_trunc('milliseconds', clock_timestamp() + core.setting_interval('confirmation.valid_for'));
  v_c := auth.challenge(v_nonce, p_digest, 'owner', 1, s.token_hash, p_origin, p_rp, v_exp);
  insert into owner.action_confirmations(operation_id, purpose, session_id, nonce, digest, challenge, origin, rp_id, expires_at)
  values (p_operation, p_purpose, s.id, v_nonce, p_digest, v_c, p_origin, p_rp, v_exp) returning id into v_id;
  return jsonb_build_object('ok', true, 'id', v_id, 'challenge', encode(v_c, 'hex'), 'rp_id', p_rp, 'user_id', 'owner:1',
    'credentials', (select coalesce(jsonb_agg(encode(credential_id, 'hex')), '[]') from owner.passkeys where (status = 'active' or (p_with_suspended and status = 'suspended')) and rp_id = p_rp));
end $$;

create or replace function owner.c_begin_login(p_origin text, p_rp text) returns jsonb
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare s owner.sessions := owner.confirm_session();
begin
  if not s.device_ok then perform core.fail('email_code_required'); end if;
  -- المفتاح المعلّق أثناء الاستعادة يستطيع شيئاً واحداً: إلغاءها
  return owner.start_challenge(s, 'LOGIN', null, auth.doc_digest(core.environment(), 'LOGIN', s.id::text, row(null,null,null,null,null,null)::auth.action_doc), p_origin, p_rp, true);
end $$;

create or replace function owner.c_begin_register(p_origin text, p_rp text) returns jsonb
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare s owner.sessions := owner.confirm_session();
begin
  if s.link_purpose is null or s.link_purpose not in ('setup','recovery','passkey') then perform core.fail('link_required'); end if;
  return owner.start_challenge(s, 'REGISTER', null, auth.doc_digest(core.environment(), 'REGISTER', s.id::text, row(null,null,null,null,null,null)::auth.action_doc), p_origin, p_rp);
end $$;

create or replace function owner.c_operation(p_op bigint) returns jsonb
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare s owner.sessions := owner.confirm_session();
begin
  if not s.passkey_ok then perform core.fail('passkey_required'); end if;
  return auth.operation_card(p_op);
end $$;

create or replace function owner.c_begin_action(p_op bigint, p_origin text, p_rp text) returns jsonb
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare s owner.sessions := owner.confirm_session();
begin
  if not s.passkey_ok then perform core.fail('passkey_required'); end if;
  return owner.start_challenge(s, 'ACTION', p_op, auth.digest_for_confirmation(p_op, 'owner', 1), p_origin, p_rp);
end $$;

create or replace function owner.c_consume(p_challenge bytea, p_credential bytea) returns jsonb
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare s owner.sessions := owner.confirm_session(); c owner.action_confirmations; k owner.passkeys; v_bad text;
begin
  select * into c from owner.action_confirmations where challenge = p_challenge for update;
  if c.id is null then return jsonb_build_object('ok', false, 'code', 'challenge_unknown'); end if;
  if c.consumed_at is not null then return jsonb_build_object('ok', false, 'code', 'challenge_used'); end if;
  update owner.action_confirmations set consumed_at = clock_timestamp() where id = c.id;
  select * into k from owner.passkeys where credential_id = p_credential;
  v_bad := case
    when c.session_id <> s.id then 'session_mismatch'
    when c.expires_at <= clock_timestamp() then 'challenge_expired'
    when c.challenge <> auth.challenge(c.nonce, c.digest, 'owner', 1, s.token_hash, c.origin, c.rp_id, c.expires_at) then 'document_changed'
    when c.purpose <> 'REGISTER' and (k.id is null or k.status = 'revoked' or (k.status = 'suspended' and c.purpose <> 'LOGIN') or k.environment <> core.environment() or k.rp_id <> c.rp_id) then 'passkey_owner'
    end;
  if v_bad is not null then
    update owner.action_confirmations set outcome = 'rejected', reject_reason = v_bad where id = c.id;
    perform owner.audit('reject', 'owner.confirmation', c.id::text, jsonb_build_object('reason', v_bad, 'purpose', c.purpose, 'operation', c.operation_id));
    return jsonb_build_object('ok', false, 'code', v_bad);
  end if;
  return jsonb_build_object('ok', true, 'id', c.id, 'purpose', c.purpose, 'operation_id', c.operation_id, 'origin', c.origin, 'rp_id', c.rp_id,
    'passkey_id', k.id, 'record', k.record, 'public_key', encode(k.public_key, 'hex'), 'sign_count', k.sign_count);
end $$;

create or replace function owner.c_record(p_id bigint, p_accepted boolean, p_reason text, p_passkey bigint, p_count bigint, p_assertion jsonb, p_device text) returns jsonb
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare s owner.sessions := owner.confirm_session(); c owner.action_confirmations; k owner.passkeys; v_alert boolean := false;
begin
  select * into c from owner.action_confirmations where id = p_id and session_id = s.id for update;
  if c.id is null or c.consumed_at is null or c.outcome is not null then perform core.fail('challenge_used'); end if;
  if not p_accepted then
    update owner.action_confirmations set outcome = 'rejected', reject_reason = p_reason where id = c.id;
    perform owner.audit('reject', 'owner.confirmation', c.id::text, jsonb_build_object('reason', p_reason, 'purpose', c.purpose, 'operation', c.operation_id));
    return jsonb_build_object('ok', false, 'code', p_reason);
  end if;
  select * into k from owner.passkeys where id = p_passkey and status <> 'revoked' for update;
  if k.id is null or c.purpose = 'REGISTER' or (k.status = 'suspended' and c.purpose <> 'LOGIN') then perform core.fail('passkey_owner'); end if;
  if not (k.sign_count = 0 and p_count = 0) then
    if p_count > k.sign_count then update owner.passkeys set sign_count = p_count where id = k.id;
    else
      v_alert := true;
      insert into owner.passkey_alerts(passkey_id, stored_count, received_count, device_info) values (k.id, k.sign_count, p_count, left(p_device, 300)) on conflict (passkey_id) where closed_at is null do nothing;
      perform owner.notify_owner('owner.passkey_counter', jsonb_build_object('stored', k.sign_count, 'received', p_count, 'key', k.name));
    end if;
  end if;
  update owner.passkeys set last_used_at = clock_timestamp() where id = k.id;
  update owner.action_confirmations set outcome = 'accepted', passkey_id = k.id, sign_count = p_count, assertion = p_assertion, counter_alert = v_alert where id = c.id;
  perform owner.audit('accept', 'owner.confirmation', c.id::text, jsonb_build_object('purpose', c.purpose, 'operation', c.operation_id, 'passkey', k.id, 'counter_alert', v_alert));
  if c.purpose = 'LOGIN' then
    if k.status = 'suspended' then
      update owner.sessions set link_purpose = 'cancel_recovery' where id = s.id;
      return jsonb_build_object('ok', true, 'purpose', 'LOGIN', 'suspended', true);
    end if;
    update owner.sessions set passkey_ok = true, last_used_at = clock_timestamp() where id = s.id;
    update owner.known_devices set last_used_at = now() where device_hash = s.device_hash;
    insert into owner.login_attempts(ok, reason, ip, device) values (true, 'passkey', s.ip, left(s.user_agent, 200));
  end if;
  return jsonb_build_object('ok', true, 'purpose', c.purpose, 'operation_id', c.operation_id, 'counter_alert', v_alert);
end $$;

create or replace function owner.c_record_registration(p_id bigint, p_credential bytea, p_public_key bytea, p_record jsonb, p_count bigint, p_name text, p_code_hashes bytea[]) returns jsonb
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare s owner.sessions := owner.confirm_session(); c owner.action_confirmations; v_id bigint; v_rec bigint; v_batch int; v_first boolean;
begin
  select * into c from owner.action_confirmations where id = p_id and session_id = s.id and purpose = 'REGISTER' for update;
  if c.id is null or c.consumed_at is null or c.outcome is not null then perform core.fail('challenge_used'); end if;
  if exists (select 1 from owner.passkeys where credential_id = p_credential) then perform core.fail('passkey_exists'); end if;
  if s.link_purpose = 'recovery' then select id into v_rec from owner.recovery_requests where cancelled_at is null and completed_at is null; end if;
  v_first := (select setup_completed_at is null from owner.platform_owner where id = 1) or not exists (select 1 from owner.recovery_codes where used_at is null and revoked_at is null);
  insert into owner.passkeys(credential_id, public_key, record, rp_id, environment, name, sign_count, recovery_id)
  values (p_credential, p_public_key, p_record, c.rp_id, core.environment(), left(coalesce(nullif(btrim(p_name),''), 'مفتاح مرور'), 60), p_count, v_rec) returning id into v_id;
  update owner.action_confirmations set outcome = 'accepted', passkey_id = v_id, sign_count = p_count where id = c.id;
  update owner.sessions set passkey_ok = true, device_ok = true, link_purpose = null where id = s.id;
  if s.device_hash is not null then
    insert into owner.known_devices(device_hash, label) values (s.device_hash, left(s.user_agent, 120)) on conflict (device_hash) do update set revoked_at = null;
  end if;
  update owner.platform_owner set setup_completed_at = coalesce(setup_completed_at, clock_timestamp()), updated_at = now() where id = 1;
  if s.link_purpose = 'setup' and v_first then
    select coalesce(max(batch), 0) + 1 into v_batch from owner.recovery_codes;
    insert into owner.recovery_codes(batch, code_hash) select v_batch, h from unnest(p_code_hashes) h;
  end if;
  perform owner.audit('register', 'owner.passkey', v_id::text, jsonb_build_object('name', p_name));
  perform owner.notify_owner('owner.passkey_added', jsonb_build_object('key', p_name));
  return jsonb_build_object('ok', true, 'codes_created', s.link_purpose = 'setup' and v_first);
end $$;

-- تطبيق المصادقة: احتياطي للدخول فقط، ولا يكفي لأي عملية حساسة. والرمز نفسه لا يعمل مرتين
create or replace function owner.c_totp_secret() returns bytea
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare s owner.sessions := owner.confirm_session(); w int;
begin
  if not s.device_ok then perform core.fail('email_code_required'); end if;
  w := auth.hit('owner-totp', 5, 900);
  if w > 0 then perform core.fail('rate_limited', w::text); end if;
  return (select totp_sealed from owner.platform_owner where id = 1);
end $$;
create or replace function owner.c_totp_accept(p_step bigint) returns jsonb
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare s owner.sessions := owner.confirm_session();
begin
  update owner.platform_owner set totp_last_step = p_step where id = 1 and totp_sealed is not null and coalesce(totp_last_step, 0) < p_step;
  if not found then return jsonb_build_object('ok', false, 'code', 'code_wrong'); end if;
  update owner.sessions set used_totp = true, last_used_at = clock_timestamp() where id = s.id;
  insert into owner.login_attempts(ok, reason, ip, device) values (true, 'totp', s.ip, left(s.user_agent, 200));
  perform owner.notify_owner('owner.totp_login', jsonb_build_object('ip', s.ip));
  return jsonb_build_object('ok', true);
end $$;

create or replace function owner.c_handoff(p_code text) returns jsonb
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare s owner.sessions := owner.confirm_session();
begin
  if not (s.passkey_ok or s.used_totp) then perform core.fail('passkey_required'); end if;
  insert into owner.handoffs(session_id, code_hash, expires_at) values (s.id, owner.token_hash('handoff', p_code), clock_timestamp() + interval '30 seconds');
  return jsonb_build_object('ok', true);
end $$;

create or replace function owner.c_logout() returns void
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare s owner.sessions := owner.confirm_session();
begin
  update owner.sessions set ended_at = clock_timestamp(), end_reason = 'logout' where ended_at is null and (id = s.id or parent_id = s.id);
end $$;

------------------------------------------------------------------ رابط الإعداد لمرة واحدة
create or replace function owner.c_link_info(p_token text) returns jsonb
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare l owner.links;
begin
  perform owner.c_guard();
  select * into l from owner.links where token_hash = owner.token_hash('link', p_token);
  if l.id is null or l.used_at is not null or l.expires_at <= clock_timestamp() then perform core.fail('link_expired'); end if;
  return (select jsonb_build_object('purpose', l.purpose, 'name', name, 'email', email) from owner.platform_owner where id = 1);
end $$;
create or replace function owner.c_use_link(p_token text, p_salt bytea, p_digest bytea, p_version smallint, p_session_token text, p_device_token text, p_ip text, p_agent text) returns jsonb
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare l owner.links;
begin
  perform owner.c_guard();
  select * into l from owner.links where token_hash = owner.token_hash('link', p_token) for update;
  if l.id is null or l.used_at is not null or l.expires_at <= clock_timestamp() then perform core.fail('link_expired'); end if;
  update owner.links set used_at = clock_timestamp() where id = l.id;
  update owner.platform_owner set password_salt = p_salt, password_digest = p_digest, pepper_version = p_version, failed_count = 0, locked_until = null, updated_at = now() where id = 1;
  insert into owner.sessions(stage, token_hash, device_hash, device_ok, link_purpose, ip, user_agent)
  values ('confirm', owner.token_hash('owner-confirm', p_session_token), owner.token_hash('device', p_device_token), true, 'setup', p_ip, left(p_agent, 300));
  return jsonb_build_object('ok', true, 'next', 'register');
end $$;

------------------------------------------------------------------ الاستعادة: لا يكفي عامل واحد، ولا البريد وحده
-- رمز الاستعادة لا يُجرَّب إلا بعد كلمة مرور صحيحة أو مفتاح صحيح. وخمسة رموز خاطئة توقفها 24 ساعة
create or replace function owner.use_recovery_code(p_hash bytea) returns jsonb
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare o owner.platform_owner; n int;
begin
  select * into o from owner.platform_owner where id = 1 for update;
  if o.recovery_blocked_until > clock_timestamp() then return jsonb_build_object('ok', false, 'code', 'recovery_blocked', 'retry_after', ceil(extract(epoch from o.recovery_blocked_until - clock_timestamp()))); end if;
  update owner.recovery_codes set used_at = clock_timestamp() where code_hash = p_hash and used_at is null and revoked_at is null;
  if found then update owner.platform_owner set recovery_failures = 0 where id = 1; return jsonb_build_object('ok', true); end if;
  n := o.recovery_failures + 1;
  update owner.platform_owner set recovery_failures = case when n >= 5 then 0 else n end, recovery_blocked_until = case when n >= 5 then clock_timestamp() + interval '24 hours' end where id = 1;
  if n >= 5 then perform owner.notify_owner('owner.recovery_blocked', '{}', null, true); end if;
  return jsonb_build_object('ok', false, 'code', case when n >= 5 then 'recovery_blocked' else 'recovery_code_wrong' end);
end $$;

create or replace function owner.start_recovery(p_kind text, p_cancel_token text, p_sealed_link bytea) returns timestamptz
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare v_hold timestamptz := clock_timestamp() + greatest(core.setting_interval('recovery.owner_hold'), interval '24 hours'); v_id bigint;
begin
  if exists (select 1 from owner.recovery_requests where cancelled_at is null and completed_at is null) then perform core.fail('recovery_running'); end if;
  insert into owner.recovery_requests(kind, hold_until, cancel_hash) values (p_kind, v_hold, owner.token_hash('cancel', p_cancel_token)) returning id into v_id;
  update owner.platform_owner set sensitive_hold_until = v_hold, updated_at = now() where id = 1;
  perform owner.audit('start_recovery', 'owner.recovery', v_id::text, jsonb_build_object('kind', p_kind));
  perform owner.notify_owner('owner.recovery_started', jsonb_build_object('kind', p_kind, 'hold_until', v_hold), p_sealed_link, false);
  insert into owner.outbox(template, recipient, data, secret_sealed) select 'owner.recovery_started', second_person_email, jsonb_build_object('kind', p_kind, 'hold_until', v_hold), p_sealed_link from owner.platform_owner where second_person_email is not null;
  return v_hold;
end $$;

-- فقد الجهازين: كلمة المرور (جلسة بدأت بها)، ورمز استعادة، ورمز من البريد. معاً في طلب واحد
create or replace function owner.c_recover_passkeys(p_code_hash bytea, p_email_digest bytea, p_cancel_token text, p_sealed_link bytea) returns jsonb
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare s owner.sessions := owner.confirm_session(); v jsonb; v_hold timestamptz;
begin
  v := owner.check_email_code('recovery', s.id, p_email_digest);
  if not (v->>'ok')::boolean then return v; end if;
  v := owner.use_recovery_code(p_code_hash);
  if not (v->>'ok')::boolean then return v; end if;
  v_hold := owner.start_recovery('passkeys', p_cancel_token, p_sealed_link);
  -- المفتاح الذي عليه تحقيق يُلغى فوراً ولا يستطيع إلغاء الاستعادة. والبقية تُعلَّق
  update owner.passkeys k set status = 'revoked', revoked_at = clock_timestamp(), revoked_reason = 'recovery_suspected' where status = 'active' and exists (select 1 from owner.passkey_alerts a where a.passkey_id = k.id and a.closed_at is null);
  update owner.passkeys set status = 'suspended' where status = 'active';
  update owner.sessions set ended_at = clock_timestamp(), end_reason = 'recovery' where ended_at is null and id <> s.id;
  update owner.sessions set link_purpose = 'recovery' where id = s.id;
  return jsonb_build_object('ok', true, 'next', 'register', 'hold_until', v_hold);
end $$;

-- فقد كلمة المرور: مفتاح مرور صحيح، ورمز استعادة
create or replace function owner.c_login_without_password(p_token text, p_device_token text, p_ip text, p_agent text) returns jsonb
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare w int;
begin
  perform owner.c_guard();
  w := auth.hit('owner-reset-ip:' || coalesce(p_ip,''), 10, 3600);
  if w > 0 then return jsonb_build_object('ok', false, 'code', 'rate_limited', 'retry_after', w); end if;
  insert into owner.sessions(stage, token_hash, device_hash, device_ok, link_purpose, ip, user_agent)
  values ('confirm', owner.token_hash('owner-confirm', p_token), owner.token_hash('device', p_device_token), true, 'password', p_ip, left(p_agent, 300));
  return jsonb_build_object('ok', true);
end $$;
create or replace function owner.c_recover_password(p_code_hash bytea, p_salt bytea, p_digest bytea, p_version smallint, p_cancel_token text, p_sealed_link bytea) returns jsonb
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare s owner.sessions := owner.confirm_session(); v jsonb; v_hold timestamptz;
begin
  if s.link_purpose is distinct from 'password' or not s.passkey_ok then perform core.fail('passkey_required'); end if;
  v := owner.use_recovery_code(p_code_hash);
  if not (v->>'ok')::boolean then return v; end if;
  v_hold := owner.start_recovery('password', p_cancel_token, p_sealed_link);
  update owner.platform_owner set password_salt = p_salt, password_digest = p_digest, pepper_version = p_version, failed_count = 0, locked_until = null, updated_at = now() where id = 1;
  update owner.sessions set ended_at = clock_timestamp(), end_reason = 'recovery' where ended_at is null;
  return jsonb_build_object('ok', true, 'next', 'login', 'hold_until', v_hold);
end $$;

create or replace function owner.cancel_recovery(p_by text) returns void
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare r owner.recovery_requests;
begin
  select * into r from owner.recovery_requests where cancelled_at is null and completed_at is null for update;
  if r.id is null then perform core.fail('recovery_not_running'); end if;
  update owner.recovery_requests set cancelled_at = clock_timestamp(), cancelled_by = p_by where id = r.id;
  update owner.passkeys set status = 'revoked', revoked_at = clock_timestamp(), revoked_reason = 'recovery_cancelled' where recovery_id = r.id and status <> 'revoked';
  update owner.passkeys set status = 'active' where status = 'suspended';
  update owner.sessions set ended_at = clock_timestamp(), end_reason = 'recovery_cancelled' where ended_at is null;
  perform core.close_general_lock_internal('أُلغيت استعادة حساب المالك');
  perform owner.audit('cancel_recovery', 'owner.recovery', r.id::text, jsonb_build_object('by', p_by));
  perform owner.notify_owner('owner.recovery_cancelled', '{}', null, true);
end $$;
-- فتح الرابط لا يفعل شيئاً. والضغط على الزر وحده يستدعي هذه الدالة
create or replace function owner.c_not_me(p_token text) returns jsonb
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
begin
  perform owner.c_guard();
  if not exists (select 1 from owner.recovery_requests where cancel_hash = owner.token_hash('cancel', p_token) and cancelled_at is null and completed_at is null) then return jsonb_build_object('ok', false, 'code', 'link_expired'); end if;
  perform auth.act_as('owner-link', 1);
  perform owner.cancel_recovery('email_link');
  return jsonb_build_object('ok', true);
end $$;
create or replace function owner.c_cancel_recovery() returns jsonb
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare s owner.sessions := owner.confirm_session();
begin
  if s.link_purpose is distinct from 'cancel_recovery' then perform core.fail('passkey_required'); end if;
  perform owner.cancel_recovery('old_passkey');
  return jsonb_build_object('ok', true);
end $$;

-- بعد انتهاء التوقف: تُلغى المفاتيح القديمة والرموز الباقية نهائياً
create or replace function owner.expire_recovery() returns void
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare r owner.recovery_requests;
begin
  select * into r from owner.recovery_requests where cancelled_at is null and completed_at is null and hold_until <= clock_timestamp() for update;
  if r.id is null then return; end if;
  update owner.recovery_requests set completed_at = clock_timestamp() where id = r.id;
  if r.kind = 'passkeys' then
    update owner.passkeys set status = 'revoked', revoked_at = clock_timestamp(), revoked_reason = 'recovery_finished' where status = 'suspended';
    update owner.recovery_codes set revoked_at = clock_timestamp() where used_at is null and revoked_at is null;
  end if;
end $$;

------------------------------------------------------------------ اللوحة
create or replace function owner.accept_handoff(p_code text, p_token text, p_ip text, p_agent text) returns boolean
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare h owner.handoffs; s owner.sessions;
begin
  if session_user <> 'asas_owner_panel' then perform core.fail('identity_wrong_connection', session_user); end if;
  select * into h from owner.handoffs where code_hash = owner.token_hash('handoff', p_code) for update;
  if h.id is null or h.used_at is not null or h.expires_at <= clock_timestamp() then return false; end if;
  update owner.handoffs set used_at = clock_timestamp() where id = h.id;
  select * into s from owner.sessions where id = h.session_id and ended_at is null;
  if s.id is null then return false; end if;
  insert into owner.sessions(stage, parent_id, token_hash, passkey_ok, used_totp, device_hash, device_ok, ip, user_agent)
  values ('panel', s.id, owner.token_hash('owner-panel', p_token), s.passkey_ok, s.used_totp, s.device_hash, true, p_ip, left(p_agent, 300));
  perform owner.expire_recovery();
  return true;
end $$;
create or replace function owner.touch_session(p_session bigint) returns void
  language sql volatile security definer set search_path = pg_catalog, pg_temp as $$
  update owner.sessions set last_used_at = clock_timestamp() where (id = p_session or id = (select parent_id from owner.sessions where id = p_session)) and last_used_at < clock_timestamp() - interval '1 minute' $$;
create or replace function owner.end_session(p_session bigint) returns void
  language sql volatile security definer set search_path = pg_catalog, pg_temp as $$
  update owner.sessions set ended_at = clock_timestamp(), end_reason = 'logout' where ended_at is null and (id = p_session or id = (select parent_id from owner.sessions where id = p_session) or parent_id = p_session) $$;

-- تأكيد المالك لعملية واحدة: يُستهلك هنا مرة واحدة، ومن جلسة صفحة التأكيد نفسها التي فتحت هذه اللوحة
create or replace function owner.take_confirmation(p_op bigint, p_digest bytea) returns jsonb
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare a auth.actor := owner.current_owner(); s owner.sessions; c owner.action_confirmations; k owner.passkeys; o owner.platform_owner;
begin
  select * into s from owner.sessions where id = a.session_id;
  if s.used_totp and not s.passkey_ok then perform core.fail('passkey_required'); end if;
  select * into o from owner.platform_owner where id = 1;
  if o.sensitive_hold_until > clock_timestamp() then perform core.fail('owner_hold', o.sensitive_hold_until::text); end if;
  select * into c from owner.action_confirmations where operation_id = p_op and purpose = 'ACTION' and session_id = s.parent_id and outcome = 'accepted' and used_at is null order by id desc limit 1 for update;
  if c.id is null then perform core.fail('confirmation_missing'); end if;
  if c.expires_at <= clock_timestamp() then perform core.fail('confirmation_expired'); end if;
  if c.digest <> p_digest then perform core.fail('document_changed'); end if;
  select * into k from owner.passkeys where id = c.passkey_id and status = 'active';
  if k.id is null then perform core.fail('passkey_owner'); end if;
  update owner.action_confirmations set used_at = clock_timestamp() where id = c.id;
  return jsonb_build_object('id', c.id, 'passkey_id', k.id, 'suspicious', exists (select 1 from owner.passkey_alerts where passkey_id = k.id and closed_at is null));
end $$;
-- ما تحتاجه اللوحة لفحص التوقيع من جديد قبل التنفيذ
create or replace function owner.confirmation_record(p_op bigint) returns jsonb
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare a auth.actor := owner.current_owner(); v_parent bigint;
begin
  select parent_id into v_parent from owner.sessions where id = a.session_id;
  return (select jsonb_build_object('id', c.id, 'challenge', encode(c.challenge, 'hex'), 'assertion', c.assertion, 'record', k.record, 'public_key', encode(k.public_key, 'hex'), 'sign_count', c.sign_count)
     from owner.action_confirmations c join owner.passkeys k on k.id = c.passkey_id
    where c.operation_id = p_op and c.purpose = 'ACTION' and c.session_id = v_parent and c.outcome = 'accepted' and c.used_at is null order by c.id desc limit 1);
end $$;
create or replace function owner.active_passkeys() returns int
  language sql stable security definer set search_path = pg_catalog, pg_temp as $$ select count(*)::int from owner.passkeys where status = 'active' $$;
create or replace function owner.passkey_suspicious(p_passkey bigint) returns boolean
  language sql stable security definer set search_path = pg_catalog, pg_temp as $$ select exists (select 1 from owner.passkey_alerts where passkey_id = p_passkey and closed_at is null) $$;

-- شاشة «حسابي» للمالك
create or replace function owner.p_overview() returns jsonb
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare a auth.actor := owner.current_owner();
begin
  if a.id is null then perform core.fail('not_authenticated'); end if;
  return (select jsonb_build_object('name', o.name, 'email', o.email, 'second_person_email', o.second_person_email, 'hold_until', o.sensitive_hold_until, 'has_totp', o.totp_sealed is not null,
    'passkeys', (select coalesce(jsonb_agg(jsonb_build_object('id', id, 'name', name, 'status', status, 'created_at', created_at, 'last_used_at', last_used_at, 'sign_count', sign_count) order by id), '[]') from owner.passkeys),
    'sessions', (select coalesce(jsonb_agg(jsonb_build_object('id', id, 'stage', stage, 'ip', ip, 'agent', user_agent, 'created_at', created_at, 'last_used_at', last_used_at, 'current', id = a.session_id) order by id desc), '[]') from owner.sessions where ended_at is null),
    'devices', (select coalesce(jsonb_agg(jsonb_build_object('id', encode(device_hash,'hex'), 'label', label, 'last_used_at', last_used_at) order by last_used_at desc), '[]') from owner.known_devices where revoked_at is null),
    'codes_left', (select count(*) from owner.recovery_codes where used_at is null and revoked_at is null),
    'alerts', (select coalesce(jsonb_agg(jsonb_build_object('id', x.id, 'passkey_id', x.passkey_id, 'key', k.name, 'stored', x.stored_count, 'received', x.received_count, 'device', x.device_info, 'opened_at', x.opened_at,
                 'reviewed_at', x.reviewed_at, 'closed_at', x.closed_at, 'decision', x.decision, 'note', x.note) order by x.id desc), '[]') from owner.passkey_alerts x join owner.passkeys k on k.id = x.passkey_id),
    'attempts', (select coalesce(jsonb_agg(x), '[]') from (select at, ok, reason, ip, device from owner.login_attempts order by id desc limit 30) x))
    from owner.platform_owner o where o.id = 1);
end $$;
create or replace function owner.p_end_session(p_session bigint) returns void
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
begin
  if (owner.current_owner()).id is null then perform core.fail('not_authenticated'); end if;
  perform owner.end_session(p_session);
end $$;

------------------------------------------------------------------ أفعال حساسة على حساب المالك. لا يستدعيها غير منفّذ العمليات الحساسة بعد التأكيد
create or replace function owner.do_change_email(p_email text) returns void
  language sql volatile security definer set search_path = pg_catalog, pg_temp as $$
  update owner.platform_owner set previous_email = email, email = lower(btrim(p_email)), email_usable_for_recovery_at = clock_timestamp() + interval '24 hours', updated_at = now() where id = 1;
  select owner.notify_owner('owner.email_changed', jsonb_build_object('new', lower(btrim(p_email)))) $$;
create or replace function owner.do_change_password(p_salt bytea, p_digest bytea, p_version smallint, p_keep_session bigint) returns void
  language sql volatile security definer set search_path = pg_catalog, pg_temp as $$
  update owner.platform_owner set password_salt = p_salt, password_digest = p_digest, pepper_version = p_version, updated_at = now() where id = 1;
  update owner.sessions set ended_at = clock_timestamp(), end_reason = 'password_changed' where ended_at is null and id <> p_keep_session and id is distinct from (select parent_id from owner.sessions where id = p_keep_session);
  select owner.notify_owner('owner.password_changed') $$;
create or replace function owner.do_new_codes(p_hashes bytea[]) returns void
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare b int;
begin
  update owner.recovery_codes set revoked_at = clock_timestamp() where used_at is null and revoked_at is null;
  select coalesce(max(batch), 0) + 1 into b from owner.recovery_codes;
  insert into owner.recovery_codes(batch, code_hash) select b, h from unnest(p_hashes) h;
  perform owner.notify_owner('owner.codes_changed');
end $$;
create or replace function owner.do_set_totp(p_sealed bytea) returns void
  language sql volatile security definer set search_path = pg_catalog, pg_temp as $$ update owner.platform_owner set totp_sealed = p_sealed, totp_last_step = null, updated_at = now() where id = 1 $$;
create or replace function owner.do_set_second_person(p_email text) returns void
  language sql volatile security definer set search_path = pg_catalog, pg_temp as $$ update owner.platform_owner set second_person_email = lower(nullif(btrim(p_email),'')), updated_at = now() where id = 1 $$;
-- يسمح لجلسة التأكيد الحالية بتسجيل مفتاح إضافي. يلزمه توقيع من مفتاح حالي
create or replace function owner.do_allow_passkey(p_panel_session bigint) returns void
  language sql volatile security definer set search_path = pg_catalog, pg_temp as $$
  update owner.sessions set link_purpose = 'passkey' where id = (select parent_id from owner.sessions where id = p_panel_session) $$;
create or replace function owner.do_revoke_passkey(p_passkey bigint, p_reason text, p_signer bigint) returns void
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
begin
  if p_passkey = p_signer and owner.active_passkeys() < 2 then perform core.fail('last_passkey'); end if;
  update owner.passkeys set status = 'revoked', revoked_at = clock_timestamp(), revoked_reason = p_reason where id = p_passkey and status <> 'revoked';
  if not found then perform core.fail('passkey_owner'); end if;
  perform owner.notify_owner('owner.passkey_revoked', jsonb_build_object('key', (select name from owner.passkeys where id = p_passkey)));
end $$;
create or replace function owner.passkey_card(p_passkey bigint) returns jsonb
  language sql stable security definer set search_path = pg_catalog, pg_temp as $$ select jsonb_build_object('name', name, 'status', status, 'count', sign_count) from owner.passkeys where id = p_passkey $$;
create or replace function owner.email() returns text
  language sql stable security definer set search_path = pg_catalog, pg_temp as $$ select email from owner.platform_owner where id = 1 $$;

-- تحقيق العداد: لا يغلقه المفتاح المشتبه به، ولا بريد، ولا موظف. و«سبب بريء» له شروطه
create or replace function owner.review_alert(p_staff boolean, p_alert bigint) returns void
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
begin
  if (owner.current_owner()).id is null then perform core.fail('owner_only'); end if;
  if p_staff then perform auth.mark_alert_reviewed(p_alert);
  else update owner.passkey_alerts set reviewed_at = clock_timestamp() where id = p_alert and closed_at is null; end if;
end $$;
create or replace function owner.close_passkey_alert(p_alert bigint, p_decision text, p_note text, p_signer bigint) returns void
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare x owner.passkey_alerts; k owner.passkeys; g owner.passkeys;
begin
  if (owner.current_owner()).id is null then perform core.fail('owner_only'); end if;
  select * into x from owner.passkey_alerts where id = p_alert and closed_at is null for update;
  if x.id is null then perform core.fail('alert_not_found'); end if;
  select * into k from owner.passkeys where id = x.passkey_id;
  select * into g from owner.passkeys where id = p_signer;
  if g.id = k.id or owner.passkey_suspicious(g.id) then perform core.fail('alert_same_passkey'); end if;
  if p_decision = 'benign' then
    if length(btrim(coalesce(p_note,''))) < 5 then perform core.fail('reason_required'); end if;
    if x.reviewed_at is null then perform core.fail('alert_not_reviewed'); end if;
    if g.created_at >= x.opened_at then perform core.fail('alert_new_passkey'); end if;
    if exists (select 1 from owner.passkey_alerts where passkey_id = k.id and id <> x.id and closed_at > clock_timestamp() - interval '90 days') then perform core.fail('alert_repeated'); end if;
    update owner.passkeys set sign_count = x.received_count where id = k.id;
  else
    update owner.passkeys set status = 'revoked', revoked_at = clock_timestamp(), revoked_reason = 'alert:' || p_decision where id = k.id;
    if p_decision = 'suspicion' then
      update owner.sessions set ended_at = clock_timestamp(), end_reason = 'suspicion' where ended_at is null and id <> (owner.current_owner()).session_id and id is distinct from (select parent_id from owner.sessions where id = (owner.current_owner()).session_id);
      perform core.close_general_lock_internal('اشتباه في مفتاح مرور المالك');
    end if;
  end if;
  update owner.passkey_alerts set closed_at = clock_timestamp(), decision = p_decision, note = p_note where id = x.id;
end $$;

------------------------------------------------------------------ بريد المالك، وبصمات الأيام: يعمل بها خادم المالك وحده
create or replace function owner.next_mail() returns setof owner.outbox
  language sql volatile security definer set search_path = pg_catalog, pg_temp as $$
  update owner.outbox set attempts = attempts + 1 where id = (select id from owner.outbox where sent_at is null and attempts < 10 order by id limit 1 for update skip locked) returning * $$;
create or replace function owner.mail_sent(p_id bigint) returns void
  language sql volatile security definer set search_path = pg_catalog, pg_temp as $$ update owner.outbox set sent_at = clock_timestamp(), secret_sealed = null where id = p_id $$;
create or replace function owner.queue_alerts() returns int
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare x record; n int := 0;
begin
  for x in select * from core.take_alerts_for_email() loop
    perform owner.notify_owner('owner.alert', jsonb_build_object('title', x.title, 'severity', x.severity, 'at', x.created_at)); n := n + 1;
  end loop;
  return n;
end $$;
create or replace function owner.save_day_digest(p_day date) returns jsonb
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare v jsonb := core.day_digests(p_day);
begin
  insert into owner.day_digests(day, ledger_sha, audit_sha, entries, audit_rows)
  values (p_day, decode(v->>'ledger', 'hex'), decode(v->>'audit', 'hex'), (v->>'entries')::bigint, (v->>'audit_rows')::bigint) on conflict (day) do nothing;
  return v;
end $$;
-- مقارنة ما حُفظ عند المالك مع الدفتر الآن: تكشف أي تعديل لاحق ولو من مدير القاعدة
create or replace function owner.verify_day_digests() returns table (day date, ledger_ok boolean, audit_ok boolean)
  language sql volatile security definer set search_path = pg_catalog, pg_temp as $$
  select d.day, encode(d.ledger_sha,'hex') = v.j->>'ledger', encode(d.audit_sha,'hex') = v.j->>'audit' from owner.day_digests d cross join lateral (select core.day_digests(d.day) j) v order by d.day $$;
