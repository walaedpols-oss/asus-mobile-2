-- صفحة دخول الموظفين وتأكيدهم (asas_confirm). تتحقق وتسجل التأكيد، ولا تنفذ أي عملية مالية.

------------------------------------------------------------------ الترميز الثابت للبصمتين D وC
create or replace function auth.enc(p text) returns bytea
  language sql immutable set search_path = pg_catalog, pg_temp as $$
  select case when p is null then '\xffffffff'::bytea
    else int4send(octet_length(convert_to(normalize(p, nfc), 'UTF8'))) || convert_to(normalize(p, nfc), 'UTF8') end $$;
create or replace function auth.encb(p bytea) returns bytea
  language sql immutable set search_path = pg_catalog, pg_temp as $$
  select case when p is null then '\xffffffff'::bytea else int4send(length(p)) || p end $$;

create type auth.action_doc as (
  amount bigint, currency text, rkind text, rno text, rname text,
  extras jsonb        -- مصفوفة أزواج [العنوان، القيمة] بترتيب ثابت. تدخل القيم وحدها في البصمة
);

create or replace function auth.doc_digest(p_env text, p_action text, p_number text, d auth.action_doc) returns bytea
  language sql immutable set search_path = pg_catalog, pg_temp as $$
  select sha256(auth.enc('asas-doc-v1') || auth.enc(p_env) || auth.enc(p_action) || auth.enc(p_number) || auth.enc((d).amount::text) || auth.enc((d).currency)
    || auth.enc((d).rkind) || auth.enc((d).rno) || auth.enc((d).rname)
    || coalesce((select string_agg(auth.enc(x.v->>1), ''::bytea order by x.n) from jsonb_array_elements(coalesce((d).extras, '[]')) with ordinality x(v, n)), ''::bytea)) $$;

create or replace function auth.challenge(p_nonce bytea, p_digest bytea, p_kind text, p_person bigint, p_session bytea, p_origin text, p_rp text, p_expires timestamptz) returns bytea
  language sql immutable set search_path = pg_catalog, pg_temp as $$
  select sha256(auth.enc('asas-challenge-v1') || auth.encb(p_nonce) || auth.encb(p_digest) || auth.enc(p_kind) || auth.enc(p_person::text) || auth.encb(p_session)
    || auth.enc(p_origin) || auth.enc(p_rp) || auth.enc(floor(extract(epoch from p_expires) * 1000)::bigint::text)) $$;

-- رقم عشوائي من 32 بايتاً دون امتداد
create or replace function auth.nonce() returns bytea
  language sql volatile set search_path = pg_catalog, pg_temp as $$ select sha256(uuid_send(gen_random_uuid()) || uuid_send(gen_random_uuid())) $$;

------------------------------------------------------------------ كلمة المرور
create or replace function confirm.password_parameters(p_email text) returns jsonb
  language sql volatile security definer set search_path = pg_catalog, pg_temp as $$
  -- بريد غير معروف يحصل على ملح ثابت يشبه الحقيقي، فلا يُعرف أن الحساب غير موجود
  select coalesce(
    (select jsonb_build_object('salt', encode(p.salt, 'hex'), 'version', p.pepper_version) from auth.staff s join auth.staff_passwords p on p.staff_id = s.id where s.email = lower(btrim(p_email))),
    jsonb_build_object('salt', left(encode(sha256(convert_to('asas-salt:' || lower(btrim(p_email)) || (select restore_nonce from core.platform_state), 'UTF8')), 'hex'), 32), 'version', 1)) $$;

create or replace function auth.staff_subject(p_email text) returns text
  language sql immutable set search_path = pg_catalog, pg_temp as $$ select 'email:' || left(encode(sha256(convert_to(lower(btrim(p_email)), 'UTF8')), 'hex'), 16) $$;

create or replace function auth.check_staff_password(p_staff bigint, p_digest bytea) returns jsonb
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare p auth.staff_passwords; n int;
begin
  select * into p from auth.staff_passwords where staff_id = p_staff for update;
  if p.staff_id is null then return jsonb_build_object('ok', false, 'code', 'login_failed'); end if;
  if p.locked_until > clock_timestamp() then return jsonb_build_object('ok', false, 'code', 'login_locked', 'retry_after', ceil(extract(epoch from p.locked_until - clock_timestamp()))); end if;
  if p.digest = p_digest then
    update auth.staff_passwords set failed_count = 0, locked_until = null where staff_id = p_staff;
    return jsonb_build_object('ok', true);
  end if;
  n := p.failed_count + 1;
  update auth.staff_passwords set failed_count = case when n >= 5 then 0 else n end, locked_until = case when n >= 5 then clock_timestamp() + interval '15 minutes' end where staff_id = p_staff;
  if n >= 5 then perform core.alert('warning', 'staff_login_locked', 'خمس محاولات دخول خاطئة لموظف', jsonb_build_object('staff_id', p_staff), 'owner', 'staff_login:' || p_staff); end if;
  return jsonb_build_object('ok', false, 'code', case when n >= 5 then 'login_locked' else 'login_failed' end);
end $$;

create or replace function confirm.login(p_email text, p_digest bytea, p_token text, p_ip text, p_agent text) returns jsonb
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare s auth.staff; v jsonb; w int;
begin
  w := auth.hit('staff-login-ip:' || coalesce(p_ip,''), 20, 900);
  if w > 0 then return jsonb_build_object('ok', false, 'code', 'rate_limited', 'retry_after', w); end if;
  select * into s from auth.staff where email = lower(btrim(p_email)) and status = 'active';
  if s.id is null then v := jsonb_build_object('ok', false, 'code', 'login_failed'); else v := auth.check_staff_password(s.id, p_digest); end if;
  insert into auth.login_attempts(actor_kind, subject, ok, reason, ip, device) values ('staff', auth.staff_subject(p_email), (v->>'ok')::boolean, 'password:' || coalesce(v->>'code','ok'), p_ip, left(p_agent, 200));
  if not (v->>'ok')::boolean then return v; end if;
  if not exists (select 1 from auth.staff_passkeys where staff_id = s.id and status = 'active') then return jsonb_build_object('ok', false, 'code', 'passkey_missing'); end if;
  insert into auth.staff_sessions(staff_id, stage, token_hash, ip, user_agent) values (s.id, 'confirm', auth.token_hash('staff-confirm', p_token), p_ip, left(p_agent, 300));
  return jsonb_build_object('ok', true);
end $$;

-- جلسة صفحة التأكيد، ولو لم يكتمل مفتاح المرور بعد
create or replace function auth.confirm_session() returns auth.staff_sessions
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare s auth.staff_sessions;
begin
  if session_user <> 'asas_confirm' then perform core.fail('identity_wrong_connection', session_user); end if;
  select x.* into s from auth.staff_sessions x join auth.staff m on m.id = x.staff_id and m.status in ('active','invited')
   where x.token_hash = auth.token_hash('staff-confirm', auth.request_token()) and x.stage = 'confirm' and x.ended_at is null
     and x.last_used_at > clock_timestamp() - core.setting_interval('session.panel_idle') and x.created_at > clock_timestamp() - interval '12 hours';
  if s.id is null then perform core.fail('not_authenticated'); end if;
  return s;
end $$;

create or replace function confirm.whoami() returns jsonb
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare s auth.staff_sessions := auth.confirm_session();
begin
  update auth.staff_sessions set last_used_at = clock_timestamp() where id = s.id and last_used_at < clock_timestamp() - interval '1 minute';
  return (select jsonb_build_object('name', name, 'passkey_ok', s.passkey_ok, 'link', s.link_purpose) from auth.staff where id = s.staff_id);
end $$;

------------------------------------------------------------------ الروابط لمرة واحدة: إعداد، أو مفتاح جديد، أو كلمة مرور جديدة
create or replace function auth.valid_link(p_token text) returns auth.staff_links
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare l auth.staff_links;
begin
  select * into l from auth.staff_links where token_hash = auth.token_hash('link', p_token) for update;
  if l.id is null or l.used_at is not null or l.expires_at <= clock_timestamp() then perform core.fail('link_expired'); end if;
  return l;
end $$;

create or replace function confirm.link_info(p_token text) returns jsonb
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare l auth.staff_links := auth.valid_link(p_token);
begin
  return (select jsonb_build_object('purpose', l.purpose, 'name', s.name, 'email', s.email) from auth.staff s where s.id = l.staff_id);
end $$;

create or replace function confirm.use_link(p_token text, p_salt bytea, p_digest bytea, p_version smallint, p_session_token text, p_ip text, p_agent text) returns jsonb
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare l auth.staff_links := auth.valid_link(p_token); v jsonb;
begin
  if l.purpose = 'passkey' then
    v := auth.check_staff_password(l.staff_id, p_digest);
    if not (v->>'ok')::boolean then return v; end if;
  else
    insert into auth.staff_passwords(staff_id, salt, digest, pepper_version) values (l.staff_id, p_salt, p_digest, p_version)
      on conflict (staff_id) do update set salt = excluded.salt, digest = excluded.digest, pepper_version = excluded.pepper_version, failed_count = 0, locked_until = null, changed_at = now();
  end if;
  update auth.staff_links set used_at = clock_timestamp() where id = l.id;
  if l.purpose = 'password' then return jsonb_build_object('ok', true, 'next', 'login'); end if;
  insert into auth.staff_sessions(staff_id, stage, token_hash, ip, user_agent, link_purpose)
  values (l.staff_id, 'confirm', auth.token_hash('staff-confirm', p_session_token), p_ip, left(p_agent, 300), l.purpose);
  return jsonb_build_object('ok', true, 'next', 'register');
end $$;

------------------------------------------------------------------ التحديات: كل تحدٍّ مربوط بشخصه وجلسته ومستنده ومهلته
create or replace function auth.start_challenge(s auth.staff_sessions, p_purpose text, p_operation bigint, p_digest bytea, p_origin text, p_rp text) returns jsonb
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare v_nonce bytea := auth.nonce(); v_exp timestamptz; v_c bytea; v_id bigint;
begin
  if (select count(*) from auth.action_confirmations where staff_id = s.staff_id and outcome = 'rejected' and consumed_at > clock_timestamp() - interval '15 minutes') >= 5 then
    perform core.alert('critical', 'passkey_attempts', 'خمس محاولات تأكيد فاشلة لموظف خلال 15 دقيقة', jsonb_build_object('staff_id', s.staff_id), 'owner', 'passkey_attempts:' || s.staff_id);
    return jsonb_build_object('ok', false, 'code', 'challenge_paused');
  end if;
  v_exp := date_trunc('milliseconds', clock_timestamp() + core.setting_interval('confirmation.valid_for'));
  v_c := auth.challenge(v_nonce, p_digest, 'staff', s.staff_id, s.token_hash, p_origin, p_rp, v_exp);
  insert into auth.action_confirmations(operation_id, purpose, staff_id, session_id, nonce, digest, challenge, origin, rp_id, expires_at)
  values (p_operation, p_purpose, s.staff_id, s.id, v_nonce, p_digest, v_c, p_origin, p_rp, v_exp) returning id into v_id;
  return jsonb_build_object('ok', true, 'id', v_id, 'challenge', encode(v_c, 'hex'), 'rp_id', p_rp, 'user_id', 'staff:' || s.staff_id,
    'credentials', (select coalesce(jsonb_agg(encode(credential_id, 'hex')), '[]') from auth.staff_passkeys where staff_id = s.staff_id and status = 'active' and rp_id = p_rp));
end $$;

create or replace function confirm.begin_login(p_origin text, p_rp text) returns jsonb
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare s auth.staff_sessions := auth.confirm_session();
begin
  return auth.start_challenge(s, 'LOGIN', null, auth.doc_digest(core.environment(), 'LOGIN', s.id::text, row(null,null,null,null,null,null)::auth.action_doc), p_origin, p_rp);
end $$;

create or replace function confirm.begin_register(p_origin text, p_rp text) returns jsonb
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare s auth.staff_sessions := auth.confirm_session();
begin
  if s.link_purpose not in ('setup','passkey') or s.link_purpose is null then perform core.fail('link_required'); end if;
  return auth.start_challenge(s, 'REGISTER', null, auth.doc_digest(core.environment(), 'REGISTER', s.id::text, row(null,null,null,null,null,null)::auth.action_doc), p_origin, p_rp);
end $$;

-- أول محاولة تستهلك التحدي، نجحت أو فشلت. تُستدعى في معاملة مستقلة قبل فحص التوقيع
create or replace function confirm.consume(p_challenge bytea, p_credential bytea) returns jsonb
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare s auth.staff_sessions := auth.confirm_session(); c auth.action_confirmations; k auth.staff_passkeys; v_bad text;
begin
  select * into c from auth.action_confirmations where challenge = p_challenge for update;
  if c.id is null then return jsonb_build_object('ok', false, 'code', 'challenge_unknown'); end if;
  if c.consumed_at is not null then return jsonb_build_object('ok', false, 'code', 'challenge_used'); end if;
  update auth.action_confirmations set consumed_at = clock_timestamp() where id = c.id;
  select * into k from auth.staff_passkeys where credential_id = p_credential;
  v_bad := case
    when c.session_id <> s.id or c.staff_id <> s.staff_id then 'session_mismatch'
    when c.expires_at <= clock_timestamp() then 'challenge_expired'
    when c.challenge <> auth.challenge(c.nonce, c.digest, 'staff', c.staff_id, s.token_hash, c.origin, c.rp_id, c.expires_at) then 'document_changed'
    when c.purpose <> 'REGISTER' and (k.id is null or k.staff_id <> s.staff_id or k.status <> 'active' or k.environment <> core.environment() or k.rp_id <> c.rp_id) then 'passkey_owner'
    end;
  if v_bad is not null then
    update auth.action_confirmations set outcome = 'rejected', reject_reason = v_bad where id = c.id;
    perform audit.write('reject', 'auth.confirmation', c.id::text, null, jsonb_build_object('reason', v_bad, 'purpose', c.purpose, 'operation', c.operation_id));
    return jsonb_build_object('ok', false, 'code', v_bad);
  end if;
  return jsonb_build_object('ok', true, 'id', c.id, 'purpose', c.purpose, 'operation_id', c.operation_id, 'origin', c.origin, 'rp_id', c.rp_id,
    'passkey_id', k.id, 'record', k.record, 'public_key', encode(k.public_key, 'hex'), 'sign_count', k.sign_count);
end $$;

-- نتيجة الفحوص العشرة التي أجراها الخادم. والعداد إشارة خطر لا سبب رفض
create or replace function confirm.record(p_id bigint, p_accepted boolean, p_reason text, p_passkey bigint, p_count bigint, p_assertion jsonb, p_device text) returns jsonb
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare s auth.staff_sessions := auth.confirm_session(); c auth.action_confirmations; k auth.staff_passkeys; v_alert boolean := false;
begin
  select * into c from auth.action_confirmations where id = p_id and session_id = s.id for update;
  if c.id is null or c.consumed_at is null or c.outcome is not null then perform core.fail('challenge_used'); end if;
  if not p_accepted then
    update auth.action_confirmations set outcome = 'rejected', reject_reason = p_reason where id = c.id;
    perform audit.write('reject', 'auth.confirmation', c.id::text, null, jsonb_build_object('reason', p_reason, 'purpose', c.purpose, 'operation', c.operation_id));
    return jsonb_build_object('ok', false, 'code', p_reason);
  end if;
  select * into k from auth.staff_passkeys where id = p_passkey and staff_id = s.staff_id and status = 'active' for update;
  if k.id is null or c.purpose = 'REGISTER' then perform core.fail('passkey_owner'); end if;
  if not (k.sign_count = 0 and p_count = 0) then
    if p_count > k.sign_count then
      update auth.staff_passkeys set sign_count = p_count where id = k.id;
    else
      v_alert := true;
      insert into auth.passkey_alerts(passkey_id, stored_count, received_count, device_info) values (k.id, k.sign_count, p_count, left(p_device, 300)) on conflict (passkey_id) where closed_at is null do nothing;
      perform core.alert('critical', 'passkey_counter', 'تراجع عداد مفتاح مرور لموظف', jsonb_build_object('staff_id', s.staff_id, 'passkey_id', k.id, 'stored', k.sign_count, 'received', p_count), 'owner', 'passkey:' || k.id);
    end if;
  end if;
  update auth.staff_passkeys set last_used_at = clock_timestamp() where id = k.id;
  update auth.action_confirmations set outcome = 'accepted', passkey_id = k.id, sign_count = p_count, assertion = p_assertion, counter_alert = v_alert where id = c.id;
  perform audit.write('accept', 'auth.confirmation', c.id::text, null, jsonb_build_object('purpose', c.purpose, 'operation', c.operation_id, 'passkey', k.id, 'counter_alert', v_alert));
  if c.purpose = 'LOGIN' then
    update auth.staff_sessions set passkey_ok = true, last_used_at = clock_timestamp() where id = s.id;
    insert into auth.login_attempts(actor_kind, subject, ok, reason, ip, device) select 'staff', auth.staff_subject(email), true, 'passkey', s.ip, left(s.user_agent, 200) from auth.staff where id = s.staff_id;
  end if;
  return jsonb_build_object('ok', true, 'purpose', c.purpose, 'operation_id', c.operation_id, 'counter_alert', v_alert);
end $$;

-- المفتاح الجديد لا يعمل قبل اعتماد المالك، ومعه رقم مطابقة يقرؤه له بالهاتف
create or replace function confirm.record_registration(p_id bigint, p_credential bytea, p_public_key bytea, p_record jsonb, p_count bigint, p_name text) returns jsonb
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare s auth.staff_sessions := auth.confirm_session(); c auth.action_confirmations; v_code text; v_id bigint;
begin
  select * into c from auth.action_confirmations where id = p_id and session_id = s.id and purpose = 'REGISTER' for update;
  if c.id is null or c.consumed_at is null or c.outcome is not null then perform core.fail('challenge_used'); end if;
  if exists (select 1 from auth.staff_passkeys where credential_id = p_credential) then perform core.fail('passkey_exists'); end if;
  v_code := lpad((('x' || substr(encode(auth.nonce(), 'hex'), 1, 8))::bit(32)::bigint % 1000000)::text, 6, '0');
  insert into auth.staff_passkeys(staff_id, credential_id, public_key, record, rp_id, environment, name, sign_count, match_code)
  values (s.staff_id, p_credential, p_public_key, p_record, c.rp_id, core.environment(), left(coalesce(nullif(btrim(p_name),''), 'مفتاح مرور'), 60), p_count, v_code) returning id into v_id;
  update auth.action_confirmations set outcome = 'accepted', passkey_id = v_id, sign_count = p_count where id = c.id;
  update auth.staff_sessions set ended_at = clock_timestamp(), end_reason = 'registered' where id = s.id;
  perform core.alert('info', 'passkey_pending', 'مفتاح مرور جديد لموظف ينتظر اعتمادك', jsonb_build_object('staff_id', s.staff_id, 'passkey_id', v_id), 'owner', 'passkey_pending:' || v_id);
  return jsonb_build_object('ok', true, 'match_code', v_code);
end $$;

------------------------------------------------------------------ التسليم إلى اللوحة، والخروج
create or replace function confirm.handoff(p_code text) returns jsonb
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare s auth.staff_sessions := auth.confirm_session();
begin
  if not s.passkey_ok then perform core.fail('passkey_required'); end if;
  insert into auth.staff_handoffs(session_id, code_hash, expires_at) values (s.id, auth.token_hash('handoff', p_code), clock_timestamp() + interval '30 seconds');
  return jsonb_build_object('ok', true);
end $$;

create or replace function auth.end_staff_sessions(p_staff bigint, p_reason text) returns void
  language sql volatile security definer set search_path = pg_catalog, pg_temp as $$
  update auth.staff_sessions set ended_at = clock_timestamp(), end_reason = p_reason where staff_id = p_staff and ended_at is null $$;

create or replace function confirm.logout() returns void
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare s auth.staff_sessions := auth.confirm_session();
begin
  update auth.staff_sessions set ended_at = clock_timestamp(), end_reason = 'logout' where ended_at is null and (id = s.id or parent_id = s.id);
end $$;

-- ما سيوافق عليه، مقروءاً من القاعدة مباشرة لا من اللوحة
create or replace function confirm.operation(p_op bigint) returns jsonb
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare s auth.staff_sessions := auth.confirm_session();
begin
  if not s.passkey_ok then perform core.fail('passkey_required'); end if;
  return auth.operation_card(p_op);
end $$;

create or replace function confirm.begin_action(p_op bigint, p_origin text, p_rp text) returns jsonb
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare s auth.staff_sessions := auth.confirm_session();
begin
  if not s.passkey_ok then perform core.fail('passkey_required'); end if;
  return auth.start_challenge(s, 'ACTION', p_op, auth.digest_for_confirmation(p_op, 'staff', s.staff_id), p_origin, p_rp);
end $$;
