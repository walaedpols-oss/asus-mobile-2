-- آلية واحدة لكل العمليات الحساسة: تُحفظ، ثم تُوصف من صفوفها الحقيقية، ثم تُؤكَّد خارج اللوحة، ثم تُنفَّذ مرة واحدة.
-- الوصف والتنفيذ لكل نوع في 900_dispatch.sql

create or replace function auth.person_can(p_kind text, p_id bigint, p_permission text) returns boolean
  language sql stable security definer set search_path = pg_catalog, pg_temp as $$
  select case p_kind when 'owner' then true when 'staff' then auth.staff_has(p_id, p_permission) else false end $$;

-- هل تكفي موافقة شخص واحد؟ (ق40، ق41): الحد للعملية، ولمجموع يوم المنفّذ، ولمجموع يوم المستفيد. والغائب يعني شخصين
create or replace function auth.people_needed(t auth.sensitive_action_types, p_op bigint, p_kind text, p_person bigint, p_amount bigint, p_currency text, p_rkind text, p_rno text) returns smallint
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare l auth.approval_limits; v_mine bigint; v_theirs bigint; v_from timestamptz := core.business_day()::timestamp at time zone 'Asia/Aden';
begin
  if t.two_person = 'always' then return 2; elsif t.two_person = 'never' then return 1; end if;
  if p_amount is null then return 1; end if;
  select * into l from auth.approval_limits where limit_group = t.limit_group and currency = p_currency;
  if l.limit_group is null or p_amount > l.per_operation then return 2; end if;
  select coalesce(sum(o.amount), 0) into v_mine from auth.sensitive_operations o join auth.sensitive_action_types x on x.code = o.action
   where x.limit_group = t.limit_group and o.currency = p_currency and o.status = 'executed' and o.executed_at >= v_from and o.created_kind = p_kind and o.created_by = p_person and o.id <> p_op;
  select coalesce(sum(o.amount), 0) into v_theirs from auth.sensitive_operations o join auth.sensitive_action_types x on x.code = o.action
   where x.limit_group = t.limit_group and o.currency = p_currency and o.status = 'executed' and o.executed_at >= v_from and p_rno is not null and o.recipient_kind = p_rkind and o.recipient_no = p_rno and o.id <> p_op;
  return case when greatest(v_mine, v_theirs) + p_amount > l.per_day then 2 else 1 end;
end $$;

create or replace function auth.assert_staff_limit(p_kind text, p_person bigint, p_group text, p_amount bigint, p_currency text, p_op bigint) returns void
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare l auth.staff_amount_limits; v_day bigint;
begin
  if p_kind <> 'staff' or p_amount is null or p_group is null then return; end if;
  select * into l from auth.staff_amount_limits where staff_id = p_person and limit_group = p_group and currency = p_currency;
  if l.staff_id is null then return; end if;
  select coalesce(sum(o.amount), 0) into v_day from auth.sensitive_operations o join auth.operation_approvals v on v.operation_id = o.id join auth.sensitive_action_types x on x.code = o.action
   where x.limit_group = p_group and o.currency = p_currency and o.status = 'executed' and o.id <> p_op and v.person_kind = 'staff' and v.person_id = p_person
     and o.executed_at >= core.business_day()::timestamp at time zone 'Asia/Aden';
  if p_amount > l.per_operation or v_day + p_amount > l.per_day then perform core.fail('staff_limit_exceeded'); end if;
end $$;

-- حالة العملية الآن، مقروءة من صفوفها. فأي تغيير بعد الحفظ يغيّر البصمة
create or replace function auth.operation_digest(o auth.sensitive_operations) returns bytea
  language sql volatile security definer set search_path = pg_catalog, pg_temp as $$
  select auth.doc_digest(core.environment(), (o).action, (o).id::text, auth.describe_action((o).action, (o).subject_id, (o).payload, (o).reason)) $$;

create or replace function panel.request_action(p_action text, p_subject bigint, p_payload jsonb default '{}', p_reason text default null) returns bigint
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare a auth.actor := auth.require_actor(); t auth.sensitive_action_types; d auth.action_doc; v_id bigint; v_account bigint;
begin
  select * into t from auth.sensitive_action_types where code = p_action;
  if t.code is null then perform core.fail('action_unknown', p_action); end if;
  if t.owner_only then perform auth.require_owner(); else perform auth.require_permission(t.permission); end if;
  if t.decision is not null and not core.decision_enabled(t.decision) then perform core.fail('decision_pending', t.decision); end if;
  if a.kind = 'staff' and (select sensitive_hold_until from auth.staff where id = a.id) > clock_timestamp() then perform core.fail('staff_hold'); end if;
  d := auth.describe_action(p_action, p_subject, coalesce(p_payload, '{}'), p_reason);
  v_account := auth.action_account(p_action, p_subject, coalesce(p_payload, '{}'));
  perform auth.assert_not_own_account(v_account);
  perform auth.assert_staff_limit(a.kind, a.id, t.limit_group, (d).amount, (d).currency, 0);
  v_id := nextval('auth.sensitive_operation_seq');
  insert into auth.sensitive_operations(id, action, subject_type, subject_id, payload, reason, amount, currency, recipient_kind, recipient_no, account_id, digest, created_kind, created_by, created_session, needs_people)
  values (v_id, p_action, split_part(p_action, '.', 1), p_subject, coalesce(p_payload, '{}'), p_reason, (d).amount, (d).currency, (d).rkind, (d).rno, v_account,
          auth.doc_digest(core.environment(), p_action, v_id::text, d), a.kind, a.id, a.session_id,
          auth.people_needed(t, v_id, a.kind, a.id, (d).amount, (d).currency, (d).rkind, (d).rno));
  perform audit.write('request', 'auth.operation', v_id::text, null, jsonb_build_object('action', p_action, 'subject', p_subject), p_reason);
  return v_id;
end $$;

create or replace function auth.operation_valid_for() returns interval
  language sql stable security definer set search_path = pg_catalog, pg_temp as $$ select core.setting_interval('operation.valid_for') $$;

create or replace function auth.operation_card(p_op bigint) returns jsonb
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare o auth.sensitive_operations; t auth.sensitive_action_types; d auth.action_doc;
begin
  select * into o from auth.sensitive_operations where id = p_op;
  if o.id is null then perform core.fail('operation_not_found'); end if;
  select * into t from auth.sensitive_action_types where code = o.action;
  if o.status = 'waiting' then d := auth.describe_action(o.action, o.subject_id, o.payload, o.reason); end if;
  return jsonb_build_object('id', o.id, 'action', o.action, 'label', t.label, 'status', case when o.status = 'waiting' and o.created_at < clock_timestamp() - auth.operation_valid_for() then 'expired' else o.status end,
    'amount', (d).amount, 'currency', (d).currency, 'amount_text', case when (d).amount is not null then core.money_text((d).amount, (d).currency) end,
    'recipient_kind', (d).rkind, 'recipient_no', (d).rno, 'recipient_name', (d).rname, 'extras', coalesce((d).extras, '[]'), 'reason', o.reason, 'environment', core.environment(),
    'needs_people', o.needs_people, 'created_by', auth.person_name(o.created_kind, o.created_by), 'created_at', o.created_at, 'digest', encode(o.digest, 'hex'), 'result', o.result,
    'approvals', (select coalesce(jsonb_agg(jsonb_build_object('name', auth.person_name(person_kind, person_id), 'at', at) order by id), '[]') from auth.operation_approvals where operation_id = o.id));
end $$;

create or replace function auth.person_name(p_kind text, p_id bigint) returns text
  language sql stable security definer set search_path = pg_catalog, pg_temp as $$
  select case p_kind when 'owner' then 'المالك' when 'staff' then (select name from auth.staff where id = p_id) when 'customer' then (select name from core.accounts where id = p_id) else 'النظام' end $$;

-- تُستدعى من صفحة التأكيد قبل إنشاء التحدي: تعيد البصمة المحفوظة إن طابقت الصفوف الآن، وكان الشخص يملك الموافقة
create or replace function auth.digest_for_confirmation(p_op bigint, p_kind text, p_person bigint) returns bytea
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare o auth.sensitive_operations; t auth.sensitive_action_types;
begin
  select * into o from auth.sensitive_operations where id = p_op;
  if o.id is null then perform core.fail('operation_not_found'); end if;
  if o.status <> 'waiting' then perform core.fail('operation_closed', o.status); end if;
  if o.created_at < clock_timestamp() - auth.operation_valid_for() then perform core.fail('operation_expired'); end if;
  select * into t from auth.sensitive_action_types where code = o.action;
  perform auth.assert_may_approve(o, t, p_kind, p_person);
  if auth.operation_digest(o) <> o.digest then perform core.fail('document_changed'); end if;
  return o.digest;
end $$;

create or replace function auth.assert_may_approve(o auth.sensitive_operations, t auth.sensitive_action_types, p_kind text, p_person bigint) returns void
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
begin
  -- الموافق الثاني على عملية المالك موظف يملك صلاحية الموافقة عليها
  if t.owner_only and p_kind <> 'owner' and not (o.created_kind = 'owner' and auth.staff_has(p_person, t.permission)) then perform core.fail('owner_only'); end if;
  if not t.owner_only and not auth.person_can(p_kind, p_person, t.permission) then perform core.fail('permission_denied', t.permission); end if;
  if p_kind = 'staff' then
    if (select sensitive_hold_until from auth.staff where id = p_person) > clock_timestamp() then perform core.fail('staff_hold'); end if;
    if o.account_id is not null and exists (select 1 from auth.staff s where s.id = p_person and s.linked_account_id is not null and (s.linked_account_id = o.account_id or core.in_network(s.linked_account_id, o.account_id))) then
      perform core.fail('own_account_operation');
    end if;
  end if;
  -- لا يبدأ الموافقة غير من أنشأها، ثم يكملها غيره
  if not exists (select 1 from auth.operation_approvals where operation_id = o.id) and (o.created_kind, o.created_by) is distinct from (p_kind, p_person) then perform core.fail('operation_not_yours'); end if;
  perform auth.assert_staff_limit(p_kind, p_person, t.limit_group, o.amount, o.currency, o.id);
end $$;

create or replace function auth.take_confirmation(p_op bigint, p_digest bytea) returns jsonb
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare a auth.actor := auth.current_staff(); c auth.action_confirmations; k auth.staff_passkeys; v_parent bigint;
begin
  select parent_id into v_parent from auth.staff_sessions where id = a.session_id;
  select * into c from auth.action_confirmations where operation_id = p_op and purpose = 'ACTION' and staff_id = a.id and session_id = v_parent and outcome = 'accepted' and used_at is null order by id desc limit 1 for update;
  if c.id is null then perform core.fail('confirmation_missing'); end if;
  if c.expires_at <= clock_timestamp() then perform core.fail('confirmation_expired'); end if;
  if c.digest <> p_digest then perform core.fail('document_changed'); end if;
  select * into k from auth.staff_passkeys where id = c.passkey_id and status = 'active';
  if k.id is null then perform core.fail('passkey_owner'); end if;
  update auth.action_confirmations set used_at = clock_timestamp() where id = c.id;
  return jsonb_build_object('id', c.id, 'passkey_id', k.id, 'suspicious', exists (select 1 from auth.passkey_alerts where passkey_id = k.id and closed_at is null));
end $$;

create or replace function panel.confirmation_record(p_op bigint) returns jsonb
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare a auth.actor := auth.require_actor(); v_parent bigint;
begin
  if a.kind = 'owner' then return owner.confirmation_record(p_op); end if;
  select parent_id into v_parent from auth.staff_sessions where id = a.session_id;
  return (select jsonb_build_object('id', c.id, 'challenge', encode(c.challenge, 'hex'), 'assertion', c.assertion, 'record', k.record, 'public_key', encode(k.public_key, 'hex'), 'sign_count', c.sign_count)
    from auth.action_confirmations c join auth.staff_passkeys k on k.id = c.passkey_id
   where c.operation_id = p_op and c.purpose = 'ACTION' and c.staff_id = a.id and c.session_id = v_parent and c.outcome = 'accepted' and c.used_at is null order by c.id desc limit 1);
end $$;

-- التنفيذ: قفل، ثم إعادة حساب البصمة، ثم استهلاك التأكيد، ثم عدّ الأشخاص، ثم العملية نفسها. كلها معاملة واحدة
create or replace function panel.execute_action(p_op bigint) returns jsonb
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare a auth.actor := auth.require_actor(); o auth.sensitive_operations; t auth.sensitive_action_types; c jsonb; v_digest bytea; v_people int; v_clean int; v_bad int; v_need int; r jsonb; x record;
begin
  select * into o from auth.sensitive_operations where id = p_op for update;
  if o.id is null then perform core.fail('operation_not_found'); end if;
  if o.status <> 'waiting' then perform core.fail('operation_closed', o.status); end if;
  if o.created_at < clock_timestamp() - auth.operation_valid_for() then perform core.fail('operation_expired'); end if;
  select * into t from auth.sensitive_action_types where code = o.action;
  if t.decision is not null and not core.decision_enabled(t.decision) then perform core.fail('decision_pending', t.decision); end if;
  v_digest := auth.operation_digest(o);
  if v_digest <> o.digest then perform core.fail('document_changed'); end if;
  perform auth.assert_may_approve(o, t, a.kind, a.id);
  c := case a.kind when 'owner' then owner.take_confirmation(p_op, v_digest) else auth.take_confirmation(p_op, v_digest) end;
  insert into auth.operation_approvals(operation_id, person_kind, person_id, passkey_id, confirmation_id, suspicious, digest)
  values (o.id, a.kind, a.id, (c->>'passkey_id')::bigint, (c->>'id')::bigint, (c->>'suspicious')::boolean, v_digest) on conflict (operation_id, person_kind, person_id, passkey_id) do nothing;
  v_need := greatest(o.needs_people, auth.people_needed(t, o.id, o.created_kind, o.created_by, o.amount, o.currency, o.recipient_kind, o.recipient_no));
  select count(distinct (person_kind, person_id)), count(*) filter (where not suspicious), count(*) filter (where suspicious) into v_people, v_clean, v_bad from auth.operation_approvals where operation_id = o.id;
  if v_people < v_need or (v_bad > 0 and v_clean = 0) then
    update auth.sensitive_operations set needs_people = v_need where id = o.id and needs_people <> v_need;
    perform core.alert('info', 'approval_waiting', 'عملية تنتظر موافقة ثانية: ' || t.label, jsonb_build_object('operation', o.id), case when t.limit_group is null then 'owner' else 'finance' end, 'approval:' || o.id);
    return jsonb_build_object('status', 'waiting_second', 'people', v_people, 'needs', v_need, 'suspicious', v_bad > 0);
  end if;
  -- كل من وافق ما زال يملك صلاحيته الآن
  for x in select distinct person_kind, person_id from auth.operation_approvals where operation_id = o.id loop
    if not t.owner_only and not auth.person_can(x.person_kind, x.person_id, t.permission) then perform core.fail('permission_denied', t.permission); end if;
  end loop;
  r := auth.run_action(o, (c->>'passkey_id')::bigint);
  update auth.sensitive_operations set status = 'executed', executed_at = clock_timestamp(), result = r where id = o.id;
  update core.alerts set resolved_at = clock_timestamp(), resolved_by = auth.actor_label(a) where dedupe_key = 'approval:' || o.id and resolved_at is null;
  perform audit.write('execute', 'auth.operation', o.id::text, null, jsonb_build_object('action', o.action, 'people', v_people), o.reason);
  perform core.alert('info', 'sensitive_done', 'نُفّذت عملية حساسة: ' || t.label, jsonb_build_object('operation', o.id, 'amount', o.amount, 'currency', o.currency), 'owner');
  return coalesce(r, '{}') || jsonb_build_object('status', 'executed');
end $$;

create or replace function panel.cancel_action(p_op bigint, p_note text default null) returns void
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare a auth.actor := auth.require_actor(); o auth.sensitive_operations;
begin
  select * into o from auth.sensitive_operations where id = p_op for update;
  if o.id is null or o.status <> 'waiting' then perform core.fail('operation_closed'); end if;
  if a.kind <> 'owner' and (o.created_kind, o.created_by) is distinct from (a.kind, a.id) then perform core.fail('operation_not_yours'); end if;
  update auth.sensitive_operations set status = 'cancelled', closed_note = p_note where id = o.id;
  perform audit.write('cancel', 'auth.operation', o.id::text, null, jsonb_build_object('action', o.action), p_note);
end $$;

-- هل نُفّذت هذه العملية الآن؟ تفحصها الإجراءات المالية بنفسها، فلا يكفي أن تستدعيها لوحة
create or replace function auth.operation_people(p_op bigint) returns int
  language sql stable security definer set search_path = pg_catalog, pg_temp as $$ select count(distinct (person_kind, person_id))::int from auth.operation_approvals where operation_id = p_op $$;

------------------------------------------------------------------ جلسة اللوحة
create or replace function panel.accept_handoff(p_code text, p_token text, p_ip text, p_agent text) returns boolean
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare h auth.staff_handoffs; s auth.staff_sessions;
begin
  if session_user = 'asas_owner_panel' then return owner.accept_handoff(p_code, p_token, p_ip, p_agent); end if;
  if session_user <> 'asas_panel' then perform core.fail('identity_wrong_connection', session_user); end if;
  select * into h from auth.staff_handoffs where code_hash = auth.token_hash('handoff', p_code) for update;
  if h.id is null or h.used_at is not null or h.expires_at <= clock_timestamp() then return false; end if;
  update auth.staff_handoffs set used_at = clock_timestamp() where id = h.id;
  select * into s from auth.staff_sessions where id = h.session_id and ended_at is null and passkey_ok;
  if s.id is null then return false; end if;
  insert into auth.staff_sessions(staff_id, stage, parent_id, token_hash, passkey_ok, ip, user_agent) values (s.staff_id, 'panel', s.id, auth.token_hash('staff-panel', p_token), true, p_ip, left(p_agent, 300));
  return true;
end $$;

create or replace function panel.me() returns jsonb
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare a auth.actor := auth.current_actor();
begin
  if a.kind is null then return null; end if;
  if a.kind = 'owner' then
    perform owner.touch_session(a.session_id);
    return jsonb_build_object('kind', 'owner', 'id', 1, 'name', 'المالك', 'session_id', a.session_id, 'environment', core.environment(), 'permissions', (select jsonb_agg(code) from auth.permissions));
  elsif a.kind = 'staff' then
    update auth.staff_sessions set last_used_at = clock_timestamp() where (id = a.session_id or id = (select parent_id from auth.staff_sessions where id = a.session_id)) and last_used_at < clock_timestamp() - interval '1 minute';
    return (select jsonb_build_object('kind', 'staff', 'id', s.id, 'name', s.name, 'session_id', a.session_id, 'environment', core.environment(), 'role', r.name,
       'permissions', (select coalesce(jsonb_agg(p.code), '[]') from auth.permissions p where auth.staff_has(s.id, p.code))) from auth.staff s join auth.roles r on r.id = s.role_id where s.id = a.id);
  end if;
  return null;
end $$;

create or replace function panel.logout() returns void
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare a auth.actor := auth.current_actor(); v_parent bigint;
begin
  if a.kind = 'owner' then perform owner.end_session(a.session_id);
  elsif a.kind = 'staff' then
    select parent_id into v_parent from auth.staff_sessions where id = a.session_id;
    update auth.staff_sessions set ended_at = clock_timestamp(), end_reason = 'logout' where ended_at is null and id in (a.session_id, v_parent);
  end if;
end $$;

create or replace function auth.mark_alert_reviewed(p_alert bigint) returns void
  language sql volatile security definer set search_path = pg_catalog, pg_temp as $$ update auth.passkey_alerts set reviewed_at = clock_timestamp() where id = p_alert and closed_at is null $$;
