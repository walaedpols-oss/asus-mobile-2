-- سجل التدقيق بمشغّلات، وأحداث المزامنة بأرقام بلا فجوة، والإشعارات، والتنبيهات، والطابور.

create or replace function audit.write(p_action text, p_entity text, p_entity_id text, p_old jsonb, p_new jsonb, p_reason text default null) returns bigint
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare a auth.actor := auth.current_actor(); v_id bigint;
begin
  insert into audit.audit_log(actor_kind, actor_id, session_id, device, source, action, entity, entity_id, old_values, new_values, reason, trace_id)
  values (coalesce(a.kind,'anonymous'), a.id, a.session_id, a.device_id::text, session_user, p_action, p_entity, p_entity_id, p_old, p_new,
          coalesce(p_reason, auth.change_reason()), auth.trace_id())
  returning id into v_id;
  return v_id;
end $$;

-- مشغّل عام: القيمتان، ومن غيّرها، ومتى. يُرفض التغيير إن غابت الهوية.
-- الوسيط الأول: أعمدة لا تُكتب قيمها، بل يُكتب أنها تغيرت. والثاني: عمود المعرّف.
create or replace function audit.track() returns trigger
  language plpgsql security definer set search_path = pg_catalog, pg_temp as $$
declare
  a auth.actor := auth.current_actor();
  secret text[] := string_to_array(coalesce(nullif(tg_argv[0], ''), ''), ',');
  idcol text := coalesce(nullif(tg_argv[1], ''), 'id');
  o jsonb; n jsonb; c text;
begin
  if a.kind is null then perform core.fail('not_authenticated', tg_table_name); end if;
  if tg_op <> 'INSERT' then o := to_jsonb(old); end if;
  if tg_op <> 'DELETE' then n := to_jsonb(new); end if;
  foreach c in array secret loop
    if o ? c then o := jsonb_set(o, array[c], to_jsonb('•'::text || case when o->c is distinct from n->c then 'قبل' else '' end)); end if;
    if n ? c then n := jsonb_set(n, array[c], to_jsonb('•'::text || case when o->c is distinct from n->c then 'بعد' else '' end)); end if;
  end loop;
  if tg_op = 'UPDATE' then
    select jsonb_object_agg(k, o->k), jsonb_object_agg(k, n->k) into o, n
      from (select key k from jsonb_each(n) where value is distinct from o->key and key not in ('updated_at','version','last_used_at','last_seen_at')) x;
    if n is null then return null; end if;
    perform audit.write('update', tg_table_schema || '.' || tg_table_name, to_jsonb(new)->>idcol, o, n);
  elsif tg_op = 'INSERT' then
    perform audit.write('insert', tg_table_schema || '.' || tg_table_name, n->>idcol, null, jsonb_strip_nulls(n));
  else
    perform audit.write('delete', tg_table_schema || '.' || tg_table_name, o->>idcol, jsonb_strip_nulls(o), null);
  end if;
  return null;
end $$;

-- الحسابات: القيم الشخصية تُكتب في خزانتها، ويحمل السجل رقم القيمة لا نصها (ق69)
create or replace function audit.track_account() returns trigger
  language plpgsql security definer set search_path = pg_catalog, pg_temp as $$
declare o jsonb := '{}'; n jsonb := '{}'; f text; v bigint; ov text; nv text; jo jsonb; jn jsonb := to_jsonb(new);
begin
  if (auth.current_actor()).kind is null then perform core.fail('not_authenticated', 'accounts'); end if;
  if tg_op = 'UPDATE' then jo := to_jsonb(old); end if;
  for f in select key from jsonb_each(jn) where key not in ('updated_at','last_operation_at') loop
    if tg_op = 'INSERT' or jo->f is distinct from jn->f then
      if f in ('name','phone') then
        nv := jn->>f; ov := case when jo is not null then jo->>f end;
        if ov is not null then
          select id into v from core.personal_values where account_id = new.id and field = f order by id desc limit 1;
          o := o || jsonb_build_object(f, jsonb_build_object('ref', v));
        end if;
        if nv is not null then
          insert into core.personal_values(account_id, field, value) values (new.id, f, nv) returning id into v;
          n := n || jsonb_build_object(f, jsonb_build_object('ref', v));
        end if;
      else
        if jo is not null then o := o || jsonb_build_object(f, jo->f); end if;
        if jn->f <> 'null'::jsonb or jo is not null then n := n || jsonb_build_object(f, jn->f); end if;
      end if;
    end if;
  end loop;
  if n = '{}'::jsonb and o = '{}'::jsonb then return null; end if;
  perform audit.write(lower(tg_op), 'core.accounts', new.id::text, case when jo is null then null else o end, n);
  return null;
end $$;

create or replace function audit.access(p_what text, p_account bigint, p_subject text, p_rows int, p_reason text) returns void
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare a auth.actor := auth.require_actor();
begin
  if length(btrim(coalesce(p_reason,''))) < 3 then perform core.fail('reason_required'); end if;
  insert into audit.access_log(actor_kind, actor_id, what, account_id, subject, rows_count, reason, trace_id)
  values (a.kind, a.id, p_what, p_account, p_subject, p_rows, p_reason, auth.trace_id());
end $$;

------------------------------------------------------------------ المزامنة
-- يُقفل صف الترقيم داخل معاملة التغيير نفسها. فشل المعاملة يعيد الرقم، فلا فجوة ولا حدث بلا تغيير
create or replace function sync.lock_accounts(p_accounts bigint[]) returns void
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
begin
  perform 1 from sync.account_sync_state where account_id = any (p_accounts) order by account_id for no key update;
end $$;

create or replace function sync.emit(p_account bigint, p_entity text, p_entity_id text, p_op text, p_payload jsonb) returns bigint
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare v_seq bigint; v_ver bigint;
begin
  if p_account is null then return null; end if;
  update sync.account_sync_state set last_seq = last_seq + 1 where account_id = p_account returning last_seq into v_seq;
  if v_seq is null then
    insert into sync.account_sync_state(account_id, last_seq) values (p_account, 1)
      on conflict (account_id) do update set last_seq = sync.account_sync_state.last_seq + 1 returning last_seq into v_seq;
  end if;
  insert into sync.entity_versions(account_id, entity, entity_id, version) values (p_account, p_entity, p_entity_id, 1)
    on conflict (account_id, entity, entity_id) do update set version = sync.entity_versions.version + 1 returning version into v_ver;
  insert into sync.account_events(account_id, seq, entity, entity_id, version, op, payload)
  values (p_account, v_seq, p_entity, p_entity_id, v_ver, p_op, case when p_op = 'upsert' then p_payload end);
  return v_seq;
end $$;

create or replace function sync.emit_catalog(p_entity text, p_entity_id text, p_op text) returns bigint
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare v_seq bigint;
begin
  update sync.catalog_state set last_seq = last_seq + 1 where id = 1 returning last_seq into v_seq;
  insert into sync.catalog_events(seq, entity, entity_id, op) values (v_seq, p_entity, p_entity_id, p_op);
  return v_seq;
end $$;

-- مشغّل عام لجداول القائمة المشتركة: يكتب أن العنصر تغيّر. والتطبيق يجلب قيمته لحسابه
create or replace function sync.catalog_changed() returns trigger
  language plpgsql security definer set search_path = pg_catalog, pg_temp as $$
declare r jsonb := case when tg_op = 'DELETE' then to_jsonb(old) else to_jsonb(new) end;
begin
  if tg_op = 'UPDATE' and to_jsonb(old) - 'updated_at' = to_jsonb(new) - 'updated_at' then return null; end if;
  perform sync.emit_catalog(tg_argv[0], r->>tg_argv[1], case when tg_op = 'DELETE' then 'delete' else 'upsert' end);
  return null;
end $$;

create or replace function sync.new_account_state() returns trigger
  language plpgsql security definer set search_path = pg_catalog, pg_temp as $$
begin
  insert into sync.account_sync_state(account_id) values (new.id) on conflict do nothing;
  return null;
end $$;

-- رقم الدورة: يتغير بعد أي استعادة من نفسه، لأنه محسوب من هوية القاعدة ورقم يكتبه أمر الاستعادة
create or replace function sync.epoch() returns text
  language sql volatile security definer set search_path = pg_catalog, pg_temp as $$
  select left(encode(sha256(convert_to(core.db_identity() || '|' || restore_nonce, 'UTF8')), 'hex'), 16) from core.platform_state where id = 1 $$;

-- أحداث الحساب نفسه: بياناته وحالته، ورصيده مع كل سطر في الدفتر
create or replace function sync.account_changed() returns trigger
  language plpgsql security definer set search_path = pg_catalog, pg_temp as $$
begin
  if tg_op = 'UPDATE' and (to_jsonb(old) - 'updated_at' - 'last_operation_at') = (to_jsonb(new) - 'updated_at' - 'last_operation_at') then return null; end if;
  perform sync.emit(new.id, 'account', new.id::text, 'upsert', core.account_card(new.id));
  return null;
end $$;

create or replace function sync.balance_changed() returns trigger
  language plpgsql security definer set search_path = pg_catalog, pg_temp as $$
declare a ledger.ledger_accounts;
begin
  select * into a from ledger.ledger_accounts where id = new.ledger_account_id;
  if a.account_id is null then return null; end if;
  perform sync.emit(a.account_id, 'balance', a.id::text, 'upsert',
    jsonb_build_object('kind', a.kind, 'currency', a.currency, 'amount', new.balance, 'source_id', a.source_id, 'at', clock_timestamp()));
  return null;
end $$;

create or replace function sync.hidden_changed() returns trigger
  language plpgsql security definer set search_path = pg_catalog, pg_temp as $$
begin
  perform sync.emit(new.owner_id, 'hidden_account', new.account_id::text, 'upsert', jsonb_build_object('hidden', new.is_hidden, 'hidden_at', new.hidden_at));
  return null;
end $$;

create or replace function sync.notification_changed() returns trigger
  language plpgsql security definer set search_path = pg_catalog, pg_temp as $$
begin
  perform sync.emit(new.account_id, 'notification', new.id::text, 'upsert',
    jsonb_build_object('template', new.template, 'title', new.title, 'body', new.body, 'document_type', new.document_type, 'document_id', new.document_id,
                       'created_at', new.created_at, 'read', new.read_at is not null));
  return null;
end $$;

create or replace function sync.device_changed() returns trigger
  language plpgsql security definer set search_path = pg_catalog, pg_temp as $$
begin
  if tg_op = 'UPDATE' and (old.status, old.name, old.low_limit_until) is not distinct from (new.status, new.name, new.low_limit_until) then return null; end if;
  perform sync.emit(new.account_id, 'device', new.id::text, 'upsert',
    jsonb_build_object('name', new.name, 'status', new.status, 'created_at', new.created_at, 'low_limit_until', new.low_limit_until));
  return null;
end $$;

------------------------------------------------------------------ الطابور والإشعارات والتنبيهات: صفوف في المعاملة نفسها، فلا يُرسل شيء عن معاملة فشلت
create or replace function jobs.push(p_kind text, p_document bigint, p_run_at timestamptz default null) returns bigint
  language sql volatile security definer set search_path = pg_catalog, pg_temp as $$
  insert into jobs.queue(kind, document_id, run_at) values (p_kind, p_document, coalesce(p_run_at, clock_timestamp())) returning id $$;

create or replace function core.render(p_text text, p_vars jsonb) returns text
  language plpgsql immutable set search_path = pg_catalog, pg_temp as $$
declare k text; v text; r text := p_text;
begin
  for k, v in select key, value from jsonb_each_text(coalesce(p_vars, '{}')) loop r := replace(r, '{' || k || '}', coalesce(v, '')); end loop;
  return r;
end $$;

create or replace function core.money_text(p_amount bigint, p_currency text) returns text
  language sql stable security definer set search_path = pg_catalog, pg_temp as $$
  select btrim(to_char(p_amount / power(10::numeric, c.minor_digits),
         case when p_amount % power(10::numeric, c.minor_digits)::bigint = 0 then 'FM999,999,999,999,990' else 'FM999,999,999,999,990.00' end)) || ' ' || c.name
    from core.currencies c where c.code = p_currency $$;

create or replace function core.notify(p_account bigint, p_template text, p_vars jsonb, p_doc_type text default null, p_doc bigint default null) returns bigint
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare t core.message_templates; v_id bigint;
begin
  if p_account is null then return null; end if;
  select * into t from core.message_templates where code = p_template and channel = 'app';
  if t.code is null then perform core.fail('template_missing', p_template); end if;
  insert into core.notifications(account_id, template, title, body, document_type, document_id)
  values (p_account, p_template, core.render(t.title, p_vars), core.render(t.body, p_vars), p_doc_type, p_doc)
  on conflict (account_id, template, document_type, document_id) do nothing returning id into v_id;
  if v_id is not null then perform jobs.push('notification.push', v_id); end if;
  return v_id;
end $$;

create or replace function core.alert(p_severity text, p_code text, p_title text, p_details jsonb default '{}', p_audience text default 'owner', p_dedupe text default null) returns bigint
  language sql volatile security definer set search_path = pg_catalog, pg_temp as $$
  insert into core.alerts(severity, code, title, details, audience, dedupe_key) values (p_severity, p_code, p_title, coalesce(p_details,'{}'), p_audience, p_dedupe)
  on conflict (dedupe_key) where resolved_at is null and dedupe_key is not null do nothing returning id $$;
