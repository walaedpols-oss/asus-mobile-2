-- ما يستدعيه التطبيق لحسابه هو: البيانات، والمزامنة، والشبكة، والإخفاء، والإشعارات. والهوية دائماً من الجلسة.

create or replace function api.me() returns jsonb
  language sql volatile security definer set search_path = pg_catalog, pg_temp as $$ select core.me_card(api.me_id()) $$;

create or replace function core.me_card(p_account bigint) returns jsonb
  language sql volatile security definer set search_path = pg_catalog, pg_temp as $$
  select core.account_card(a.id) || jsonb_build_object(
    'balances', (select coalesce(jsonb_object_agg(x.kind, x.v), '{}') from (select l.kind, sum(b.balance) v from ledger.ledger_accounts l join ledger.balances b on b.ledger_account_id = l.id where l.account_id = a.id and l.currency = a.currency and l.source_id is null group by l.kind) x),
    'abilities', (select coalesce(jsonb_agg(ab.code), '[]') from core.abilities ab where core.has_ability(a.id, ab.code)),
    'features', (select coalesce(jsonb_agg(f.feature), '[]') from core.feature_locks f where f.region_id = a.region_id and f.is_open),
    'money_open', core.general_lock_state() = 'open', 'region_active', r.is_active,
    'terms_required', not core.has_consented(a.id),
    'deposit_accounts', (select coalesce(jsonb_agg(jsonb_build_object('id', d.id, 'bank', m.bank_name, 'number', m.account_number, 'holder', m.holder_name, 'note', d.note) order by d.sort, d.id), '[]') from core.deposit_accounts d join treasury.money_accounts m on m.id = d.money_id where d.region_id = a.region_id and d.is_active),
    'unread', (select count(*) from core.notifications where account_id = a.id and read_at is null),
    'closure', (select status from core.closure_requests where account_id = a.id and status = 'open'),
    'parent', (select jsonb_build_object('name', p.name, 'account_no', p.account_no) from core.accounts p where p.id = a.parent_id))
  from core.accounts a join core.regions r on r.id = a.region_id where a.id = p_account $$;

------------------------------------------------------------------ المزامنة: لقطة واحدة، ومعاملة كل عملية كاملة في دفعة واحدة
create or replace function api.sync(p_after bigint, p_epoch text, p_catalog_after bigint, p_limit int default 200) returns jsonb
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare v_me bigint := api.me_id(); s sync.account_sync_state; c sync.catalog_state; v_epoch text := sync.epoch(); v_to bigint; v_cto bigint; v_events jsonb; v_cat jsonb; v_lim int := least(greatest(coalesce(p_limit, 200), 1), 500);
begin
  select * into s from sync.account_sync_state where account_id = v_me;
  select * into c from sync.catalog_state where id = 1;
  if p_epoch is distinct from v_epoch or p_after < s.oldest_seq - 1 or p_after > s.last_seq or p_catalog_after < c.oldest_seq - 1 or p_catalog_after > c.last_seq then
    if p_epoch = v_epoch and (p_after > s.last_seq or p_catalog_after > c.last_seq) then
      perform core.alert('warning', 'sync_cursor_ahead', 'جوال يحمل رقم مزامنة لم يصدره الخادم', jsonb_build_object('account_id', v_me, 'cursor', p_after, 'last', s.last_seq), 'operations', 'sync_ahead:' || v_me);
    end if;
    return jsonb_build_object('expired', true, 'epoch', v_epoch);
  end if;
  select seq into v_to from sync.account_events where account_id = v_me and seq > p_after order by seq offset v_lim - 1 limit 1;
  if v_to is null then v_to := s.last_seq;
  else -- لا تُقسم أحداث العملية الواحدة بين دفعتين
    select max(seq) into v_to from sync.account_events where account_id = v_me and seq >= v_to and txid = (select txid from sync.account_events where account_id = v_me and seq = v_to);
  end if;
  select coalesce(jsonb_agg(jsonb_build_object('seq', seq, 'entity', entity, 'id', entity_id, 'version', version, 'op', op, 'data', payload) order by seq), '[]') into v_events from sync.account_events where account_id = v_me and seq > p_after and seq <= v_to;
  select seq into v_cto from sync.catalog_events where seq > p_catalog_after order by seq offset v_lim - 1 limit 1;
  v_cto := coalesce(v_cto, c.last_seq);
  select coalesce(jsonb_agg(jsonb_build_object('seq', seq, 'entity', entity, 'id', entity_id, 'op', op) order by seq), '[]') into v_cat from sync.catalog_events where seq > p_catalog_after and seq <= v_cto;
  return jsonb_build_object('epoch', v_epoch, 'cursor', v_to, 'latest', s.last_seq, 'oldest', s.oldest_seq, 'events', v_events, 'catalog_cursor', v_cto, 'catalog_latest', c.last_seq, 'catalog_events', v_cat, 'server_time', clock_timestamp());
end $$;

-- النسخة الكاملة على صفحات مرتبة برقم ثابت. الرقم الحالي أولاً، ثم الصفحات، ثم ما حدث بعده
create or replace function api.snapshot_start() returns jsonb
  language sql volatile security definer set search_path = pg_catalog, pg_temp as $$
  select jsonb_build_object('epoch', sync.epoch(), 'cursor', s.last_seq, 'catalog_cursor', c.last_seq, 'account', core.me_card(s.account_id), 'server_time', clock_timestamp())
    from sync.account_sync_state s, sync.catalog_state c where s.account_id = api.me_id() $$;
create or replace function api.snapshot_page(p_after text, p_limit int default 200) returns jsonb
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare v_me bigint := api.me_id(); v jsonb; v_last text; n int; v_lim int := least(greatest(coalesce(p_limit, 200), 1), 500);
begin
  -- آخر نسخة لكل عنصر ما زال له حدث محفوظ، ومعه ما تقادم حدثه من الجداول نفسها
  with latest as (
    select v.entity, v.entity_id, v.version, v.entity || ':' || lpad(v.entity_id, 24, '0') k from sync.entity_versions v
     where v.account_id = v_me and v.entity || ':' || lpad(v.entity_id, 24, '0') > coalesce(p_after, '') order by k limit v_lim)
  select coalesce(jsonb_agg(jsonb_build_object('entity', l.entity, 'id', l.entity_id, 'version', l.version, 'op', case when x.d is null then 'delete' else 'upsert' end, 'data', x.d) order by l.k), '[]'), max(l.k), count(*)
    into v, v_last, n from latest l cross join lateral (select sync.current_payload(v_me, l.entity, l.entity_id) d) x;
  return jsonb_build_object('rows', v, 'next', case when n = v_lim then v_last end);
end $$;

create or replace function api.acknowledge_terms(p_terms bigint[]) returns jsonb
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare a auth.actor := auth.current_customer();
begin
  if a.id is null then perform core.fail('not_authenticated'); end if;
  perform auth.record_consents(a.id, p_terms, a.device_id);
  return jsonb_build_object('ok', core.has_consented(a.id));
end $$;
create or replace function api.current_terms() returns jsonb
  language sql stable security definer set search_path = pg_catalog, pg_temp as $$
  select coalesce(jsonb_agg(jsonb_build_object('id', id, 'kind', kind, 'version', version, 'body', body, 'published_at', published_at)), '[]') from (select distinct on (kind) * from core.terms_versions where published_at is not null and published_at <= now() order by kind, version desc) t $$;

create or replace function api.notifications(p_before bigint, p_limit int default 30) returns jsonb
  language sql stable security definer set search_path = pg_catalog, pg_temp as $$
  select coalesce(jsonb_agg(x order by x.id desc), '[]') from (select id, template, title, body, document_type, document_id, created_at, read_at is not null as read from core.notifications
     where account_id = api.me_id() and (p_before is null or id < p_before) order by id desc limit least(greatest(coalesce(p_limit,30),1),100)) x $$;
create or replace function api.notification(p_id bigint) returns jsonb
  language sql stable security definer set search_path = pg_catalog, pg_temp as $$
  select to_jsonb(x) from (select id, template, title, body, document_type, document_id, created_at from core.notifications where id = p_id and account_id = api.me_id()) x $$;
create or replace function api.read_notifications(p_up_to bigint) returns void
  language sql volatile security definer set search_path = pg_catalog, pg_temp as $$ update core.notifications set read_at = clock_timestamp() where account_id = api.me_id() and id <= p_up_to and read_at is null $$;
create or replace function api.news() returns jsonb
  language sql stable security definer set search_path = pg_catalog, pg_temp as $$
  select coalesce(jsonb_agg(jsonb_build_object('id', n.id, 'title', n.title, 'body', n.body, 'starts_at', n.starts_at) order by n.starts_at desc), '[]') from core.news n, core.accounts a
   where a.id = api.me_id() and n.is_active and n.starts_at <= now() and (n.ends_at is null or n.ends_at > now()) and (n.region_id is null or n.region_id = a.region_id) and (cardinality(n.kinds) = 0 or a.kind = any (n.kinds)) $$;

------------------------------------------------------------------ بيانات الحساب: ما يغيّره صاحبه بنفسه (ق78)
create or replace function api.change_name(p_name text) returns jsonb
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare a core.accounts;
begin
  perform auth.use_pin_proof('change_name', null);
  select * into a from core.accounts where id = api.me_id() for no key update;
  if a.name_verified then perform core.fail('name_verified_needs_request'); end if;
  if a.name_changed_at > now() - interval '30 days' then perform core.fail('name_changed_recently'); end if;
  if length(btrim(coalesce(p_name,''))) not between 3 and 80 then perform core.fail('name_invalid'); end if;
  if core.name_is_reserved(p_name) then perform core.fail('name_reserved'); end if;
  update core.accounts set name = btrim(p_name), name_changed_at = now() where id = a.id;
  return core.me_card(a.id);
end $$;
create or replace function api.change_district(p_district bigint) returns jsonb
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare a core.accounts;
begin
  select * into a from core.accounts where id = api.me_id() for no key update;
  if core.region_of_district(p_district) is distinct from a.region_id then perform core.fail('region_mismatch'); end if;
  update core.accounts set district_id = p_district where id = a.id;
  return core.me_card(a.id);
end $$;
create or replace function api.phone_change_start(p_phone text, p_digest bytea, p_sealed bytea) returns jsonb
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare a core.accounts;
begin
  perform auth.use_pin_proof('change_phone', null);
  select * into a from core.accounts where id = api.me_id();
  if coalesce(p_phone,'') !~ '^7[0-9]{8}$' then perform core.fail('phone_invalid'); end if;
  if exists (select 1 from core.accounts where region_id = a.region_id and phone = p_phone and phone_verified and status in ('active','restricted') and id <> a.id) then perform core.fail('phone_in_use'); end if;
  return auth.issue_otp('change_phone', a.id, p_phone, p_digest, p_sealed, 'change_phone', 'sms.code');
end $$;
create or replace function api.phone_change_finish(p_digest bytea) returns jsonb
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare a core.accounts; v jsonb; v_new text; v_old text;
begin
  select * into a from core.accounts where id = api.me_id() for no key update;
  select target into v_new from auth.otp_codes where purpose = 'change_phone' and subject_id = a.id order by id desc limit 1;
  v := auth.check_otp('change_phone', a.id, p_digest);
  if not (v->>'ok')::boolean then return v; end if;
  perform pg_advisory_xact_lock(hashtextextended('phone:' || v_new, 0));
  if exists (select 1 from core.accounts where region_id = a.region_id and phone = v_new and phone_verified and status in ('active','restricted') and id <> a.id) then perform core.fail('phone_in_use'); end if;
  v_old := a.phone;
  update core.accounts set phone = v_new, phone_verified = true where id = a.id;
  perform core.restrict_account(a.id, 'TRF', 'after_phone_change', greatest(core.setting_interval('recovery.customer_hold'), interval '24 hours'));
  perform core.restrict_account(a.id, 'TOP', 'after_phone_change', greatest(core.setting_interval('recovery.customer_hold'), interval '24 hours'));
  perform core.notify(a.id, 'security.phone_changed', jsonb_build_object('old', core.mask_phone(v_old), 'new', core.mask_phone(v_new)), 'phone', extract(epoch from clock_timestamp())::bigint);
  return jsonb_build_object('ok', true, 'old_phone', v_old);
end $$;
create or replace function api.submit_identity(p_type text, p_sealed bytea, p_hash bytea, p_front bigint, p_back bigint, p_expires date) returns jsonb
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare v_me bigint := api.me_id(); v bigint;
begin
  -- لا تُجمع وثيقة هوية في التشغيل الفعلي قبل جواب المحامي (ق49)
  if core.environment() = 'live' and not core.decision_enabled('Q49') then perform core.fail('decision_pending', 'Q49'); end if;
  if exists (select 1 from core.identity_documents where account_id = v_me and status = 'submitted') then perform core.fail('identity_waiting'); end if;
  insert into core.identity_documents(account_id, doc_type, sealed_number, number_hash, front_file_id, back_file_id, expires_on) values (v_me, p_type, p_sealed, p_hash, p_front, p_back, p_expires) returning id into v;
  perform core.alert('info', 'identity_waiting', 'وثيقة هوية تنتظر المراجعة', jsonb_build_object('document', v), 'support', 'identity:' || v);
  return jsonb_build_object('ok', true, 'id', v);
end $$;
create or replace function api.store_file(p_purpose text, p_mime text, p_content bytea, p_encrypted boolean) returns bigint
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
begin
  if p_purpose not in ('identity','dispute','proof','guarantee') then perform core.fail('request_invalid'); end if;
  if auth.hit('upload:' || api.me_id(), 30, 86400) > 0 then perform core.fail('rate_limited'); end if;
  return core.store_file(p_purpose, p_mime, p_content, p_encrypted, null, api.me_id());
end $$;
create or replace function api.request_store_file(p_token text, p_content bytea) returns bigint
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare r auth.onboarding_requests := auth.request_by_token(p_token); v bigint;
begin
  if r.purpose <> 'recovery' then perform core.fail('request_invalid'); end if;
  if auth.hit('request-upload:' || r.id, 4, 86400) > 0 then perform core.fail('rate_limited'); end if;
  insert into core.files(purpose, mime, content, sha256, size_bytes, is_encrypted, uploaded_kind, uploaded_by) values ('identity', 'application/octet-stream', p_content, sha256(p_content), length(p_content), true, 'request', r.id) returning id into v;
  return v;
end $$;

create or replace function api.request_closure(p_reason text) returns jsonb
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
begin
  perform auth.use_pin_proof('close_account', null);
  insert into core.closure_requests(account_id, reason) values (api.me_id(), left(p_reason, 500)) on conflict (account_id) where status = 'open' do nothing;
  perform core.alert('info', 'closure_request', 'طلب توقف عن استخدام حساب', jsonb_build_object('account_id', api.me_id()), 'support', 'closure:' || api.me_id());
  return jsonb_build_object('ok', true, 'blockers', core.closure_blockers(api.me_id()));
end $$;
create or replace function api.withdraw_closure() returns void
  language sql volatile security definer set search_path = pg_catalog, pg_temp as $$ update core.closure_requests set status = 'withdrawn', closed_at = clock_timestamp() where account_id = api.me_id() and status = 'open' $$;

-- صاحب حساب لا يستطيع الدخول: يحمّد حسابه نفسه فوراً من أي جهاز يعمل
create or replace function api.freeze_me() returns jsonb
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
begin
  perform core.restrict_account(api.me_id(), 'MONEY', 'self_frozen', interval '30 days', 'بطلب صاحبه');
  perform core.alert('warning', 'self_frozen', 'صاحب حساب جمّد حسابه', jsonb_build_object('account_id', api.me_id()), 'support', 'frozen:' || api.me_id());
  return core.me_card(api.me_id());
end $$;

------------------------------------------------------------------ الشبكة: كل استعلام يمر بفحص السلسلة في القاعدة
create or replace function api.create_child(p_kind text, p_name text, p_phone text, p_district bigint) returns jsonb
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare a core.accounts; v bigint; v_ability text := case p_kind when 'agent' then 'ADD_AGENT' when 'subagent' then 'ADD_SUBAGENT' when 'pos' then 'ADD_POS' end;
begin
  if v_ability is null then perform core.fail('parent_kind_not_allowed'); end if;
  perform auth.use_pin_proof('add_child', null);
  a := core.assert_can_operate(api.me_id(), v_ability, '{}');
  v := core.create_account(p_kind, a.region_id, p_district, a.id, p_name, p_phone);
  return core.child_card(v, a.id);
end $$;
-- ما يراه من فوق حساب عنه. والعميل الذي سجّله الوكيل: اسم ورقم وآخر خانات جواله فقط (ق70)
create or replace function core.child_card(p_account bigint, p_viewer bigint) returns jsonb
  language sql stable security definer set search_path = pg_catalog, pg_temp as $$
  select jsonb_build_object('id', c.id, 'account_no', c.account_no, 'kind', c.kind, 'kind_label', k.label, 'name', c.name, 'name_verified', c.name_verified, 'status', c.status, 'activated', c.activated_at is not null,
      'inactive', core.is_inactive(c.last_operation_at, c.created_at), 'hidden', coalesce(h.is_hidden, false), 'hidden_at', h.hidden_at, 'depth', x.depth, 'last_operation_at', c.last_operation_at)
    || case when x.depth is not null then jsonb_build_object('phone', c.phone, 'available', ledger.balance('customer_available', c.currency, c.id), 'parent_id', c.parent_id, 'level', c.level)
            else jsonb_build_object('phone', core.mask_phone(c.phone)) end
    from core.accounts c join core.account_kinds k on k.code = c.kind left join core.account_ancestors x on x.account_id = c.id and x.ancestor_id = p_viewer
    left join core.hidden_accounts h on h.owner_id = p_viewer and h.account_id = c.id where c.id = p_account $$;
create or replace function core.can_see(p_viewer bigint, p_account bigint) returns boolean
  language sql stable security definer set search_path = pg_catalog, pg_temp as $$
  select exists (select 1 from core.account_ancestors where account_id = p_account and ancestor_id = p_viewer) or exists (select 1 from core.accounts where id = p_account and referrer_id = p_viewer) $$;
create or replace function api.network(p_hidden boolean, p_search text, p_after bigint, p_limit int default 50) returns jsonb
  language sql stable security definer set search_path = pg_catalog, pg_temp as $$
  select coalesce(jsonb_agg(core.child_card(x.id, api.me_id()) order by x.id), '[]') from (
    select c.id from core.accounts c left join core.hidden_accounts h on h.owner_id = api.me_id() and h.account_id = c.id
     where core.can_see(api.me_id(), c.id) and coalesce(h.is_hidden, false) = coalesce(p_hidden, false) and (p_after is null or c.id > p_after)
       and (coalesce(p_search,'') = '' or c.account_no = p_search or c.name ilike '%' || replace(replace(p_search,'%',''),'_','') || '%')
     order by c.id limit least(greatest(coalesce(p_limit,50),1),200)) x $$;
create or replace function api.child(p_account bigint) returns jsonb
  language plpgsql stable security definer set search_path = pg_catalog, pg_temp as $$
begin
  if not core.can_see(api.me_id(), p_account) then perform core.fail('not_in_network'); end if;
  return core.child_card(p_account, api.me_id());
end $$;
create or replace function api.set_hidden(p_accounts bigint[], p_hidden boolean) returns jsonb
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare v_me bigint := api.me_id(); x bigint; v_recent int := 0;
begin
  if not core.has_ability(v_me, 'HIDE_ACCOUNTS') then perform core.fail('ability_missing'); end if;
  foreach x in array p_accounts loop
    if not core.can_see(v_me, x) then perform core.fail('not_in_network'); end if;
    insert into core.hidden_accounts(owner_id, account_id, is_hidden) values (v_me, x, p_hidden)
      on conflict (owner_id, account_id) do update set is_hidden = excluded.is_hidden, hidden_at = case when excluded.is_hidden then now() else core.hidden_accounts.hidden_at end, shown_at = case when excluded.is_hidden then null else now() end, version = core.hidden_accounts.version + 1;
    if (select last_operation_at from core.accounts where id = x) > now() - interval '30 days' then v_recent := v_recent + 1; end if;
  end loop;
  return jsonb_build_object('ok', true, 'recently_active', v_recent);
end $$;
-- من أوقف الحساب، أو من هو أعلى منه، وحده يرفع إيقافه
create or replace function api.set_child_status(p_account bigint, p_active boolean, p_reason text) returns jsonb
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare v_me bigint := api.me_id(); c core.accounts; v_depth smallint; v_rank smallint;
begin
  perform auth.use_pin_proof('child_status', p_account);
  perform core.assert_can_operate(v_me, 'SUSPEND_CHILD', '{}');
  select depth into v_depth from core.account_ancestors where account_id = p_account and ancestor_id = v_me;
  if v_depth is null then perform core.fail('not_in_network'); end if;
  select * into c from core.accounts where id = p_account for no key update;
  -- الرتبة: عمق من أوقفه من جهة القمة. كلما صغرت كان أعلى. والإدارة صفر
  select count(*) + 1 into v_rank from core.account_ancestors where account_id = v_me;
  if p_active then
    if c.status <> 'suspended' then perform core.fail('status_unchanged'); end if;
    if c.suspended_by_rank < v_rank then perform core.fail('suspended_by_higher'); end if;
    perform core.set_account_status(p_account, 'active', p_reason);
  else perform core.set_account_status(p_account, 'suspended', p_reason, v_rank, v_me); end if;
  return core.child_card(p_account, v_me);
end $$;
create or replace function api.invite(p_code text) returns jsonb
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare a core.accounts := core.assert_can_operate(api.me_id(), 'INVITE', '{}'); i core.invites;
begin
  select * into i from core.invites where account_id = a.id and expires_at > now() + interval '1 day' order by expires_at desc limit 1;
  if i.code is null then insert into core.invites(code, account_id, expires_at) values (p_code, a.id, now() + interval '30 days') returning * into i; end if;
  return jsonb_build_object('code', i.code, 'expires_at', i.expires_at);
end $$;

-- كشف الحساب: كل حركة ورصيده بعدها، من الدفتر نفسه
create or replace function api.statement(p_kind text, p_from date, p_to date, p_before bigint, p_limit int default 50) returns jsonb
  language sql stable security definer set search_path = pg_catalog, pg_temp as $$ select ledger.statement(api.me_id(), p_kind, p_from, p_to, p_before, p_limit) $$;
create or replace function ledger.statement(p_account bigint, p_kind text, p_from date, p_to date, p_before bigint, p_limit int) returns jsonb
  language sql stable security definer set search_path = pg_catalog, pg_temp as $$
  select coalesce(jsonb_agg(jsonb_build_object('id', x.id, 'at', x.posted_at, 'operation', x.operation, 'document_type', x.document_type, 'document_id', x.document_id, 'code', x.code, 'title', x.title, 'reversal', x.reversal,
      'in', x.credit, 'out', x.debit, 'after', x.balance_after, 'currency', x.currency, 'kind', x.kind) order by x.id desc), '[]')
    from (select l.id, e.posted_at, e.operation, e.document_type, e.document_id, e.code, t.title, e.reverses_id is not null as reversal, l.credit, l.debit, l.balance_after, e.currency, a.kind
            from ledger.ledger_accounts a join ledger.ledger_lines l on l.ledger_account_id = a.id join ledger.ledger_entries e on e.id = l.entry_id join ledger.journal_templates t on t.code = e.code
           where a.account_id = p_account and a.kind = coalesce(p_kind, 'customer_available') and (p_from is null or e.day >= p_from) and (p_to is null or e.day <= p_to) and (p_before is null or l.id < p_before)
           order by l.id desc limit least(greatest(coalesce(p_limit,50),1),500)) x $$;

------------------------------------------------------------------ أعمال دورية للمهام
create or replace function worker.cleanup() returns jsonb
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare a int; b int; c int; d int; v_keep interval := greatest(core.setting_interval('sync.keep_events'), interval '7 days');
begin
  if session_user <> 'asas_worker' and (auth.current_actor()).kind not in ('dba','migrator') then perform core.fail('permission_denied'); end if;
  delete from auth.rate_buckets where expires_at < clock_timestamp(); get diagnostics a = row_count;
  update auth.onboarding_requests set status = 'expired' where status in ('open','verified') and expires_at <= clock_timestamp(); get diagnostics b = row_count;
  -- أحداث المزامنة القديمة: يُرفع أقدم رقم أولاً، فلا يظن جوال أنه لم يفته شيء
  with old as (select account_id, max(seq) m from sync.account_events where created_at < clock_timestamp() - v_keep group by 1)
  update sync.account_sync_state s set oldest_seq = o.m + 1 from old o where s.account_id = o.account_id;
  delete from sync.account_events e using sync.account_sync_state s where s.account_id = e.account_id and e.seq < s.oldest_seq; get diagnostics c = row_count;
  update sync.catalog_state set oldest_seq = coalesce((select max(seq) + 1 from sync.catalog_events where created_at < clock_timestamp() - v_keep), oldest_seq) where id = 1;
  delete from sync.catalog_events where seq < (select oldest_seq from sync.catalog_state where id = 1); get diagnostics d = row_count;
  delete from jobs.queue where done_at < clock_timestamp() - interval '30 days';
  perform auth.expire_recoveries();
  delete from auth.acting;
  -- انتهاء وثيقة هوية يعيد الحساب إلى حدود المستوى الأول
  update core.accounts x set level = 1, name_verified = false where level = 2 and exists (select 1 from core.identity_documents i where i.account_id = x.id and i.status = 'approved' and i.expires_on < core.business_day())
     and not exists (select 1 from core.identity_documents i where i.account_id = x.id and i.status = 'approved' and (i.expires_on is null or i.expires_on >= core.business_day()));
  update core.identity_documents set status = 'expired' where status = 'approved' and expires_on < core.business_day();
  return jsonb_build_object('rate', a, 'requests', b, 'events', c, 'catalog', d);
end $$;

-- الطابور: يأخذ خادم المهام مهمة واحدة بقفلها، ولا يشغّل كوداً مكتوباً فيها
create or replace function worker.take_job(p_name text, p_seconds int default 120) returns jsonb
  language sql volatile security definer set search_path = pg_catalog, pg_temp as $$
  update jobs.queue set locked_until = clock_timestamp() + make_interval(secs => p_seconds), locked_by = p_name, attempts = attempts + 1
   where id = (select id from jobs.queue where done_at is null and run_at <= clock_timestamp() and (locked_until is null or locked_until < clock_timestamp()) order by run_at, id limit 1 for update skip locked)
  returning jsonb_build_object('id', id, 'kind', kind, 'document_id', document_id, 'attempts', attempts) $$;
create or replace function worker.finish_job(p_id bigint, p_error text default null, p_retry_in int default null) returns void
  language sql volatile security definer set search_path = pg_catalog, pg_temp as $$
  update jobs.queue set done_at = case when p_retry_in is null then clock_timestamp() end, run_at = case when p_retry_in is not null then clock_timestamp() + make_interval(secs => p_retry_in) else run_at end,
         locked_until = null, last_error = left(p_error, 500) where id = p_id $$;
create or replace function worker.notification(p_id bigint) returns jsonb
  language sql stable security definer set search_path = pg_catalog, pg_temp as $$
  select jsonb_build_object('id', n.id, 'tokens', (select coalesce(jsonb_agg(push_token), '[]') from auth.devices where account_id = n.account_id and status = 'active' and push_token is not null)) from core.notifications n where n.id = p_id $$;
create or replace function worker.notification_pushed(p_id bigint) returns void
  language sql volatile security definer set search_path = pg_catalog, pg_temp as $$ update core.notifications set pushed_at = clock_timestamp() where id = p_id $$;
create or replace function worker.sms(p_id bigint) returns jsonb
  language sql stable security definer set search_path = pg_catalog, pg_temp as $$ select jsonb_build_object('id', id, 'phone', phone, 'sealed', encode(sealed_body, 'base64'), 'status', status, 'purpose', purpose, 'attempts', attempts) from core.sms_messages where id = p_id $$;
create or replace function worker.sms_result(p_id bigint, p_status text, p_ref text, p_error text) returns void
  language sql volatile security definer set search_path = pg_catalog, pg_temp as $$
  update core.sms_messages set status = p_status, provider_ref = coalesce(p_ref, provider_ref), last_error = left(p_error, 300), attempts = attempts + 1, sent_at = case when p_status in ('sent','delivered') then clock_timestamp() end,
         sealed_body = case when p_status in ('sent','delivered') then '\x00'::bytea else sealed_body end where id = p_id $$;
