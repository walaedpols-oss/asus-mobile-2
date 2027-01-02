-- الحسابات والشبكة: الأنواع، والأرقام الثابتة، والحالات، والحدود، والإخفاء. ولا يُحذف أي حساب (ق59).

create table core.account_kinds (
  code          text primary key check (code in ('customer','distributor','agent','subagent','pos','merchant')),
  label         text not null,
  parent_kinds  text[] not null default '{}',   -- من يجوز أن يكون فوقه. الفارغ: الإدارة وحدها
  is_network    boolean not null,
  is_seller     boolean not null,               -- يبيع لزبائنه
  max_devices   smallint not null check (max_devices between 1 and 10),
  sort          smallint not null
);

-- عشرة أرقام تبدأ بـ 1، وآخر خانة تكشف كل خطأ في خانة واحدة وكل تبديل لخانتين متجاورتين (خوارزمية Damm)
create function core.damm_digit(p_digits text) returns smallint
  language plpgsql immutable strict set search_path = pg_catalog, pg_temp as $$
declare
  t constant text := '0317598642' || '7092154863' || '4206871359' || '1750983426' || '6123045978'
                  || '3674209581' || '5869720134' || '8945362017' || '9438617205' || '2581436790';
  s int := 0; c text;
begin
  if p_digits !~ '^[0-9]+$' then return null; end if;
  foreach c in array regexp_split_to_array(p_digits, '') loop
    s := substr(t, s * 10 + c::int + 1, 1)::int;
  end loop;
  return s;
end $$;

create function core.account_no_valid(p_no text) returns boolean
  language sql immutable set search_path = pg_catalog, pg_temp as $$
  select coalesce(p_no ~ '^1[0-9]{9}$' and core.damm_digit(p_no) = 0, false) $$;

create sequence core.account_no_seq as bigint start 1 increment 1 minvalue 1 maxvalue 99999999;

create function core.next_account_no() returns text
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare b text;
begin
  -- الترتيب مبعثر بتحويل لا يتكرر، فلا يكشف رقم الحساب عدد الحسابات
  b := '1' || lpad(((nextval('core.account_no_seq') * 48271 + 30927113) % 100000000)::text, 8, '0');
  return b || core.damm_digit(b)::text;
end $$;

create table core.accounts (
  id             bigint generated always as identity primary key,
  account_no     text not null unique check (core.account_no_valid(account_no)),
  kind           text not null references core.account_kinds on delete restrict,
  region_id      bigint not null references core.regions on delete restrict,
  district_id    bigint not null references core.districts on delete restrict,
  currency       text not null references core.currencies on delete restrict,
  parent_id      bigint references core.accounts on delete restrict,
  referrer_id    bigint references core.accounts on delete restrict,   -- الوكيل الذي سجّل العميل، للعمولة فقط
  level          smallint not null default 1 check (level between 1 and 3),
  status         text not null default 'active' check (status in ('active','restricted','suspended','closed')),
  name           text not null check (length(btrim(name)) between 3 and 80),
  name_verified  boolean not null default false,
  name_changed_at timestamptz,
  phone          text check (phone ~ '^7[0-9]{8}$'),
  phone_verified boolean not null default false,
  activated_at   timestamptz,
  last_operation_at timestamptz,
  suspended_by_rank smallint,     -- من أوقفه: 0 الإدارة، وإلا عمق من أوقفه في الشبكة
  suspended_by_account bigint references core.accounts on delete restrict,
  created_by     text not null,
  created_at     timestamptz not null default now(),
  updated_at     timestamptz not null default now(),
  check (parent_id is distinct from id),
  check (kind <> 'customer' or parent_id is null),
  check (referrer_id is null or kind = 'customer'),
  check (phone is not null or not phone_verified)
);
-- حساب عامل واحد لكل رقم مؤكد في كل منطقة ونوع استخدام (ق78)
create unique index accounts_verified_phone on core.accounts (region_id, phone) where phone_verified and status in ('active','restricted');
create index accounts_phone on core.accounts (phone);
create index accounts_parent on core.accounts (parent_id);
create index accounts_referrer on core.accounts (referrer_id);
create index accounts_region_kind on core.accounts (region_id, kind, status);

-- سلسلة من فوق كل حساب. يكتبها مشغّل وحده
create table core.account_ancestors (
  account_id  bigint not null references core.accounts on delete restrict,
  ancestor_id bigint not null references core.accounts on delete restrict,
  depth       smallint not null check (depth between 1 and 6),
  primary key (account_id, ancestor_id)
);
create index account_ancestors_down on core.account_ancestors (ancestor_id, depth, account_id);

create function core.in_network(p_root bigint, p_account bigint) returns boolean
  language sql stable security definer set search_path = pg_catalog, pg_temp as $$
  select p_root = p_account or exists (select 1 from core.account_ancestors where account_id = p_account and ancestor_id = p_root) $$;

create function core.guard_account() returns trigger
  language plpgsql security definer set search_path = pg_catalog, pg_temp as $$
declare k core.account_kinds; p core.accounts; r core.regions;
begin
  if tg_op = 'UPDATE' then
    if new.account_no is distinct from old.account_no or new.id is distinct from old.id or new.created_at is distinct from old.created_at then
      perform core.fail('account_identity_fixed');
    end if;
    new.updated_at := now();
  end if;
  select * into k from core.account_kinds where code = new.kind;
  if tg_op = 'INSERT' or new.region_id is distinct from old.region_id then
    select * into r from core.regions where id = new.region_id;
    if tg_op = 'INSERT' and new.currency is distinct from r.currency then perform core.fail('account_currency_mismatch'); end if;
    if tg_op = 'UPDATE' then new.currency := r.currency; end if;
  end if;
  if new.parent_id is not null and (tg_op = 'INSERT' or new.parent_id is distinct from old.parent_id or new.region_id is distinct from old.region_id or new.kind is distinct from old.kind) then
    select * into p from core.accounts where id = new.parent_id;
    if not (p.kind = any (k.parent_kinds)) then perform core.fail('parent_kind_not_allowed', new.kind || '<' || p.kind); end if;
    if p.region_id <> new.region_id then perform core.fail('network_single_region'); end if;
    if tg_op = 'UPDATE' and core.in_network(new.id, new.parent_id) then perform core.fail('network_cycle'); end if;
  end if;
  if new.parent_id is null and new.kind in ('subagent','pos') then perform core.fail('parent_required', new.kind); end if;
  return new;
end $$;
create trigger guard_account before insert or update on core.accounts for each row execute function core.guard_account();

create function core.sync_ancestors() returns trigger
  language plpgsql security definer set search_path = pg_catalog, pg_temp as $$
declare v_below bigint[];
begin
  if tg_op = 'UPDATE' and new.parent_id is not distinct from old.parent_id then return null; end if;
  select array_agg(account_id) into v_below from core.account_ancestors where ancestor_id = new.id;
  v_below := array_append(coalesce(v_below, '{}'), new.id);
  -- يُزال من فوق هذا الحساب عنه وعمّن تحته، وتبقى علاقاتهم فيما بينهم
  delete from core.account_ancestors a
   where a.account_id = any (v_below)
     and a.ancestor_id <> all (v_below);
  if new.parent_id is not null then
    insert into core.account_ancestors(account_id, ancestor_id, depth)
    select b.account_id, u.ancestor_id, b.d + u.d + 1
      from (select new.id as account_id, 0 as d union all select account_id, depth from core.account_ancestors where ancestor_id = new.id) b
      cross join (select new.parent_id as ancestor_id, 0 as d union all select ancestor_id, depth from core.account_ancestors where account_id = new.parent_id) u;
  end if;
  return null;
end $$;
create trigger sync_ancestors after insert or update of parent_id on core.accounts for each row execute function core.sync_ancestors();

-- لا يحذف صفَّ حساب أحد: لا أمر مباشر، ولا حذف متسلسل، ولا مهمة (ق59)
create function core.forbid_account_delete() returns trigger
  language plpgsql set search_path = pg_catalog, pg_temp as $$
begin
  raise exception using errcode = 'AS001', message = 'account_delete_forbidden', detail = tg_table_schema || '.' || tg_table_name;
end $$;
create trigger no_delete   before delete   on core.accounts for each row       execute function core.forbid_account_delete();
create trigger no_truncate before truncate on core.accounts for each statement execute function core.forbid_account_delete();

------------------------------------------------------------------ الحالات، وتاريخها للإضافة فقط
create table core.account_status_events (
  id          bigint generated always as identity primary key,
  account_id  bigint not null references core.accounts on delete restrict,
  old_status  text,
  new_status  text not null,
  reason      text not null,
  until       timestamptz,
  actor       text not null,
  at          timestamptz not null default clock_timestamp()
);
create index account_status_events_account on core.account_status_events (account_id, id);
create trigger append_only before update or delete on core.account_status_events for each row execute function core.forbid_change();

-- «مقيّد مؤقتاً»: منع أمور محددة حتى وقت محدد
create table core.account_restrictions (
  id          bigint generated always as identity primary key,
  account_id  bigint not null references core.accounts on delete restrict,
  scope       text not null check (scope in ('ALL','MONEY','ORD','TRF','TOP','CASH','RECEIVE','LOGIN')),
  reason_code text not null,
  note        text,
  starts_at   timestamptz not null default now(),
  ends_at     timestamptz not null,
  lifted_at   timestamptz,
  lifted_by   text,
  actor       text not null,
  check (ends_at > starts_at)
);
create index account_restrictions_live on core.account_restrictions (account_id, ends_at) where lifted_at is null;

create function core.is_restricted(p_account bigint, p_scopes text[]) returns boolean
  language sql stable security definer set search_path = pg_catalog, pg_temp as $$
  select exists (select 1 from core.account_restrictions
                  where account_id = p_account and lifted_at is null and starts_at <= now() and ends_at > now()
                    and scope = any (p_scopes || array['ALL'])) $$;

create table core.account_parent_events (
  id             bigint generated always as identity primary key,
  account_id     bigint not null references core.accounts on delete restrict,
  old_parent_id  bigint references core.accounts on delete restrict,
  new_parent_id  bigint references core.accounts on delete restrict,
  actor          text not null,
  reason         text not null,
  at             timestamptz not null default clock_timestamp()
);
create trigger append_only before update or delete on core.account_parent_events for each row execute function core.forbid_change();

-- خزانة القيم الشخصية السابقة. سجل التدقيق يشير إلى رقم القيمة ولا يكتبها،
-- فإن قرر المالك إخفاء بيان محدد بأمر قانوني (ق69) اختفى هو وحده من كل مكان وبقي السجل كاملاً.
create table core.personal_values (
  id          bigint generated always as identity primary key,
  account_id  bigint not null references core.accounts on delete restrict,
  field       text not null check (field in ('name','phone','bank_account','identity_no','email')),
  value       text,
  recorded_at timestamptz not null default clock_timestamp(),
  hidden_at   timestamptz,
  hidden_by_decision bigint,
  check ((value is null) = (hidden_at is not null))
);
create index personal_values_account on core.personal_values (account_id, field);

------------------------------------------------------------------ إخفاء الحسابات: ترتيب لقائمة صاحبها فقط (م138، م139)
create table core.hidden_accounts (
  owner_id   bigint not null references core.accounts on delete restrict,
  account_id bigint not null references core.accounts on delete restrict,
  hidden_at  timestamptz not null default now(),
  shown_at   timestamptz,
  is_hidden  boolean not null default true,
  version    bigint not null default 1,
  primary key (owner_id, account_id)
);

------------------------------------------------------------------ الصلاحيات والحدود: للنوع كله، أو لحساب واحد. والأدق يغلب
create table core.abilities (
  code  text primary key check (code ~ '^[A-Z_]{3,30}$'),
  label text not null
);
create table core.kind_abilities (
  kind    text not null references core.account_kinds on delete restrict,
  ability text not null references core.abilities on delete restrict,
  allowed boolean not null,
  primary key (kind, ability)
);
create table core.account_abilities (
  account_id bigint not null references core.accounts on delete restrict,
  ability    text not null references core.abilities on delete restrict,
  allowed    boolean not null,
  primary key (account_id, ability)
);
create function core.has_ability(p_account bigint, p_ability text) returns boolean
  language sql stable security definer set search_path = pg_catalog, pg_temp as $$
  select coalesce(
    (select allowed from core.account_abilities where account_id = p_account and ability = p_ability),
    (select k.allowed from core.kind_abilities k join core.accounts a on a.kind = k.kind where a.id = p_account and k.ability = p_ability),
    false) $$;

create table core.limit_types (
  code        text primary key check (code ~ '^[A-Z_]{3,40}$'),
  label       text not null,
  unit        text not null check (unit in ('amount','count')),
  missing_means text not null check (missing_means in ('deny','unlimited')),
  sort        smallint not null default 100
);
create table core.limits (
  id          bigint generated always as identity primary key,
  limit_code  text not null references core.limit_types on delete restrict,
  currency    text not null references core.currencies on delete restrict,
  account_id  bigint references core.accounts on delete restrict,
  kind        text references core.account_kinds on delete restrict,
  level       smallint check (level between 1 and 3),
  region_id   bigint references core.regions on delete restrict,
  value       bigint not null check (value >= 0),
  updated_at  timestamptz not null default now(),
  unique nulls not distinct (limit_code, currency, account_id, kind, level, region_id),
  check (account_id is null or (kind is null and level is null and region_id is null))
);
-- الترتيب: الحساب نفسه، ثم النوع والمستوى والمنطقة، ثم ما هو أعم. والغائب: إما رفض أو بلا حد، حسب نوع الحد
create function core.limit_for(p_account bigint, p_code text, p_currency text) returns bigint
  language sql stable security definer set search_path = pg_catalog, pg_temp as $$
  with a as (select * from core.accounts where id = p_account)
  select coalesce(
    (select l.value from core.limits l, a
      where l.limit_code = p_code and l.currency = p_currency
        and (l.account_id = a.id or (l.account_id is null
             and (l.kind is null or l.kind = a.kind) and (l.level is null or l.level = a.level) and (l.region_id is null or l.region_id = a.region_id)))
      order by (l.account_id is not null) desc, (l.kind is not null) desc, (l.level is not null) desc, (l.region_id is not null) desc limit 1),
    (select case missing_means when 'deny' then 0 else 9223372036854775807 end from core.limit_types where code = p_code)) $$;

------------------------------------------------------------------ الهوية، والاتفاقات، والموافقة على الشروط
create table core.identity_documents (
  id            bigint generated always as identity primary key,
  account_id    bigint not null references core.accounts on delete restrict,
  doc_type      text not null check (doc_type in ('national_id','passport','family_card','commercial_register','other')),
  sealed_number bytea not null,            -- مختوم بمفتاح عام. يُفك في اللوحة لمن خُوّل وحده
  number_hash   bytea not null,            -- بصمة بمفتاح خارج القاعدة: تمنع توثيق حسابين من النوع نفسه بهوية واحدة
  front_file_id bigint references core.files on delete restrict,
  back_file_id  bigint references core.files on delete restrict,
  expires_on    date,
  status        text not null default 'submitted' check (status in ('submitted','approved','rejected','expired')),
  reviewed_by   text,
  reviewed_at   timestamptz,
  review_note   text,
  created_at    timestamptz not null default now()
);
create index identity_documents_account on core.identity_documents (account_id, status);

create table core.account_agreements (
  id          bigint generated always as identity primary key,
  account_id  bigint not null references core.accounts on delete restrict,
  reference   text not null,
  signed_on   date not null,
  file_id     bigint references core.files on delete restrict,
  recorded_by text not null,
  created_at  timestamptz not null default now(),
  ended_at    timestamptz
);

create table core.terms_versions (
  id           bigint generated always as identity primary key,
  kind         text not null check (kind in ('terms','privacy')),
  version      integer not null,
  body         text not null,
  is_material  boolean not null default true,
  published_at timestamptz,
  created_at   timestamptz not null default now(),
  unique (kind, version)
);
create table core.consents (
  account_id  bigint not null references core.accounts on delete restrict,
  terms_id    bigint not null references core.terms_versions on delete restrict,
  device_id   bigint,
  accepted_at timestamptz not null default clock_timestamp(),
  primary key (account_id, terms_id)
);
create trigger append_only before update or delete on core.consents for each row execute function core.forbid_change();

-- لا ينفذ العميل عملية مالية قبل موافقته على آخر نسخة جوهرية منشورة من كل مستند (م118)
create function core.has_consented(p_account bigint) returns boolean
  language sql stable security definer set search_path = pg_catalog, pg_temp as $$
  select not exists (
    select 1 from (
      select distinct on (kind) id from core.terms_versions
       where published_at is not null and published_at <= now() and is_material order by kind, version desc) t
    where not exists (select 1 from core.consents c join core.terms_versions v on v.id = c.terms_id
                       join core.terms_versions m on m.id = t.id
                      where c.account_id = p_account and v.kind = m.kind and v.version >= m.version)) $$;

------------------------------------------------------------------ أسماء لا تُقبل: ما يشبه المنصة أو الإدارة أو بنكاً أو شركة اتصالات
create table core.reserved_names (
  pattern    text primary key,
  created_at timestamptz not null default now()
);
-- توحيد الحروف المتشابهة والتشكيل والمسافات قبل المقارنة
create function core.normalize_name(p text) returns text
  language sql immutable set search_path = pg_catalog, pg_temp as $$
  select regexp_replace(
    translate(lower(normalize(coalesce(p,''), nfkd)),
      'أإآٱىئيؤةڤگكپچ0135$@|',
      'اااايييوهفككبجoiessal'),
    '[^a-zء-غف-ي]', '', 'g') $$;
create function core.name_is_reserved(p_name text) returns boolean
  language sql stable security definer set search_path = pg_catalog, pg_temp as $$
  select exists (select 1 from core.reserved_names r
                  where core.normalize_name(p_name) like '%' || core.normalize_name(r.pattern) || '%'
                    and length(core.normalize_name(r.pattern)) >= 3) $$;

------------------------------------------------------------------ التسجيل: الطلب ليس حساباً، وينتهي بعد 24 ساعة بلا رقم
create table core.invites (
  code        text primary key check (code ~ '^[A-HJ-NP-Z2-9]{8}$'),
  account_id  bigint not null references core.accounts on delete restrict,
  expires_at  timestamptz not null,
  created_at  timestamptz not null default now()
);
create table core.registration_requests (
  id            bigint generated always as identity primary key,
  purpose       text not null check (purpose in ('customer','activation')),
  account_id    bigint references core.accounts on delete restrict,     -- عند تفعيل حساب أضافته الإدارة أو من فوقه
  phone         text not null check (phone ~ '^7[0-9]{8}$'),
  name          text,
  district_id   bigint references core.districts on delete restrict,
  invite_code   text references core.invites on delete restrict,
  device_public_key text not null,
  device_name   text not null,
  device_fingerprint text not null,
  phone_verified boolean not null default false,
  approved_by   text,                                                   -- رمز الطلب الظاهر على جوال العميل، أدخله وكيل أو موظف
  status        text not null default 'open' check (status in ('open','verified','completed','expired','cancelled')),
  expires_at    timestamptz not null default now() + interval '24 hours',
  created_at    timestamptz not null default now(),
  completed_account_id bigint references core.accounts on delete restrict
);
create index registration_requests_open on core.registration_requests (phone, status);
