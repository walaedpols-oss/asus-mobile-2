-- الأساس: أخطاء المنصة، وحالتها وقفلها العام، والعملات، والمناطق، والإعدادات، والقرارات المعلقة، والملفات.

-- كل رفض مقصود يخرج بالرمز AS001، واسم السبب في نص الخطأ. والنص العربي في server/lang/ar/errors.php
create function core.fail(p_code text, p_detail text default null) returns void
  language plpgsql set search_path = pg_catalog, pg_temp as $$
begin
  raise exception using errcode = 'AS001', message = p_code, detail = coalesce(p_detail, '');
end $$;

create function core.require(p_ok boolean, p_code text, p_detail text default null) returns void
  language plpgsql set search_path = pg_catalog, pg_temp as $$
begin
  if p_ok is not true then
    raise exception using errcode = 'AS001', message = p_code, detail = coalesce(p_detail, '');
  end if;
end $$;

-- اليوم المحاسبي بتوقيت عدن، من منتصف الليل إلى منتصف الليل (ق46)
create function core.business_day(p_at timestamptz default clock_timestamp()) returns date
  language sql immutable set search_path = pg_catalog, pg_temp as $$ select (p_at at time zone 'Asia/Aden')::date $$;

create function core.forbid_change() returns trigger
  language plpgsql set search_path = pg_catalog, pg_temp as $$
begin
  raise exception using errcode = 'AS001', message = 'append_only', detail = tg_table_schema || '.' || tg_table_name || ' ' || tg_op;
end $$;

------------------------------------------------------------------ العملات
create table core.currencies (
  code         text primary key check (code ~ '^[A-Z]{3}(-[A-Z])?$'),
  name         text not null,
  symbol       text not null,
  minor_digits smallint not null default 2 check (minor_digits between 0 and 4),
  sort         smallint not null default 100,
  is_active    boolean not null default true,
  created_at   timestamptz not null default now()
);

------------------------------------------------------------------ المناطق والمحافظات والمديريات
create table core.regions (
  id          bigint generated always as identity primary key,
  code        text not null unique check (code ~ '^[a-z][a-z0-9_]{1,30}$'),
  name        text not null unique,
  currency    text not null references core.currencies on delete restrict,
  -- المنطقة الجديدة تبدأ متوقفة حتى تكتمل شروطها الأربعة
  is_active   boolean not null default false,
  legal_opinion_covers boolean not null default false,
  sort        smallint not null default 100,
  created_at  timestamptz not null default now()
);

create table core.governorates (
  id         bigint generated always as identity primary key,
  name       text not null unique,
  sort       smallint not null default 100,
  created_at timestamptz not null default now()
);

create table core.districts (
  id             bigint generated always as identity primary key,
  governorate_id bigint not null references core.governorates on delete restrict,
  name           text not null,
  is_active      boolean not null default true,
  created_at     timestamptz not null default now(),
  unique (governorate_id, name)
);

-- تتبع المديرية منطقة واحدة في كل وقت، من تاريخ مكتوب (ق45).
-- لا نهاية مكتوبة للفترة: تنتهي كل فترة ببداية التي بعدها، فلا يمكن أن تتداخل فترتان أصلاً.
create table core.district_regions (
  id          bigint generated always as identity primary key,
  district_id bigint not null references core.districts on delete restrict,
  region_id   bigint not null references core.regions on delete restrict,
  valid_from  timestamptz not null default now(),
  created_at  timestamptz not null default now(),
  unique (district_id, valid_from)
);
create trigger append_only before update or delete on core.district_regions for each row execute function core.forbid_change();

create function core.region_of_district(p_district bigint, p_at timestamptz default now()) returns bigint
  language sql stable security definer set search_path = pg_catalog, pg_temp as $$
  select region_id from core.district_regions
   where district_id = p_district and valid_from <= p_at
   order by valid_from desc limit 1 $$;

------------------------------------------------------------------ حالة المنصة والقفل العام
create table core.platform_state (
  id                 smallint primary key default 1 check (id = 1),
  environment        text not null check (environment in ('live','test')),
  general_lock_open  boolean not null default false,
  ever_opened        boolean not null default false,
  db_identity        text,
  opened_at          timestamptz,
  opened_by          text,
  closed_at          timestamptz,
  closed_reason      text,
  restore_nonce      text not null default replace(gen_random_uuid()::text, '-', ''),
  maintenance        boolean not null default false,
  maintenance_text   text,
  document_floor     bigint not null default 0,
  updated_at         timestamptz not null default now(),
  check (not general_lock_open or (ever_opened and db_identity is not null))
);
create trigger no_delete before delete on core.platform_state for each row execute function core.forbid_change();

-- هوية القاعدة: رقم تركيبها ورقم خطها الزمني. تتغير بعد أي استعادة، ولا تغيرها إعادة التشغيل
create function core.db_identity() returns text
  language sql volatile security definer set search_path = pg_catalog, pg_temp as $$
  select (select system_identifier::text from pg_control_system()) || ':' || substr(pg_walfile_name(pg_current_wal_lsn()), 1, 8) $$;

create function core.environment() returns text
  language sql stable security definer set search_path = pg_catalog, pg_temp as $$ select environment from core.platform_state where id = 1 $$;

-- open | closed | never_opened | identity_changed
create function core.general_lock_state() returns text
  language sql volatile security definer set search_path = pg_catalog, pg_temp as $$
  select case
    when not ever_opened then 'never_opened'
    when not general_lock_open then 'closed'
    when db_identity is distinct from core.db_identity() then 'identity_changed'
    else 'open' end
  from core.platform_state where id = 1 $$;

-- يمنع بدء أي عملية مالية جديدة ما لم يكن القفل العام مفتوحاً على هوية القاعدة الحالية
create function core.assert_general_lock_open() returns void
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare s text := core.general_lock_state();
begin
  if s is distinct from 'open' then perform core.fail('general_lock_closed', s); end if;
end $$;

-- إتمام ما بدأ قبل الإغلاق مسموح، إلا قبل أول فتح: لا قيد حقيقي إطلاقاً
create function core.assert_can_finish() returns void
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
begin
  if not (select ever_opened from core.platform_state where id = 1) then
    perform core.fail('general_lock_closed', 'never_opened');
  end if;
end $$;

------------------------------------------------------------------ الأقفال الفردية الأربعة، لكل منطقة وحدها
create table core.feature_locks (
  feature     text not null check (feature in ('TRF','TOP','XREG','CASH')),
  region_id   bigint not null references core.regions on delete restrict,
  is_open     boolean not null default false,
  opened_at   timestamptz,
  closed_at   timestamptz,
  reason      text,
  updated_at  timestamptz not null default now(),
  primary key (feature, region_id)
);
create trigger no_delete before delete on core.feature_locks for each row execute function core.forbid_change();

create function core.feature_open(p_feature text, p_region bigint) returns boolean
  language sql stable security definer set search_path = pg_catalog, pg_temp as $$
  select coalesce((select is_open from core.feature_locks where feature = p_feature and region_id = p_region), false) $$;

create function core.new_region_locks() returns trigger
  language plpgsql security definer set search_path = pg_catalog, pg_temp as $$
begin
  insert into core.feature_locks(feature, region_id, is_open, opened_at)
  select f, new.id, core.environment() is not distinct from 'test', case when core.environment() = 'test' then now() end
    from unnest(array['TRF','TOP','XREG','CASH']) f;
  return new;
end $$;
create trigger new_region_locks after insert on core.regions for each row execute function core.new_region_locks();

-- مستندات المراجعات التي يلزم تسجيلها قبل فتح أي قفل
create table core.review_documents (
  id          bigint generated always as identity primary key,
  kind        text not null check (kind in ('legal_general','commercial','legal_trf','legal_top','legal_xreg','legal_guarantee',
                'seller_contract','isolation_test','log_leak_test','security_scan','restore_drill','terms_approved','sms_provider_test')),
  title       text not null,
  issued_by   text not null,
  issued_on   date not null,
  region_id   bigint references core.regions on delete restrict,
  reference   text not null,
  file_id     bigint,
  notes       text,
  created_by  text not null,
  created_at  timestamptz not null default now(),
  revoked_at  timestamptz,
  revoked_reason text
);

------------------------------------------------------------------ القرارات التي تنتظر المالك أو المحامي
-- كل وظيفة يقوم سلوكها على قرار معلق تقرأ قرارها من هنا. والقيمة الأولى دائماً «متوقف».
create table core.decisions (
  code        text primary key check (code ~ '^Q[0-9]{1,3}$'),
  title       text not null,
  status      text not null check (status in ('approved','proposed','pending','superseded')),
  waits_for   text not null check (waits_for in ('owner','lawyer','none')),
  is_flag     boolean not null default false,   -- هل يقف عليه سلوك قابل للتشغيل والإيقاف
  enabled     boolean not null default false,
  enabled_at  timestamptz,
  note        text,
  updated_at  timestamptz not null default now()
);
create trigger no_delete before delete on core.decisions for each row execute function core.forbid_change();

create function core.decision_enabled(p_code text) returns boolean
  language sql stable security definer set search_path = pg_catalog, pg_temp as $$
  select coalesce((select enabled from core.decisions where code = p_code), false) $$;

------------------------------------------------------------------ المدد والحدود التي تضبطها الإدارة
create table core.settings (
  key         text primary key check (key ~ '^[a-z][a-z0-9_.]{2,80}$'),
  label       text not null,
  group_code  text not null,
  kind        text not null check (kind in ('integer','seconds','percent_bp','text','boolean','json')),
  value       jsonb not null,
  min_value   bigint,
  max_value   bigint,
  sensitive   boolean not null default false,   -- يلزم تغييره تأكيد خاص
  owner_only  boolean not null default false,
  decision    text references core.decisions on delete restrict,
  help        text,
  updated_at  timestamptz not null default now()
);
create trigger no_delete before delete on core.settings for each row execute function core.forbid_change();

create function core.check_setting() returns trigger
  language plpgsql set search_path = pg_catalog, pg_temp as $$
declare n bigint;
begin
  if tg_op = 'UPDATE' and (new.key, new.kind, new.min_value, new.max_value) is distinct from (old.key, old.kind, old.min_value, old.max_value) then
    perform core.fail('setting_bounds_fixed', new.key);
  end if;
  if new.kind in ('integer','seconds','percent_bp') then
    if jsonb_typeof(new.value) not in ('number','null') then perform core.fail('setting_invalid', new.key); end if;
    if jsonb_typeof(new.value) = 'number' then
      n := (new.value #>> '{}')::bigint;
      if (new.min_value is not null and n < new.min_value) or (new.max_value is not null and n > new.max_value) then
        perform core.fail('setting_out_of_range', new.key);
      end if;
    end if;
  elsif new.kind = 'text' and jsonb_typeof(new.value) not in ('string','null') then perform core.fail('setting_invalid', new.key);
  elsif new.kind = 'boolean' and jsonb_typeof(new.value) <> 'boolean' then perform core.fail('setting_invalid', new.key);
  end if;
  new.updated_at := now();
  return new;
end $$;
create trigger check_setting before insert or update on core.settings for each row execute function core.check_setting();

create function core.setting_int(p_key text) returns bigint
  language sql stable security definer set search_path = pg_catalog, pg_temp as $$
  select (value #>> '{}')::bigint from core.settings where key = p_key and jsonb_typeof(value) = 'number' $$;
create function core.setting_text(p_key text) returns text
  language sql stable security definer set search_path = pg_catalog, pg_temp as $$
  select value #>> '{}' from core.settings where key = p_key $$;
create function core.setting_bool(p_key text) returns boolean
  language sql stable security definer set search_path = pg_catalog, pg_temp as $$
  select coalesce((select value = 'true'::jsonb from core.settings where key = p_key), false) $$;
create function core.setting_interval(p_key text) returns interval
  language sql stable security definer set search_path = pg_catalog, pg_temp as $$
  select make_interval(secs => core.setting_int(p_key)) $$;

------------------------------------------------------------------ الملفات: صور المنتجات والإثباتات والفواتير والهويات، بعد إعادة معالجتها
create table core.files (
  id           bigint generated always as identity primary key,
  purpose      text not null check (purpose in ('product','brand','proof','invoice','statement','identity','agreement','legal','dispute','guarantee','other')),
  mime         text not null check (mime in ('image/webp','image/jpeg','image/png','application/pdf','application/octet-stream','text/csv')),
  content      bytea not null,
  sha256       bytea not null check (length(sha256) = 32),
  size_bytes   integer not null check (size_bytes > 0 and size_bytes <= 8388608),
  is_encrypted boolean not null default false,     -- مختوم بمفتاح عام خارج القاعدة (الهويات)
  original_name text,
  uploaded_kind text not null,
  uploaded_by  bigint,
  account_id   bigint,
  created_at   timestamptz not null default now(),
  check (purpose <> 'identity' or is_encrypted)
);
create index files_sha on core.files (purpose, sha256);
create trigger append_only before update or delete on core.files for each row execute function core.forbid_change();
alter table core.review_documents add foreign key (file_id) references core.files on delete restrict;
