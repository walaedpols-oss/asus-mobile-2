-- كشوف البنك، وتغذية الشركة FND، والإيداعات التي لم يُعرف صاحبها، وحسابات الإيداع المعروضة، والأخبار، والإصدارات.

create table core.deposit_accounts (
  id          bigint generated always as identity primary key,
  region_id   bigint not null references core.regions on delete restrict,
  money_id    bigint not null references treasury.money_accounts on delete restrict,
  note        text,
  is_active   boolean not null default true,
  sort        smallint not null default 100,
  created_at  timestamptz not null default now(),
  unique (region_id, money_id)
);

-- كشف البنك: يبدأ برصيد نهاية السابق، ويساوي مجموع سطوره الفرق بين الرصيدين (ق39)
create table treasury.bank_statements (
  id            bigint generated always as identity primary key,
  money_id      bigint not null references treasury.money_accounts on delete restrict,
  opening       bigint not null,
  closing       bigint not null,
  statement_at  timestamptz not null,            -- وقت الكشف نفسه، لا وقت رفعه
  file_id       bigint references core.files on delete restrict,
  lines_count   integer not null,
  reconciled_at timestamptz,                     -- كل سطوره مستخدمة أو مفسَّرة
  uploaded_kind text not null,
  uploaded_by   bigint not null,
  created_at    timestamptz not null default clock_timestamp(),
  unique (money_id, statement_at)
);
create trigger no_delete before delete on treasury.bank_statements for each row execute function core.forbid_change();

create table treasury.bank_statement_lines (
  id            bigint generated always as identity primary key,
  statement_id  bigint not null references treasury.bank_statements on delete restrict,
  money_id      bigint not null references treasury.money_accounts on delete restrict,
  line_no       integer not null,
  booked_at     timestamptz not null,
  amount        bigint not null check (amount <> 0),        -- موجب: دخل الحساب. سالب: خرج منه
  reference     text not null,
  description   text,
  -- كل سطر يُربط بمستند واحد فقط، أياً كان نوعه
  used_type     text,
  used_id       bigint,
  used_at       timestamptz,
  unique (statement_id, line_no),
  check ((used_type is null) = (used_id is null))
);
create index bank_statement_lines_ref on treasury.bank_statement_lines (money_id, reference);
create index bank_statement_lines_open on treasury.bank_statement_lines (money_id, booked_at) where used_type is null;
create trigger no_delete before delete on treasury.bank_statement_lines for each row execute function core.forbid_change();

create function treasury.guard_statement_line() returns trigger
  language plpgsql set search_path = pg_catalog, pg_temp as $$
begin
  if (new.statement_id, new.money_id, new.line_no, new.booked_at, new.amount, new.reference, new.description) is distinct from
     (old.statement_id, old.money_id, old.line_no, old.booked_at, old.amount, old.reference, old.description) then
    perform core.fail('statement_line_fixed');
  end if;
  return new;
end $$;
create trigger guard_line before update on treasury.bank_statement_lines for each row execute function treasury.guard_statement_line();

-- سجل كل ربط لسطر كشف وكل فك له. لا يُربط السطر بمستندين معاً، وهذا يفرضه الصف نفسه وقفله
create table treasury.unknown_deposits (
  id          bigint generated always as identity primary key,
  line_id     bigint not null references treasury.bank_statement_lines on delete restrict,
  amount      bigint not null check (amount > 0),
  currency    text not null references core.currencies on delete restrict,
  status      text not null default 'open' check (status in ('open','resolved','returned')),
  entry_id    bigint not null references ledger.ledger_entries on delete restrict,
  created_at  timestamptz not null default clock_timestamp(),
  resolved_at timestamptz,
  note        text
);
create unique index unknown_deposits_line on treasury.unknown_deposits (line_id) where status = 'open';

create sequence treasury.funding_seq as bigint start 1001;
create table treasury.company_fundings (
  id           bigint primary key default nextval('treasury.funding_seq'),
  account_id   bigint not null references core.accounts on delete restrict,
  region_id    bigint not null references core.regions on delete restrict,
  currency     text not null references core.currencies on delete restrict,
  amount       bigint not null check (amount > 0),
  money_id     bigint not null references treasury.money_accounts on delete restrict,
  reference    text not null check (length(btrim(reference)) between 2 and 60),
  deposited_on date not null,
  file_id      bigint references core.files on delete restrict,
  requested_by text not null check (requested_by in ('customer','staff')),
  client_key   text,
  line_id      bigint references treasury.bank_statement_lines on delete restrict,
  unknown_id   bigint references treasury.unknown_deposits on delete restrict,
  status       text not null default 'waiting' check (status in ('waiting','posted','rejected','cancelled')),
  note         text,
  entry_id     bigint references ledger.ledger_entries on delete restrict,
  cancelled_recovered bigint,
  cancelled_receivable bigint,
  created_at   timestamptz not null default clock_timestamp(),
  closed_at    timestamptz,
  unique (account_id, client_key)
);
create index company_fundings_status on treasury.company_fundings (status, created_at);
create unique index company_fundings_line on treasury.company_fundings (line_id) where status = 'posted';
create trigger no_delete before delete on treasury.company_fundings for each row execute function core.forbid_change();

-- المبلغ والطرف والعملة ثابتة منذ التسجيل. ولا تتغير إلا الحالة بترتيبها
create function treasury.guard_funding() returns trigger
  language plpgsql set search_path = pg_catalog, pg_temp as $$
begin
  if (new.id, new.account_id, new.region_id, new.currency, new.amount, new.money_id, new.reference, new.requested_by) is distinct from
     (old.id, old.account_id, old.region_id, old.currency, old.amount, old.money_id, old.reference, old.requested_by) then perform core.fail('document_fixed'); end if;
  if new.status <> old.status and not ((old.status = 'waiting' and new.status in ('posted','rejected')) or (old.status = 'posted' and new.status = 'cancelled')) then
    perform core.fail('status_not_allowed', old.status || '>' || new.status);
  end if;
  return new;
end $$;
create trigger guard_funding before update on treasury.company_fundings for each row execute function treasury.guard_funding();

create table core.news (
  id           bigint generated always as identity primary key,
  title        text not null check (length(btrim(title)) between 3 and 120),
  body         text not null,
  region_id    bigint references core.regions on delete restrict,
  kinds        text[] not null default '{}',                -- فارغة: كل الأنواع
  starts_at    timestamptz not null default now(),
  ends_at      timestamptz,
  is_active    boolean not null default true,
  created_at   timestamptz not null default now()
);

-- إصدار لا يُركَّب على أي خادم قبل اعتماد المالك (ق53)
create table core.releases (
  id            bigint generated always as identity primary key,
  version       text not null unique check (version ~ '^[0-9]+\.[0-9]+\.[0-9]+$'),
  commit_sha    text not null check (commit_sha ~ '^[0-9a-f]{40}$'),
  images        jsonb not null,               -- اسم كل صورة وبصمتها
  app_sha256    text,
  scan_summary  text not null,
  scan_ok       boolean not null,
  scanned_at    timestamptz not null,
  approved_at   timestamptz,
  created_at    timestamptz not null default now()
);

-- تصدير بيانات شخصية أو مالية: إذن لمرة واحدة بعد تأكيده
create table audit.exports (
  operation_id bigint primary key references auth.sensitive_operations on delete restrict,
  report       text not null,
  filters      jsonb not null default '{}',
  rows_count   integer,
  used_at      timestamptz
);
