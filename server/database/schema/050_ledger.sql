-- الدفتر: قيد مزدوج للإضافة فقط. لا يكتب فيه أي حساب تعمل به المنصة، بل إجراءات معتمدة وحدها.

-- الخزائن: بنك أو صندوق للشركة، أو حساب مستقل للضمانات والأمانات
create table treasury.money_accounts (
  id             bigint generated always as identity primary key,
  kind           text not null check (kind in ('bank','cashbox')),
  purpose        text not null check (purpose in ('company','trust')),
  name           text not null unique,
  bank_name      text,
  account_number text,
  holder_name    text,
  currency       text not null references core.currencies on delete restrict,
  is_active      boolean not null default true,
  created_at     timestamptz not null default now(),
  check (kind = 'cashbox' or (bank_name is not null and account_number is not null))
);
create trigger no_delete before delete on treasury.money_accounts for each row execute function core.forbid_change();

create table treasury.expense_categories (
  id         bigint generated always as identity primary key,
  name       text not null unique,
  is_active  boolean not null default true,
  created_at timestamptz not null default now()
);

create table core.suppliers (
  id            bigint generated always as identity primary key,
  name          text not null unique,
  kind          text not null check (kind in ('codes','wifi_owner','sims','services','other')),
  phone         text,
  region_id     bigint references core.regions on delete restrict,
  replacement_days smallint,                  -- مدة جواب المورّد على كود لا يعمل
  is_active     boolean not null default true,
  created_at    timestamptz not null default now()
);

-- أنواع حسابات الدفتر. إضافة نوع جديد لاحقاً صف هنا، لا إعادة بناء
create table ledger.account_kinds (
  code         text primary key check (code ~ '^[a-z_]{3,40}$'),
  label        text not null,
  group_label  text not null,
  normal_side  char(1) not null check (normal_side in ('D','C')),
  non_negative boolean not null,
  dimension    text not null check (dimension in ('none','account','provider','money','supplier','expense','guarantee'))
);

create table ledger.ledger_accounts (
  id               bigint generated always as identity primary key,
  kind             text not null references ledger.account_kinds on delete restrict,
  currency         text not null references core.currencies on delete restrict,
  account_id       bigint references core.accounts on delete restrict,
  provider_id      bigint,
  money_id         bigint references treasury.money_accounts on delete restrict,
  supplier_id      bigint references core.suppliers on delete restrict,
  expense_id       bigint references treasury.expense_categories on delete restrict,
  source_id        bigint references core.accounts on delete restrict,      -- ضمان خصّصه وكيل لنقطته
  created_at       timestamptz not null default now(),
  unique nulls not distinct (kind, currency, account_id, provider_id, money_id, supplier_id, expense_id, source_id)
);
create index ledger_accounts_owner on ledger.ledger_accounts (account_id) where account_id is not null;
create trigger append_only before update or delete on ledger.ledger_accounts for each row execute function core.forbid_change();

create table ledger.balances (
  ledger_account_id bigint primary key references ledger.ledger_accounts on delete restrict,
  non_negative      boolean not null,
  balance           bigint not null default 0,          -- بالجهة الطبيعية للحساب
  version           bigint not null default 0,
  updated_at        timestamptz not null default now(),
  constraint balance_not_negative check (not non_negative or balance >= 0)
);

-- قوالب القيود الثلاثة والخمسين، وما يجوز أن يلمسه كل منها
create table ledger.journal_templates (
  code   smallint primary key check (code between 1 and 99),
  title  text not null,
  debit  text not null,
  credit text not null
);
create table ledger.journal_rules (
  code  smallint not null references ledger.journal_templates on delete restrict,
  kind  text not null references ledger.account_kinds on delete restrict,
  side  char(1) not null check (side in ('D','C')),
  primary key (code, kind, side)
);

create table ledger.ledger_entries (
  id            bigint generated always as identity primary key,
  code          smallint not null references ledger.journal_templates on delete restrict,
  operation     text not null check (operation in ('ORD','TOP','TRF','FND','CAP','DRW','EXP','TRS','INV','GRT','CMS','ADJ','REC')),
  document_type text not null,
  document_id   bigint not null,
  currency      text not null references core.currencies on delete restrict,
  amount        bigint not null check (amount > 0),
  posting_key   text not null unique,          -- يمنع ترحيل الحدث نفسه مرتين
  reverses_id   bigint unique references ledger.ledger_entries on delete restrict,
  day           date not null,
  posted_at     timestamptz not null,
  actor_kind    text not null,
  actor_id      bigint,
  session_id    bigint,
  device_id     bigint,
  source        text not null,                 -- حساب الاتصال الذي طلب الترحيل
  trace_id      text,
  reason        text,
  txid          xid8 not null default pg_current_xact_id()
);
create index ledger_entries_document on ledger.ledger_entries (document_type, document_id);
create index ledger_entries_day on ledger.ledger_entries (day, id);

create table ledger.ledger_lines (
  id                bigint generated always as identity primary key,
  entry_id          bigint not null references ledger.ledger_entries on delete restrict,
  ledger_account_id bigint not null references ledger.ledger_accounts on delete restrict,
  debit             bigint not null default 0 check (debit >= 0),
  credit            bigint not null default 0 check (credit >= 0),
  balance_after     bigint not null,
  check ((debit > 0) <> (credit > 0))
);
create index ledger_lines_account on ledger.ledger_lines (ledger_account_id, id);
create index ledger_lines_entry on ledger.ledger_lines (entry_id);

create trigger append_only before update or delete on ledger.ledger_entries for each row execute function core.forbid_change();
create trigger append_only before update or delete on ledger.ledger_lines   for each row execute function core.forbid_change();
create trigger no_truncate before truncate on ledger.ledger_entries for each statement execute function core.forbid_change();
create trigger no_truncate before truncate on ledger.ledger_lines   for each statement execute function core.forbid_change();
create trigger no_delete   before delete   on ledger.balances for each row execute function core.forbid_change();
create trigger no_truncate before truncate on ledger.balances for each statement execute function core.forbid_change();

-- قبل حفظ السطر: القالب يسمح بهذا الحساب وهذه الجهة، والعملة واحدة، ثم يتغير الرصيد بهذا السطر وحده
create function ledger.apply_line() returns trigger
  language plpgsql security definer set search_path = pg_catalog, pg_temp as $$
declare e ledger.ledger_entries; a ledger.ledger_accounts; k ledger.account_kinds; v_side char(1); v_delta bigint;
begin
  select * into strict e from ledger.ledger_entries where id = new.entry_id;
  select * into strict a from ledger.ledger_accounts where id = new.ledger_account_id;
  select * into strict k from ledger.account_kinds where code = a.kind;
  if a.currency <> e.currency then perform core.fail('entry_mixed_currency', e.code::text); end if;
  v_side := case when new.debit > 0 then 'D' else 'C' end;
  -- القيد العكسي يقلب جهتي القالب نفسه
  if e.reverses_id is not null then v_side := case v_side when 'D' then 'C' else 'D' end; end if;
  if not exists (select 1 from ledger.journal_rules r where r.code = e.code and r.kind = a.kind and r.side = v_side) then
    perform core.fail('journal_rule_violation', format('%s %s %s', e.code, a.kind, v_side));
  end if;
  v_delta := case when k.normal_side = 'D' then new.debit - new.credit else new.credit - new.debit end;
  update ledger.balances set balance = balance + v_delta, version = version + 1, updated_at = clock_timestamp()
   where ledger_account_id = a.id returning balance into new.balance_after;
  if new.balance_after is null then perform core.fail('balance_row_missing', a.id::text); end if;
  return new;
end $$;
create trigger apply_line before insert on ledger.ledger_lines for each row execute function ledger.apply_line();

-- لا يتغير رصيد إلا من مشغّل السطر نفسه
create function ledger.guard_balance() returns trigger
  language plpgsql set search_path = pg_catalog, pg_temp as $$
begin
  if pg_catalog.pg_trigger_depth() < 2 then
    perform core.fail('balance_without_entry', new.ledger_account_id::text);
  end if;
  if new.ledger_account_id <> old.ledger_account_id or new.non_negative <> old.non_negative then
    perform core.fail('balance_identity_fixed');
  end if;
  return new;
end $$;
create trigger guard_balance before update on ledger.balances for each row execute function ledger.guard_balance();

-- عند حفظ المعاملة: كل قيد متوازن، وله سطران على الأقل، ومجموعه يساوي مبلغه
create function ledger.check_entry_balanced() returns trigger
  language plpgsql security definer set search_path = pg_catalog, pg_temp as $$
declare d numeric; c numeric; n int;
begin
  select coalesce(sum(debit),0), coalesce(sum(credit),0), count(*) into d, c, n from ledger.ledger_lines where entry_id = new.id;
  if d <> c or n < 2 or d <> new.amount then
    perform core.fail('entry_unbalanced', format('%s: %s/%s (%s)', new.id, d, c, n));
  end if;
  return null;
end $$;
create constraint trigger entry_balanced after insert on ledger.ledger_entries deferrable initially deferred
  for each row execute function ledger.check_entry_balanced();
create function ledger.check_line_entry_balanced() returns trigger
  language plpgsql security definer set search_path = pg_catalog, pg_temp as $$
declare d numeric; c numeric;
begin
  select coalesce(sum(debit),0), coalesce(sum(credit),0) into d, c from ledger.ledger_lines where entry_id = new.entry_id;
  if d <> c then perform core.fail('entry_unbalanced', format('%s: %s/%s', new.entry_id, d, c)); end if;
  return null;
end $$;
create constraint trigger line_balanced after insert on ledger.ledger_lines deferrable initially deferred
  for each row execute function ledger.check_line_entry_balanced();

-- نتيجة الفحص الليلي: رصيد كل حساب مقابل مجموع قيوده، وعدد الحسابات مقابل الليلة السابقة
create table ledger.nightly_checks (
  id              bigint generated always as identity primary key,
  ran_at          timestamptz not null default clock_timestamp(),
  day             date not null,
  ok              boolean not null,
  accounts_count  bigint not null,
  accounts_sha    bytea not null,
  entries_count   bigint not null,
  problems        jsonb not null default '[]'
);
create trigger append_only before update or delete on ledger.nightly_checks for each row execute function core.forbid_change();
