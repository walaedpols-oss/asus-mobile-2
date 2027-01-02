-- المالك: صف واحد في مخطط لا يصل إليه أي حساب غير حسابي المالك. يملكه الدور asas_owner_identity وحده.

create table owner.platform_owner (
  id             smallint primary key default 1 check (id = 1),     -- مالك واحد فقط
  name           text not null check (length(btrim(name)) between 3 and 80),
  email          text not null check (email = lower(email)),
  email_usable_for_recovery_at timestamptz not null default now(),   -- البريد الجديد لا يُستخدم في استعادة قبل 24 ساعة
  previous_email text,
  second_person_email text,
  password_salt   bytea check (length(password_salt) = 16),
  password_digest bytea check (length(password_digest) = 32),
  pepper_version  smallint,
  failed_count    smallint not null default 0,
  locked_until    timestamptz,
  totp_sealed     bytea,                                           -- سر تطبيق المصادقة، مشفر بمفتاح خادم المالك
  totp_last_step  bigint,
  recovery_blocked_until timestamptz,
  recovery_failures smallint not null default 0,
  sensitive_hold_until timestamptz,
  setup_completed_at timestamptz,
  created_at     timestamptz not null default now(),
  updated_at     timestamptz not null default now()
);
create function owner.forbid_change() returns trigger
  language plpgsql set search_path = pg_catalog, pg_temp as $$
begin
  raise exception using errcode = 'AS001', message = case when tg_table_name = 'platform_owner' then 'account_delete_forbidden' else 'append_only' end, detail = tg_table_schema || '.' || tg_table_name;
end $$;
create trigger no_delete   before delete   on owner.platform_owner for each row       execute function owner.forbid_change();
create trigger no_truncate before truncate on owner.platform_owner for each statement execute function owner.forbid_change();

create table owner.sessions (
  id           bigint generated always as identity primary key,
  stage        text not null check (stage in ('confirm','panel')),
  parent_id    bigint references owner.sessions on delete restrict,
  token_hash   bytea not null unique check (length(token_hash) = 32),
  passkey_ok   boolean not null default false,
  used_totp    boolean not null default false,        -- دخول بتطبيق المصادقة: لا يكفي لأي عملية حساسة
  device_hash  bytea,
  device_ok    boolean not null default false,         -- جهاز معروف، أو أُكّد برمز من البريد
  link_purpose text,                                   -- setup | recovery: تسجل مفتاحاً ولا تدخل اللوحة
  ip           text, user_agent text,
  created_at   timestamptz not null default clock_timestamp(),
  last_used_at timestamptz not null default clock_timestamp(),
  ended_at     timestamptz,
  end_reason   text
);

-- أجهزة عرفها البريد من قبل. الجهاز الجديد يلزمه رمز من البريد
create table owner.known_devices (
  device_hash  bytea primary key,
  label        text,
  confirmed_at timestamptz not null default now(),
  last_used_at timestamptz not null default now(),
  revoked_at   timestamptz
);

create table owner.passkeys (
  id             bigint generated always as identity primary key,
  credential_id  bytea not null unique,
  public_key     bytea not null,
  record         jsonb not null,
  rp_id          text not null,
  environment    text not null check (environment in ('live','test')),
  panel          text not null default 'owner' check (panel = 'owner'),
  name           text not null,
  sign_count     bigint not null default 0 check (sign_count >= 0),
  status         text not null default 'active' check (status in ('active','suspended','revoked')),
  recovery_id    bigint,                              -- سُجّل أثناء استعادة: لا ينفذ حساساً حتى تنتهي مدتها
  created_at     timestamptz not null default now(),
  revoked_at     timestamptz,
  revoked_reason text,
  last_used_at   timestamptz
);

create table owner.passkey_alerts (
  id             bigint generated always as identity primary key,
  passkey_id     bigint not null references owner.passkeys on delete restrict,
  stored_count   bigint not null,
  received_count bigint not null,
  device_info    text,
  opened_at      timestamptz not null default clock_timestamp(),
  reviewed_at    timestamptz,
  closed_at      timestamptz,
  decision       text check (decision in ('benign','unknown','suspicion')),
  note           text,
  check ((closed_at is null) = (decision is null))
);
create unique index owner_passkey_alerts_open on owner.passkey_alerts (passkey_id) where closed_at is null;

create table owner.recovery_codes (
  id         bigint generated always as identity primary key,
  batch      integer not null,
  code_hash  bytea not null unique check (length(code_hash) = 32),
  used_at    timestamptz,
  revoked_at timestamptz,
  created_at timestamptz not null default now()
);

create table owner.recovery_requests (
  id            bigint generated always as identity primary key,
  kind          text not null check (kind in ('passkeys','password','server')),
  started_at    timestamptz not null default clock_timestamp(),
  hold_until    timestamptz not null,
  cancel_hash   bytea unique check (length(cancel_hash) = 32),     -- رابط «لست أنا»
  cancelled_at  timestamptz,
  cancelled_by  text,
  completed_at  timestamptz
);
create unique index recovery_requests_live on owner.recovery_requests ((true)) where cancelled_at is null and completed_at is null;

create table owner.email_codes (
  id          bigint generated always as identity primary key,
  purpose     text not null check (purpose in ('new_device','recovery','change_email')),
  session_id  bigint references owner.sessions on delete restrict,
  digest      bytea not null check (length(digest) = 32),
  attempts    smallint not null default 0,
  expires_at  timestamptz not null,
  used_at     timestamptz,
  created_at  timestamptz not null default clock_timestamp()
);

create table owner.links (
  id          bigint generated always as identity primary key,
  purpose     text not null check (purpose in ('setup')),
  token_hash  bytea not null unique check (length(token_hash) = 32),
  expires_at  timestamptz not null,
  used_at     timestamptz,
  created_at  timestamptz not null default clock_timestamp()
);

create table owner.handoffs (
  id          bigint generated always as identity primary key,
  session_id  bigint not null references owner.sessions on delete restrict,
  code_hash   bytea not null unique check (length(code_hash) = 32),
  expires_at  timestamptz not null,
  used_at     timestamptz
);

create table owner.login_attempts (
  id         bigint generated always as identity primary key,
  ok         boolean not null,
  reason     text,
  ip         text,
  device     text,
  at         timestamptz not null default clock_timestamp()
);
create trigger append_only before update or delete on owner.login_attempts for each row execute function owner.forbid_change();

create table owner.action_confirmations (
  id              bigint generated always as identity primary key,
  operation_id    bigint,
  purpose         text not null check (purpose in ('LOGIN','ACTION','REGISTER')),
  session_id      bigint not null references owner.sessions on delete restrict,
  nonce           bytea not null unique check (length(nonce) = 32),
  digest          bytea not null check (length(digest) = 32),
  challenge       bytea not null unique check (length(challenge) = 32),
  origin          text not null,
  rp_id           text not null,
  expires_at      timestamptz not null,
  consumed_at     timestamptz,
  outcome         text check (outcome in ('accepted','rejected')),
  reject_reason   text,
  passkey_id      bigint references owner.passkeys on delete restrict,
  sign_count      bigint,
  assertion       jsonb,
  counter_alert   boolean not null default false,
  used_at         timestamptz,
  created_at      timestamptz not null default clock_timestamp()
);
create index owner_action_confirmations_op on owner.action_confirmations (operation_id);

-- تنبيهات تُرسل إلى بريد المالك من خادمه هو
create table owner.outbox (
  id         bigint generated always as identity primary key,
  template   text not null,
  recipient  text not null,
  data       jsonb not null default '{}',
  secret_sealed bytea,                         -- رمز لمرة واحدة، مختوم بمفتاح خادم المالك. يُمسح بعد الإرسال
  created_at timestamptz not null default clock_timestamp(),
  sent_at    timestamptz,
  attempts   smallint not null default 0
);

-- بصمة كل يوم من الدفتر وسجل التدقيق، يحسبها خادم المالك ويرسلها إلى بريده أيضاً
create table owner.day_digests (
  day          date primary key,
  ledger_sha   bytea not null,
  audit_sha    bytea not null,
  entries      bigint not null,
  audit_rows   bigint not null,
  saved_at     timestamptz not null default clock_timestamp()
);
create trigger append_only before update or delete on owner.day_digests for each row execute function owner.forbid_change();
