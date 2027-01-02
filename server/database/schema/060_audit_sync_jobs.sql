-- سجل التدقيق، وسجل الاطلاع على البيانات الشخصية، وأحداث المزامنة، والطابور، والتنبيهات، والرسائل.

create table audit.audit_log (
  id          bigint generated always as identity primary key,
  at          timestamptz not null default clock_timestamp(),
  day         date not null default core.business_day(),
  actor_kind  text not null,
  actor_id    bigint,
  session_id  bigint,
  device      text,
  source      text not null,
  action      text not null,
  entity      text not null,
  entity_id   text,
  old_values  jsonb,
  new_values  jsonb,
  reason      text,
  trace_id    text,
  txid        xid8 not null default pg_current_xact_id()
);
create index audit_log_entity on audit.audit_log (entity, entity_id, id);
create index audit_log_actor on audit.audit_log (actor_kind, actor_id, id);
create index audit_log_day on audit.audit_log (day, id);
create trigger append_only before update or delete on audit.audit_log for each row execute function core.forbid_change();
create trigger no_truncate before truncate on audit.audit_log for each statement execute function core.forbid_change();

-- كل فتح لهوية، أو كشف لرقم جوال كامل، أو تصدير (م118)
create table audit.access_log (
  id          bigint generated always as identity primary key,
  at          timestamptz not null default clock_timestamp(),
  actor_kind  text not null,
  actor_id    bigint,
  what        text not null,
  account_id  bigint,
  subject     text,
  rows_count  integer,
  reason      text not null,
  trace_id    text
);
create trigger append_only before update or delete on audit.access_log for each row execute function core.forbid_change();

------------------------------------------------------------------ المزامنة
create table sync.account_sync_state (
  account_id bigint primary key references core.accounts on delete restrict,
  last_seq   bigint not null default 0,
  oldest_seq bigint not null default 1           -- أقدم رقم ما زال محفوظاً
);
create table sync.account_events (
  account_id bigint not null references core.accounts on delete restrict,
  seq        bigint not null,
  entity     text not null,
  entity_id  text not null,
  version    bigint not null,
  op         text not null check (op in ('upsert','delete','hide')),
  payload    jsonb,
  txid       xid8 not null default pg_current_xact_id(),
  created_at timestamptz not null default clock_timestamp(),
  primary key (account_id, seq)
);
create index account_events_age on sync.account_events (created_at);
-- رقم نسخة كل عنصر: لا ينزل أبداً، ولا يقبل الجوال أقدم منه
create table sync.entity_versions (
  account_id bigint not null references core.accounts on delete restrict,
  entity     text not null,
  entity_id  text not null,
  version    bigint not null,
  primary key (account_id, entity, entity_id)
);
-- قائمة الخدمات والأسعار مشتركة، ولها رقم مستقل
create table sync.catalog_state (
  id         smallint primary key default 1 check (id = 1),
  last_seq   bigint not null default 0,
  oldest_seq bigint not null default 1
);
create table sync.catalog_events (
  seq        bigint primary key,
  entity     text not null,
  entity_id  text not null,
  op         text not null check (op in ('upsert','delete','hide')),
  txid       xid8 not null default pg_current_xact_id(),
  created_at timestamptz not null default clock_timestamp()
);

------------------------------------------------------------------ الطابور: نوع المهمة ورقم المستند فقط، لا كائنات ولا كود
create table jobs.queue (
  id           bigint generated always as identity primary key,
  kind         text not null check (kind in ('order.dispatch','order.query','order.manual_timeout','commission.release','topup.expire','transfer.expire',
                 'guarantee.reservation_expire','sim.reservation_expire','notification.push','message.sms','review.expire','provider.balance','refund.freeze_check',
                 'message.email','provider.health')),
  document_id  bigint not null,
  run_at       timestamptz not null default clock_timestamp(),
  attempts     smallint not null default 0,
  locked_until timestamptz,
  locked_by    text,
  done_at      timestamptz,
  last_error   text,
  created_at   timestamptz not null default clock_timestamp()
);
create index queue_ready on jobs.queue (run_at, id) where done_at is null;
create index queue_document on jobs.queue (kind, document_id);

------------------------------------------------------------------ تنبيهات الإدارة
create table core.alerts (
  id           bigint generated always as identity primary key,
  severity     text not null check (severity in ('info','warning','critical')),
  code         text not null,
  title        text not null,
  details      jsonb not null default '{}',
  audience     text not null default 'owner' check (audience in ('owner','operations','finance','support')),
  dedupe_key   text,
  created_at   timestamptz not null default clock_timestamp(),
  seen_at      timestamptz,
  resolved_at  timestamptz,
  resolved_by  text,
  emailed_at   timestamptz
);
create index alerts_open on core.alerts (created_at desc) where resolved_at is null;
create unique index alerts_dedupe on core.alerts (dedupe_key) where resolved_at is null and dedupe_key is not null;

------------------------------------------------------------------ الإشعارات داخل التطبيق، والرسائل
create table core.message_templates (
  code       text primary key check (code ~ '^[a-z_.]{3,60}$'),
  channel    text not null check (channel in ('app','sms')),
  title      text,
  body       text not null,
  variables  text[] not null default '{}',
  updated_at timestamptz not null default now()
);
create table core.notifications (
  id          bigint generated always as identity primary key,
  account_id  bigint not null references core.accounts on delete restrict,
  template    text not null references core.message_templates on delete restrict,
  title       text not null,
  body        text not null,
  document_type text,
  document_id bigint,
  created_at  timestamptz not null default clock_timestamp(),
  read_at     timestamptz,
  pushed_at   timestamptz,
  unique nulls not distinct (account_id, template, document_type, document_id)
);
create index notifications_account on core.notifications (account_id, id desc);

create table core.sms_messages (
  id          bigint generated always as identity primary key,
  purpose     text not null check (purpose in ('register','change_phone','recover','customer_code','customer_refund','customer_retry','security','receipt')),
  phone       text not null check (phone ~ '^7[0-9]{8}$'),
  template    text not null references core.message_templates on delete restrict,
  sealed_body bytea not null,            -- النص مختوم: قد يحمل رمزاً. يفكه خادم المهام وحده، ويُمسح بعد الإرسال
  document_type text,
  document_id bigint,
  status      text not null default 'queued' check (status in ('queued','sent','delivered','failed','blocked')),
  provider_ref text,
  attempts    smallint not null default 0,
  created_at  timestamptz not null default clock_timestamp(),
  sent_at     timestamptz,
  last_error  text
);
create index sms_messages_day on core.sms_messages (created_at);
