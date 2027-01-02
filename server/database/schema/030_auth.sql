-- الهوية والدخول: أجهزة العملاء وجلساتهم ورموزهم، والموظفون وصلاحياتهم ومفاتيح مرورهم، والعمليات الحساسة وتأكيداتها.
-- لا يُحفظ أي رمز أو كلمة مرور نصاً، ولا يقرأ أي حساب تعمل به المنصة جداول هذا المخطط مباشرة.

------------------------------------------------------------------ أجهزة التطبيق وجلساته
create table auth.devices (
  id             bigint generated always as identity primary key,
  account_id     bigint not null references core.accounts on delete restrict,
  name           text not null check (length(btrim(name)) between 1 and 60),
  public_key     text not null,                -- المفتاح العام EC P-256 من حماية أندرويد
  key_hash       bytea not null,               -- بصمة المفتاح: تكشف عدة حسابات على جهاز واحد
  fingerprint    text not null,                -- معرّف التثبيت: يعرف الجهاز نفسه بين حساباته
  platform       text not null default 'android',
  app_version    integer not null default 1,
  push_token     text,
  status         text not null default 'active' check (status in ('active','suspended','removed')),   -- suspended: أوقفته استعادة جارية، ويستطيع إلغاءها فقط
  low_limit_until timestamptz,                 -- يبدأ الجهاز الجديد بحد أقل
  created_at     timestamptz not null default now(),
  last_seen_at   timestamptz not null default now(),
  removed_at     timestamptz,
  removed_reason text
);
create index devices_account on auth.devices (account_id) where status = 'active';
create index devices_fingerprint on auth.devices (fingerprint) where status = 'active';
create unique index devices_key on auth.devices (account_id, key_hash) where status = 'active';

create table auth.app_sessions (
  id           bigint generated always as identity primary key,
  account_id   bigint not null references core.accounts on delete restrict,
  device_id    bigint not null references auth.devices on delete restrict,
  token_hash   bytea not null unique check (length(token_hash) = 32),
  created_at   timestamptz not null default clock_timestamp(),
  last_used_at timestamptz not null default clock_timestamp(),
  ended_at     timestamptz,
  end_reason   text
);
create index app_sessions_account on auth.app_sessions (account_id) where ended_at is null;

-- الرمز السري: HMAC بمفتاح خارج القاعدة، ثم Argon2id بملح لكل حساب
create table auth.pins (
  account_id     bigint primary key references core.accounts on delete restrict,
  salt           bytea not null check (length(salt) = 16),
  digest         bytea not null check (length(digest) = 32),
  pepper_version smallint not null,
  failed_count   smallint not null default 0,
  locked_until   timestamptz,
  hard_locked    boolean not null default false,   -- عشر محاولات: لا يُفتح إلا بالاستعادة
  changed_at     timestamptz not null default now()
);

-- إثبات رمز سري صحيح لمستند واحد: يُستهلك مرة واحدة وخلال دقيقة
create table auth.pin_proofs (
  id           bigint generated always as identity primary key,
  account_id   bigint not null references core.accounts on delete restrict,
  session_id   bigint not null references auth.app_sessions on delete restrict,
  purpose      text not null,
  document_id  bigint,
  digest       bytea,                  -- بصمة المستند لحظة التأكيد: أي تغيير بعدها يلغي الإثبات
  signature    bytea,                  -- توقيع مفتاح الجهاز
  created_at   timestamptz not null default clock_timestamp(),
  used_at      timestamptz
);
create index pin_proofs_open on auth.pin_proofs (session_id, purpose, document_id) where used_at is null;

-- رموز الرسائل والبريد: بصمات بمفتاح خارج القاعدة، بعشر دقائق وخمس محاولات ومرة واحدة
create table auth.otp_codes (
  id          bigint generated always as identity primary key,
  purpose     text not null check (purpose in ('register','change_phone','recover','request_code')),
  subject_id  bigint not null,
  target      text not null,
  digest      bytea not null check (length(digest) = 32),
  attempts    smallint not null default 0,
  expires_at  timestamptz not null,
  used_at     timestamptz,
  created_at  timestamptz not null default clock_timestamp()
);
create index otp_codes_subject on auth.otp_codes (purpose, subject_id, id desc);
create index otp_codes_target on auth.otp_codes (target, created_at);

-- عدّادات حدود الطلبات، بنافذة زمنية متحركة من شرائح
create table auth.rate_buckets (
  bucket     text not null,
  slot       bigint not null,
  hits       integer not null default 0,
  expires_at timestamptz not null,
  primary key (bucket, slot)
);
create index rate_buckets_expiry on auth.rate_buckets (expires_at);

-- طلب من جوال ليس عليه حساب بعد: تسجيل عميل، أو تفعيل حساب أضافته الإدارة، أو جهاز إضافي، أو استعادة.
-- الطلب ليس حساباً: بلا رقم ولا رصيد، وينتهي بعد 24 ساعة (م137، ت275)
create table auth.onboarding_requests (
  id             bigint generated always as identity primary key,
  purpose        text not null check (purpose in ('customer','activation','device','recovery')),
  token_hash     bytea not null unique check (length(token_hash) = 32),
  account_id     bigint references core.accounts on delete restrict,
  phone          text check (phone ~ '^7[0-9]{8}$'),
  name           text,
  district_id    bigint references core.districts on delete restrict,
  invite_code    text references core.invites on delete restrict,
  public_key     text not null,
  device_name    text not null,
  fingerprint    text not null,
  app_version    integer not null,
  phone_verified boolean not null default false,
  approved_by    text,                         -- من أدخل رمز الطلب الظاهر على جوال العميل، قبل توفر مزوّد الرسائل
  approver_account_id bigint references core.accounts on delete restrict,
  status         text not null default 'open' check (status in ('open','verified','completed','expired','cancelled')),
  expires_at     timestamptz not null default now() + interval '24 hours',
  created_at     timestamptz not null default now(),
  device_id      bigint references auth.devices on delete restrict
);
create index onboarding_requests_phone on auth.onboarding_requests (phone, status);
create index onboarding_requests_device on auth.onboarding_requests (fingerprint, created_at);

-- استعادة حساب عميل أو وكيل (ق42): بالرمز السري ورسالة، أو بموظفين. ثم مدة بلا تحويل ولا تغذية
create table auth.recovery_cases (
  id             bigint generated always as identity primary key,
  account_id     bigint not null references core.accounts on delete restrict,
  request_id     bigint not null unique references auth.onboarding_requests on delete restrict,
  method         text not null check (method in ('pin','staff')),
  has_document   boolean not null default false,      -- هل لدينا وثيقة هوية معتمدة له؟
  phone_proved   boolean not null default false,      -- رمز وصل إلى رقمه المسجل
  document_matches boolean,                           -- وثيقة باسمه المكتوب في الحساب
  answers_ok     boolean,                             -- أجوبة صحيحة عن آخر عملياته
  document_file_id bigint references core.files on delete restrict,
  new_phone      text check (new_phone ~ '^7[0-9]{8}$'),
  status         text not null default 'open' check (status in ('open','approved','rejected','completed','cancelled')),
  hold_until     timestamptz,
  note           text,
  created_at     timestamptz not null default now(),
  decided_at     timestamptz,
  completed_at   timestamptz
);
create index recovery_cases_account on auth.recovery_cases (account_id, status);

------------------------------------------------------------------ الموظفون والأدوار والصلاحيات
create table auth.permissions (
  code        text primary key check (code ~ '^[a-z_]+\.[a-z_]+$'),
  screen      text not null,
  label       text not null,
  owner_only  boolean not null default false,   -- للمالك وحده دائماً، ولا تُمنح لأحد
  owner_first boolean not null default false,   -- للمالك في البداية، ويمنحها لمن يريد
  sort        integer not null default 100
);
create table auth.roles (
  id         bigint generated always as identity primary key,
  code       text not null unique,
  name       text not null unique,
  is_system  boolean not null default false,
  created_at timestamptz not null default now()
);
create table auth.role_permissions (
  role_id    bigint not null references auth.roles on delete restrict,
  permission text not null references auth.permissions on delete restrict,
  primary key (role_id, permission)
);

create table auth.staff (
  id                bigint generated always as identity primary key,
  name              text not null check (length(btrim(name)) between 3 and 80),
  email             text not null unique check (email = lower(email) and email ~ '^[^@\s]+@[^@\s]+\.[^@\s]+$'),
  phone             text,
  role_id           bigint not null references auth.roles on delete restrict,
  linked_account_id bigint references core.accounts on delete restrict,   -- حساب عميل أو وكيل يخصه: لا يعتمد عليه عملية (ق39)
  status            text not null default 'invited' check (status in ('invited','active','suspended')),
  sensitive_hold_until timestamptz,        -- بعد إعادة ضبط مفتاحه تتوقف عملياته الحساسة
  created_at        timestamptz not null default now(),
  suspended_at      timestamptz,
  updated_at        timestamptz not null default now()
);
create trigger no_delete   before delete   on auth.staff for each row       execute function core.forbid_account_delete();
create trigger no_truncate before truncate on auth.staff for each statement execute function core.forbid_account_delete();

create table auth.staff_permissions (
  staff_id   bigint not null references auth.staff on delete restrict,
  permission text not null references auth.permissions on delete restrict,
  allowed    boolean not null,
  primary key (staff_id, permission)
);

create table auth.staff_passwords (
  staff_id       bigint primary key references auth.staff on delete restrict,
  salt           bytea not null check (length(salt) = 16),
  digest         bytea not null check (length(digest) = 32),
  pepper_version smallint not null,
  failed_count   smallint not null default 0,
  locked_until   timestamptz,
  changed_at     timestamptz not null default now()
);

create table auth.staff_sessions (
  id           bigint generated always as identity primary key,
  staff_id     bigint not null references auth.staff on delete restrict,
  stage        text not null check (stage in ('confirm','panel')),  -- جلسة صفحة الدخول والتأكيد، أو جلسة اللوحة
  parent_id    bigint references auth.staff_sessions on delete restrict,
  token_hash   bytea not null unique check (length(token_hash) = 32),
  passkey_ok   boolean not null default false,
  link_purpose text,                       -- جلسة بدأت من رابط لمرة واحدة: تسجل مفتاحاً ولا تدخل اللوحة
  ip           text, user_agent text,
  created_at   timestamptz not null default clock_timestamp(),
  last_used_at timestamptz not null default clock_timestamp(),
  ended_at     timestamptz,
  end_reason   text
);
create index staff_sessions_live on auth.staff_sessions (staff_id) where ended_at is null;

create table auth.staff_passkeys (
  id             bigint generated always as identity primary key,
  staff_id       bigint not null references auth.staff on delete restrict,
  credential_id  bytea not null unique,
  public_key     bytea not null,
  record         jsonb not null,           -- سجل المكتبة كاملاً للتحقق اللاحق
  rp_id          text not null,
  environment    text not null check (environment in ('live','test')),
  panel          text not null default 'staff' check (panel = 'staff'),
  name           text not null,
  sign_count     bigint not null default 0 check (sign_count >= 0),
  status         text not null default 'pending' check (status in ('pending','active','revoked')),
  match_code     text,                     -- رقم المطابقة الذي يقرؤه الموظف للمالك
  created_at     timestamptz not null default now(),
  approved_at    timestamptz,
  revoked_at     timestamptz,
  revoked_reason text,
  last_used_at   timestamptz
);
create index staff_passkeys_staff on auth.staff_passkeys (staff_id, status);

create table auth.passkey_alerts (
  id             bigint generated always as identity primary key,
  passkey_id     bigint not null references auth.staff_passkeys on delete restrict,
  stored_count   bigint not null,
  received_count bigint not null,
  device_info    text,
  opened_at      timestamptz not null default clock_timestamp(),
  reviewed_at    timestamptz,              -- رُوجعت كل العمليات المعروضة
  closed_at      timestamptz,
  decision       text check (decision in ('benign','unknown','suspicion')),
  note           text,
  check ((closed_at is null) = (decision is null))
);
create unique index passkey_alerts_open on auth.passkey_alerts (passkey_id) where closed_at is null;

-- روابط لمرة واحدة: إعداد حساب موظف، أو تسجيل مفتاحه، أو كلمة مرور جديدة. 15 دقيقة
create table auth.staff_links (
  id          bigint generated always as identity primary key,
  staff_id    bigint not null references auth.staff on delete restrict,
  purpose     text not null check (purpose in ('setup','passkey','password')),
  operation_id bigint not null,            -- العملية الحساسة التي أذنت بهذا الرابط
  token_hash  bytea not null unique check (length(token_hash) = 32),
  expires_at  timestamptz not null,
  used_at     timestamptz,
  created_at  timestamptz not null default clock_timestamp()
);

-- تسليم الدخول من صفحة التأكيد إلى اللوحة: مرة واحدة خلال 30 ثانية، في جسم طلب POST
create table auth.staff_handoffs (
  id          bigint generated always as identity primary key,
  session_id  bigint not null references auth.staff_sessions on delete restrict,
  code_hash   bytea not null unique check (length(code_hash) = 32),
  expires_at  timestamptz not null,
  used_at     timestamptz
);

create table auth.login_attempts (
  id         bigint generated always as identity primary key,
  actor_kind text not null check (actor_kind in ('customer','staff')),
  subject    text not null,           -- رقم الحساب أو بصمة البريد، لا كلمة المرور
  ok         boolean not null,
  reason     text,
  ip         text,
  device     text,
  at         timestamptz not null default clock_timestamp()
);
create index login_attempts_at on auth.login_attempts (at);
create trigger append_only before update or delete on auth.login_attempts for each row execute function core.forbid_change();

------------------------------------------------------------------ العمليات الحساسة: قائمة واحدة يقرؤها الخادم واللوحتان والقاعدة (م166)
create table auth.sensitive_action_types (
  code          text primary key check (code ~ '^[A-Z]{2,12}(\.[A-Z_]{2,30})?$'),
  label         text not null,
  permission    text not null references auth.permissions on delete restrict,
  owner_only    boolean not null default false,
  two_person    text not null default 'limit' check (two_person in ('always','limit','never')),
  plan_row      smallint not null,               -- رقم صفها في جدول «تأكيد العمليات الحساسة»
  limit_group   text,                            -- نوع حد الموافقة المزدوجة
  decision      text references core.decisions on delete restrict,
  sort          integer not null default 100
);

create sequence auth.sensitive_operation_seq as bigint start 1001;
create table auth.sensitive_operations (
  id              bigint primary key default nextval('auth.sensitive_operation_seq'),
  action          text not null references auth.sensitive_action_types on delete restrict,
  subject_type    text not null,
  subject_id      bigint,
  payload         jsonb not null default '{}',      -- ما يلزم للتنفيذ، ويدخل في البصمة عبر دالة الوصف
  reason          text,
  amount          bigint,
  currency        text,
  recipient_kind  text,
  recipient_no    text,
  account_id      bigint references core.accounts on delete restrict,   -- الحساب المتأثر: لا يعتمده موظف يخصه
  digest          bytea not null check (length(digest) = 32),
  created_kind    text not null check (created_kind in ('staff','owner')),
  created_by      bigint not null,
  created_session bigint not null,
  needs_people    smallint not null default 1 check (needs_people in (1,2)),
  status          text not null default 'waiting' check (status in ('waiting','executed','cancelled','expired','stale')),
  result          jsonb,
  created_at      timestamptz not null default clock_timestamp(),
  executed_at     timestamptz,
  closed_note     text
);
create index sensitive_operations_waiting on auth.sensitive_operations (status, created_at);
create index sensitive_operations_subject on auth.sensitive_operations (subject_type, subject_id);
alter table core.platform_state add column opened_op_id bigint references auth.sensitive_operations on delete restrict;

-- تأكيدات الموظفين. لا يكتب نتيجتها غير صفحة التأكيد، وتعيد اللوحة فحص التوقيع قبل التنفيذ
create table auth.action_confirmations (
  id              bigint generated always as identity primary key,
  operation_id    bigint references auth.sensitive_operations on delete restrict,   -- فارغ عند الدخول وتسجيل المفتاح
  purpose         text not null check (purpose in ('LOGIN','ACTION','REGISTER')),
  staff_id        bigint not null references auth.staff on delete restrict,
  session_id      bigint not null references auth.staff_sessions on delete restrict,
  nonce           bytea not null unique check (length(nonce) = 32),
  digest          bytea not null check (length(digest) = 32),
  challenge       bytea not null unique check (length(challenge) = 32),
  origin          text not null,
  rp_id           text not null,
  expires_at      timestamptz not null,
  consumed_at     timestamptz,             -- أول محاولة تستهلكه، نجحت أو فشلت
  outcome         text check (outcome in ('accepted','rejected')),
  reject_reason   text,
  passkey_id      bigint references auth.staff_passkeys on delete restrict,
  sign_count      bigint,
  assertion       jsonb,                   -- التوقيع وما يلزم لفحصه من جديد
  counter_alert   boolean not null default false,
  used_at         timestamptz,             -- نُفّذت به عمليته
  created_at      timestamptz not null default clock_timestamp()
);
create index action_confirmations_op on auth.action_confirmations (operation_id);
create index action_confirmations_staff on auth.action_confirmations (staff_id, created_at);

-- من وافق على العملية فعلاً: كل تأكيد صحيح يُستهلك هنا مرة واحدة خلال دقيقتيه، ثم تنتظر العملية الشخص الثاني إن لزم
create table auth.operation_approvals (
  id              bigint generated always as identity primary key,
  operation_id    bigint not null references auth.sensitive_operations on delete restrict,
  person_kind     text not null check (person_kind in ('staff','owner')),
  person_id       bigint not null,
  passkey_id      bigint not null,
  confirmation_id bigint not null,
  suspicious      boolean not null default false,     -- المفتاح عليه تحقيق مفتوح: لا يكفي وحده
  digest          bytea not null check (length(digest) = 32),
  at              timestamptz not null default clock_timestamp(),
  unique (operation_id, person_kind, person_id, passkey_id),
  unique (person_kind, confirmation_id)
);
create trigger append_only before update or delete on auth.operation_approvals for each row execute function core.forbid_change();

-- حد الموافقة المزدوجة لكل نوع وعملة: للعملية، ولمجموع اليوم. والغائب يعني شخصين لكل عملية (ق41)
create table auth.approval_limits (
  limit_group  text not null,
  currency     text not null references core.currencies on delete restrict,
  per_operation bigint not null check (per_operation >= 0),
  per_day      bigint not null check (per_day >= 0),
  updated_at   timestamptz not null default now(),
  primary key (limit_group, currency)
);
create table auth.staff_amount_limits (
  staff_id     bigint not null references auth.staff on delete restrict,
  limit_group  text not null,
  currency     text not null references core.currencies on delete restrict,
  per_operation bigint not null check (per_operation >= 0),
  per_day      bigint not null check (per_day >= 0),
  primary key (staff_id, limit_group, currency)
);

------------------------------------------------------------------ من يعمل قبل اكتمال دخوله
-- من يسجّل حسابه، أو يضع كلمة مروره من رابط، لا جلسة له بعد. فتكتب الدالة التي تحققت من رمزه اسمه هنا لهذه المعاملة وحدها،
-- ليظهر في سجل التدقيق. لا يقرأ هذا الجدول أي فحص صلاحية، ولا يستطيع أي حساب تعمل به المنصة الكتابة فيه.
create unlogged table auth.acting (
  txid bigint primary key,
  kind text not null check (kind in ('request','device','staff-link','owner-link')),
  id   bigint not null
);
