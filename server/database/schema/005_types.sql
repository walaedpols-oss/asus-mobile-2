-- الأنواع المركبة التي تتبادلها الدوال. تُنشأ قبل الجداول لأن دوال المخططين تشترك فيها.

-- صاحب الطلب: نوعه ورقمه معاً، فالموظف رقم 1 والمالك رقم 1 شخصان مختلفان
create type auth.actor as (kind text, id bigint, session_id bigint, device_id bigint);

-- وصف عملية حساسة كما يدخل في البصمة D
create type auth.action_doc as (
  amount bigint, currency text, rkind text, rno text, rname text,
  extras jsonb        -- مصفوفة أزواج [العنوان، القيمة] بترتيب ثابت. تدخل القيم وحدها في البصمة
);

-- سطر في قيد: حساب وجهة ومبلغ
create type ledger.line_in as (ledger_account_id bigint, side char(1), amount bigint);

grant usage on type auth.actor, auth.action_doc to asas_owner_identity;
