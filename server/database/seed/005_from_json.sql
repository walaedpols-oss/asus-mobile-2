-- سجل القرارات وأنواع العمليات الحساسة من ملفيهما في server/resources. يمررهما المشغّل بالمتغيرين التاليين.
-- تحديث ملف القرارات لا يلغي تفعيلاً ولا إيقافاً سجله المالك من اللوحة.
insert into core.decisions(code, title, status, waits_for, is_flag, enabled)
select x->>'code', x->>'title', x->>'status', x->>'waits_for', (x->>'is_flag')::boolean, x->>'status' = 'approved'
  from jsonb_array_elements(current_setting('asas.seed_decisions')::jsonb) x
on conflict (code) do update set title = excluded.title, waits_for = excluded.waits_for, is_flag = excluded.is_flag;
