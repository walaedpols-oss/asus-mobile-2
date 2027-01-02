-- أنواع العمليات الحساسة: كل صف من جدول «تأكيد العمليات الحساسة»، بصلاحيته وعدد من يوافقون عليه
insert into auth.sensitive_action_types(code, label, permission, owner_only, two_person, plan_row, limit_group, decision, sort)
select x->>'code', x->>'label', x->>'permission', coalesce((x->>'owner')::boolean, false), coalesce(x->>'two', 'limit'), (x->>'row')::smallint, x->>'group', x->>'decision', n
  from jsonb_array_elements(current_setting('asas.seed_actions')::jsonb) with ordinality t(x, n)
on conflict (code) do update set label = excluded.label, permission = excluded.permission, owner_only = excluded.owner_only, two_person = excluded.two_person,
  plan_row = excluded.plan_row, limit_group = excluded.limit_group, decision = excluded.decision, sort = excluded.sort;
