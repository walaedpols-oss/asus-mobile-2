-- المنح كلها هنا بالأسماء. لا يصل أي حساب تعمل به المنصة إلى جدول مباشرة، بل إلى مخطط واحد من الدوال والعروض.
-- asas_api: api. asas_panel وasas_owner_panel: panel. asas_confirm: confirm. asas_worker: worker. حسابا المالك: دوال محددة في owner.
grant usage on schema api     to asas_api;
grant usage on schema panel   to asas_panel, asas_owner_panel;
grant usage on schema confirm to asas_confirm;
grant usage on schema worker  to asas_worker;
grant execute on all functions in schema api     to asas_api;
grant execute on all functions in schema panel   to asas_panel, asas_owner_panel;
grant execute on all functions in schema confirm to asas_confirm;
grant execute on all functions in schema worker  to asas_worker;
grant select on all tables in schema panel to asas_panel, asas_owner_panel;
-- دوال تظهر داخل عروض اللوحة: يلزم حق تنفيذها، ولا يصل إليها الحساب بالاسم لأنه لا يملك مخططها
grant execute on function auth.can(text), core.mask_phone(text), core.alert_visible(text), auth.person_name(text, bigint), core.region_of_district(bigint, timestamptz), core.is_inactive(timestamptz, timestamptz), core.money_text(bigint, text), ledger.balance(text, text, bigint), auth.operation_valid_for() to asas_panel, asas_owner_panel;

-- حاجة كل مالك دوال إلى الآخر
grant usage on schema owner to asas_ledger_owner;
