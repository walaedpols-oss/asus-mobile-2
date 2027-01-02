-- أدوار القاعدة ومخططاتها. ينفذه مدير القاعدة مرة واحدة عند إنشائها، ويمكن تكراره بلا أثر.
-- لا توجد هنا كلمات مرور: تُضبط من ملف أسرار الخادم بالأمر ALTER ROLE بعد هذا الملف.
-- المرجع: «سبعة حسابات لقاعدة البيانات» و«إعداد دوال PostgreSQL» في الخطة.

do $$
declare r text;
begin
  -- حسابات الدخول السبعة
  foreach r in array array['asas_api','asas_worker','asas_panel','asas_confirm','asas_owner_panel','asas_owner_confirm','asas_migrator'] loop
    if not exists (select 1 from pg_catalog.pg_roles where rolname = r) then
      execute format('create role %I login nosuperuser nocreatedb nocreaterole noreplication noinherit', r);
    end if;
  end loop;
  -- أدوار الملكية: بلا دخول
  foreach r in array array['asas_ledger_owner','asas_owner_identity'] loop
    if not exists (select 1 from pg_catalog.pg_roles where rolname = r) then
      execute format('create role %I nologin nosuperuser nocreatedb nocreaterole noreplication noinherit', r);
    end if;
  end loop;
end $$;

-- حساب الترقيات وحده يستطيع التحول إلى دوري الملكية
grant asas_ledger_owner   to asas_migrator with inherit false, set true;
grant asas_owner_identity to asas_migrator with inherit false, set true;

do $$
declare d text := current_database(); s text; r text;
begin
  execute format('revoke all on database %I from public', d);
  foreach r in array array['asas_api','asas_worker','asas_panel','asas_confirm','asas_owner_panel','asas_owner_confirm','asas_migrator'] loop
    execute format('grant connect on database %I to %I', d, r);
  end loop;
  foreach s in array array['core','auth','ledger','treasury','guarantee','audit','sync','jobs','api','panel','confirm','worker'] loop
    execute format('create schema if not exists %I authorization asas_ledger_owner', s);
    execute format('revoke all on schema %I from public', s);
  end loop;
  execute 'create schema if not exists owner authorization asas_owner_identity';
  execute 'revoke all on schema owner from public';
  execute 'create schema if not exists system authorization asas_migrator';
  execute 'revoke all on schema system from public';
end $$;

-- يحتاج مالكا الدوال إلى رؤية أنواع بعضهما عند إنشائها. وتُمنح الدوال نفسها بالاسم في ملفات المنح
grant usage on schema core, auth, audit to asas_owner_identity;
grant usage on schema owner to asas_ledger_owner;

revoke all on schema public from public;

-- لا تُمنح أي دالة تُنشأ لاحقاً إلى PUBLIC
alter default privileges for role asas_ledger_owner   revoke execute on functions from public;
alter default privileges for role asas_owner_identity revoke execute on functions from public;
alter default privileges for role asas_migrator       revoke execute on functions from public;
alter default privileges for role asas_ledger_owner   revoke usage on types from public;
alter default privileges for role asas_owner_identity revoke usage on types from public;

-- مسار بحث ثابت ومهل لكل حساب تعمل به المنصة
alter role asas_api           set search_path = pg_catalog, pg_temp;
alter role asas_worker        set search_path = pg_catalog, pg_temp;
alter role asas_panel         set search_path = pg_catalog, pg_temp;
alter role asas_confirm       set search_path = pg_catalog, pg_temp;
alter role asas_owner_panel   set search_path = pg_catalog, pg_temp;
alter role asas_owner_confirm set search_path = pg_catalog, pg_temp;
alter role asas_migrator      set search_path = system, pg_temp;

alter role asas_api           set statement_timeout = '15s';
alter role asas_api           set lock_timeout = '8s';
alter role asas_api           set idle_in_transaction_session_timeout = '20s';
alter role asas_panel         set statement_timeout = '30s';
alter role asas_panel         set lock_timeout = '10s';
alter role asas_panel         set idle_in_transaction_session_timeout = '30s';
alter role asas_owner_panel   set statement_timeout = '30s';
alter role asas_owner_panel   set lock_timeout = '10s';
alter role asas_owner_panel   set idle_in_transaction_session_timeout = '30s';
alter role asas_confirm       set statement_timeout = '15s';
alter role asas_owner_confirm set statement_timeout = '15s';
alter role asas_worker        set lock_timeout = '15s';
alter role asas_worker        set idle_in_transaction_session_timeout = '60s';
