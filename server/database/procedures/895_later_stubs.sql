-- نقاط الوصل بين المراحل: تستبدلها ملفات المراحل التالية بنسخها الكاملة.
create or replace function core.closure_blockers_more(p_account bigint) returns jsonb
  language sql stable security definer set search_path = pg_catalog, pg_temp as $$ select '[]'::jsonb $$;
create or replace function auth.action_account_more(p_action text, p_subject bigint, p jsonb) returns bigint
  language sql stable security definer set search_path = pg_catalog, pg_temp as $$ select null::bigint $$;
create or replace function auth.describe_action_more(p_action text, p_subject bigint, p jsonb, p_reason text) returns auth.action_doc
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$ begin perform core.fail('action_unknown', p_action); return null; end $$;
create or replace function auth.run_action_more(o auth.sensitive_operations, p_signer bigint) returns jsonb
  language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$ begin perform core.fail('action_unknown', o.action); return null; end $$;
create or replace function sync.current_payload_more(p_account bigint, p_entity text, p_id text) returns jsonb
  language sql stable security definer set search_path = pg_catalog, pg_temp as $$ select null::jsonb $$;
