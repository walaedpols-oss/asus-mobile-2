-- هوية المالك. يملك هذه الدوال الدور asas_owner_identity، وهو وحده يقرأ جلسات المالك.
create or replace function owner.token_hash(p_domain text, p_token text) returns bytea
  language sql immutable set search_path = pg_catalog, pg_temp as $$
  select sha256(convert_to('asas-session-v1:' || p_domain || ':' || p_token, 'UTF8')) $$;

-- هوية المالك: ترفض أي حساب اتصال غير حسابي المالك، ولو مُنحت له بالخطأ
create or replace function owner.current_owner() returns auth.actor
  language plpgsql stable security definer set search_path = pg_catalog, pg_temp as $$
declare t text := nullif(current_setting('asas.session_token', true), ''); r auth.actor; v_stage text;
begin
  if session_user not in ('asas_owner_panel','asas_owner_confirm') then perform core.fail('identity_wrong_connection', session_user); end if;
  if t is null then return null; end if;
  v_stage := case session_user when 'asas_owner_panel' then 'panel' else 'confirm' end;
  select 'owner', 1, s.id, null into r
    from owner.sessions s
   where s.token_hash = owner.token_hash('owner-' || v_stage, t)
     and s.stage = v_stage and s.ended_at is null and (s.passkey_ok or s.used_totp)
     and s.last_used_at > clock_timestamp() - core.setting_interval('session.panel_idle')
     and s.created_at  > clock_timestamp() - interval '12 hours';
  return case when r.id is null then null else r end;
end $$;
