-- ينفذه asas_owner_identity: من يستدعي دوال المالك
grant usage on schema owner to asas_owner_panel, asas_owner_confirm, asas_ledger_owner;
do $$
declare f record;
begin
  for f in select p.oid::regprocedure as sig, p.proname from pg_proc p join pg_namespace n on n.oid = p.pronamespace where n.nspname = 'owner' loop
    if f.proname like 'c\_%' then execute format('grant execute on function %s to asas_owner_confirm', f.sig);
    elsif f.proname like 'p\_%' or f.proname in ('review_alert','next_mail','mail_sent','queue_alerts','save_day_digest','verify_day_digests','expire_recovery') then execute format('grant execute on function %s to asas_owner_panel', f.sig);
    elsif f.proname in ('current_owner','accept_handoff','touch_session','end_session','take_confirmation','confirmation_record','active_passkeys','passkey_suspicious','email','passkey_card','close_passkey_alert') or f.proname like 'do\_%' then
      execute format('grant execute on function %s to asas_ledger_owner', f.sig);
    end if;
  end loop;
end $$;
