-- مشغّلات التدقيق والمزامنة. تُنشأ بعد الدوال. الوسيط الأول: أعمدة لا تُكتب قيمها في السجل.
do $$
declare t text; v_secret text; v_id text;
begin
  for t, v_secret, v_id in select * from (values
    ('core.currencies','','code'), ('core.regions','',''), ('core.governorates','',''), ('core.districts','',''), ('core.district_regions','',''), ('core.platform_state','restore_nonce',''),
    ('core.feature_locks','','feature'), ('core.review_documents','',''), ('core.decisions','','code'), ('core.settings','','key'), ('core.account_kinds','','code'), ('core.account_restrictions','',''),
    ('core.hidden_accounts','','account_id'), ('core.kind_abilities','','kind'), ('core.account_abilities','','account_id'), ('core.limits','',''), ('core.identity_documents','sealed_number,number_hash',''),
    ('core.account_agreements','',''), ('core.terms_versions','body',''), ('core.reserved_names','','pattern'), ('core.message_templates','','code'), ('core.suppliers','',''), ('core.deposit_accounts','',''), ('core.news','',''), ('core.releases','',''),
    ('core.closure_requests','',''), ('treasury.money_accounts','',''), ('treasury.expense_categories','',''), ('treasury.bank_statements','',''), ('treasury.company_fundings','',''), ('treasury.unknown_deposits','',''),
    ('auth.devices','public_key,key_hash,push_token',''), ('auth.recovery_cases','',''), ('auth.roles','',''), ('auth.role_permissions','','role_id'), ('auth.staff','phone,email',''), ('auth.staff_permissions','','staff_id'),
    ('auth.staff_passkeys','public_key,record,credential_id,match_code',''), ('auth.passkey_alerts','',''), ('auth.approval_limits','','limit_group'), ('auth.staff_amount_limits','','staff_id')) v(a, b, c) loop
    execute format('create trigger audit_track after insert or update or delete on %s for each row execute function audit.track(%L, %L)', t, v_secret, v_id);
  end loop;
end $$;

create trigger audit_account after insert or update on core.accounts for each row execute function audit.track_account();
create trigger account_opened_sync after insert on core.accounts for each row execute function sync.new_account_state();
create trigger account_opened_zbalances after insert on core.accounts for each row execute function ledger.open_account_balances();
create trigger zz_sync_account after insert or update on core.accounts for each row execute function sync.account_changed();
create trigger sync_balance after insert or update on ledger.balances for each row execute function sync.balance_changed();
create trigger sync_hidden after insert or update on core.hidden_accounts for each row execute function sync.hidden_changed();
create trigger sync_notification after insert or update on core.notifications for each row execute function sync.notification_changed();
create trigger sync_device after insert or update on auth.devices for each row execute function sync.device_changed();
create trigger sync_funding after insert or update on treasury.company_fundings for each row execute function sync.funding_changed();

create trigger catalog_region after insert or update on core.regions for each row execute function sync.catalog_changed('region', 'id');
create trigger catalog_deposit after insert or update on core.deposit_accounts for each row execute function sync.catalog_changed('deposit_account', 'id');
create trigger catalog_news after insert or update on core.news for each row execute function sync.catalog_changed('news', 'id');
create trigger catalog_kind_abilities after insert or update on core.kind_abilities for each row execute function sync.catalog_changed('abilities', 'kind');
create trigger catalog_terms after update on core.terms_versions for each row execute function sync.catalog_changed('terms', 'id');
