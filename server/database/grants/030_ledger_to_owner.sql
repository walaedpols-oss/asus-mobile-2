-- ينفذه asas_ledger_owner: ما تحتاجه دوال المالك من بقية القاعدة، بالاسم
grant usage on schema core, auth, audit to asas_owner_identity;
grant usage on type auth.actor, auth.action_doc to asas_owner_identity;
grant execute on function core.fail(text, text), core.setting_interval(text), core.environment(), core.close_general_lock_internal(text), core.take_alerts_for_email(), core.day_digests(date),
  auth.hit(text, bigint, int), auth.act_as(text, bigint), auth.nonce(), auth.enc(text), auth.encb(bytea), auth.challenge(bytea, bytea, text, bigint, bytea, text, text, timestamptz), auth.doc_digest(text, text, text, auth.action_doc), auth.operation_card(bigint), auth.digest_for_confirmation(bigint, text, bigint),
  auth.mark_alert_reviewed(bigint), audit.write(text, text, text, jsonb, jsonb, text) to asas_owner_identity;
-- نوع العائد من دالة التنبيهات
grant usage on type core.alerts to asas_owner_identity;
