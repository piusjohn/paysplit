-- +goose Up
-- Keep a compact, useful audit trail without recording beneficiary account
-- ciphertext, provider credentials, or KYC payloads.
-- +goose StatementBegin
CREATE FUNCTION audit_sensitive_row_change() RETURNS trigger AS $$
DECLARE
  row_data jsonb;
  owner_id uuid;
  entity_id uuid;
  details jsonb;
BEGIN
  row_data := CASE WHEN TG_OP = 'DELETE' THEN to_jsonb(OLD) ELSE to_jsonb(NEW) END;
  owner_id := (row_data->>'user_id')::uuid;
  entity_id := (row_data->>'id')::uuid;

  CASE TG_TABLE_NAME
    WHEN 'wallets' THEN
      details := jsonb_build_object('entity','wallet','id',entity_id,
        'kind',row_data->>'kind','name',row_data->>'name',
        'balance_kobo',row_data->>'balance_kobo');
    WHEN 'beneficiaries' THEN
      details := jsonb_build_object('entity','beneficiary','id',entity_id);
    WHEN 'rules' THEN
      details := jsonb_build_object('entity','rule','id',entity_id,
        'kind',row_data->>'kind','value',row_data->>'value',
        'active',row_data->>'active',
        'destination_wallet_id',row_data->>'destination_wallet_id',
        'beneficiary_id',row_data->>'beneficiary_id');
    WHEN 'splits' THEN
      details := jsonb_build_object('entity','split','id',entity_id,
        'cycle_key',row_data->>'cycle_key','status',row_data->>'status',
        'income_kobo',row_data->>'income_kobo');
    WHEN 'transfers' THEN
      details := jsonb_build_object('entity','transfer','id',entity_id,
        'split_id',row_data->>'split_id','status',row_data->>'status',
        'amount_kobo',row_data->>'amount_kobo');
  END CASE;

  INSERT INTO audit_log(id,user_id,action,details)
  VALUES(gen_random_uuid(),owner_id,
    lower(TG_TABLE_NAME || '.' || TG_OP),details);

  IF TG_OP = 'DELETE' THEN RETURN OLD; END IF;
  RETURN NEW;
END;
$$ LANGUAGE plpgsql;
-- +goose StatementEnd

CREATE TRIGGER audit_wallet_changes
  AFTER INSERT OR UPDATE OR DELETE ON wallets
  FOR EACH ROW EXECUTE FUNCTION audit_sensitive_row_change();
CREATE TRIGGER audit_beneficiary_changes
  AFTER INSERT OR UPDATE OR DELETE ON beneficiaries
  FOR EACH ROW EXECUTE FUNCTION audit_sensitive_row_change();
CREATE TRIGGER audit_rule_changes
  AFTER INSERT OR UPDATE OR DELETE ON rules
  FOR EACH ROW EXECUTE FUNCTION audit_sensitive_row_change();
CREATE TRIGGER audit_split_changes
  AFTER INSERT OR UPDATE OR DELETE ON splits
  FOR EACH ROW EXECUTE FUNCTION audit_sensitive_row_change();
CREATE TRIGGER audit_transfer_changes
  AFTER INSERT OR UPDATE OR DELETE ON transfers
  FOR EACH ROW EXECUTE FUNCTION audit_sensitive_row_change();

-- +goose Down
DROP TRIGGER IF EXISTS audit_transfer_changes ON transfers;
DROP TRIGGER IF EXISTS audit_split_changes ON splits;
DROP TRIGGER IF EXISTS audit_rule_changes ON rules;
DROP TRIGGER IF EXISTS audit_beneficiary_changes ON beneficiaries;
DROP TRIGGER IF EXISTS audit_wallet_changes ON wallets;
DROP FUNCTION IF EXISTS audit_sensitive_row_change();
