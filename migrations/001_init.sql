-- +goose Up
-- No extensions are required: gen_random_uuid() is built into PostgreSQL 13+,
-- so the schema does not depend on contrib being installed or on the
-- application role holding CREATE EXTENSION privileges.
CREATE TABLE users (
 id uuid PRIMARY KEY, email text NOT NULL UNIQUE, password_hash bytea NOT NULL,
 password_salt bytea NOT NULL, created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE sessions (
 token_hash text PRIMARY KEY, user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
 expires_at timestamptz NOT NULL, created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE reset_tokens (
 token_hash text PRIMARY KEY, user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
 expires_at timestamptz NOT NULL, used_at timestamptz, created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE kyc (
 user_id uuid PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
 status text NOT NULL DEFAULT 'unverified' CHECK(status IN ('unverified','pending','verified','rejected')),
 provider text, provider_ref text, tier smallint NOT NULL DEFAULT 0,
 updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE wallets (
 id uuid PRIMARY KEY, user_id uuid NOT NULL REFERENCES users(id), name text NOT NULL,
 kind text NOT NULL CHECK(kind IN ('collection','savings')), currency char(3) NOT NULL DEFAULT 'NGN',
 balance_kobo bigint NOT NULL DEFAULT 0 CHECK(balance_kobo >= 0),
 virtual_account_number text, provider_ref text,
 created_at timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX wallets_one_collection_per_user_idx ON wallets(user_id) WHERE kind = 'collection';
CREATE TABLE beneficiaries (
 id uuid PRIMARY KEY, user_id uuid NOT NULL REFERENCES users(id), name text NOT NULL,
 account_ciphertext bytea NOT NULL, account_last4 char(4) NOT NULL, bank_code text NOT NULL,
 created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE rules (
 id uuid PRIMARY KEY, user_id uuid NOT NULL REFERENCES users(id),
 destination_wallet_id uuid REFERENCES wallets(id),
 beneficiary_id uuid REFERENCES beneficiaries(id), kind text NOT NULL CHECK(kind IN ('fixed','percentage')),
 value bigint NOT NULL CHECK(value > 0), position int NOT NULL DEFAULT 0,
 active boolean NOT NULL DEFAULT true, created_at timestamptz NOT NULL DEFAULT now(),
 CHECK ((destination_wallet_id IS NOT NULL) <> (beneficiary_id IS NOT NULL)),
 CHECK (kind <> 'percentage' OR value <= 10000)
);
CREATE TABLE splits (
 id uuid PRIMARY KEY, user_id uuid NOT NULL REFERENCES users(id), wallet_id uuid NOT NULL REFERENCES wallets(id),
 cycle_key text NOT NULL, status text NOT NULL CHECK(status IN ('pending','completed','failed')),
 income_kobo bigint NOT NULL CHECK(income_kobo > 0),
 created_at timestamptz NOT NULL DEFAULT now(), UNIQUE(user_id,wallet_id,cycle_key)
);
CREATE TABLE transfers (
 id uuid PRIMARY KEY, user_id uuid NOT NULL REFERENCES users(id),
 split_id uuid NOT NULL REFERENCES splits(id), rule_id uuid NOT NULL REFERENCES rules(id),
 amount_kobo bigint NOT NULL CHECK(amount_kobo > 0), status text NOT NULL CHECK(status IN ('pending','processing','succeeded','failed')),
 idempotency_key text NOT NULL UNIQUE, provider_ref text, failure_reason text,
 attempts integer NOT NULL DEFAULT 0,
 created_at timestamptz NOT NULL DEFAULT now(), updated_at timestamptz NOT NULL DEFAULT now(), UNIQUE(split_id,rule_id)
);
CREATE TABLE ledger (
 id uuid PRIMARY KEY, user_id uuid NOT NULL REFERENCES users(id), wallet_id uuid NOT NULL REFERENCES wallets(id),
 split_id uuid REFERENCES splits(id), transfer_id uuid REFERENCES transfers(id),
 amount_kobo bigint NOT NULL CHECK(amount_kobo > 0), direction text NOT NULL CHECK(direction IN ('credit','debit')),
 description text NOT NULL, reference text NOT NULL, created_at timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX ledger_reference_wallet_direction_idx
 ON ledger(reference,wallet_id,direction);
-- +goose StatementBegin
CREATE FUNCTION prevent_ledger_mutation() RETURNS trigger AS $$
BEGIN
 RAISE EXCEPTION 'ledger rows are append-only';
END;
$$ LANGUAGE plpgsql;
-- +goose StatementEnd
CREATE TRIGGER ledger_append_only
 BEFORE UPDATE OR DELETE ON ledger
 FOR EACH ROW EXECUTE FUNCTION prevent_ledger_mutation();
CREATE TABLE provider_events (
 id uuid PRIMARY KEY, provider text NOT NULL, event_id text NOT NULL, payload jsonb NOT NULL,
 received_at timestamptz NOT NULL DEFAULT now(), UNIQUE(provider,event_id)
);
CREATE TABLE idempotency_keys (
 user_id uuid NOT NULL REFERENCES users(id), key text NOT NULL, response jsonb, created_at timestamptz NOT NULL DEFAULT now(),
 PRIMARY KEY(user_id,key)
);
CREATE TABLE audit_log (
 id uuid PRIMARY KEY, user_id uuid REFERENCES users(id), action text NOT NULL,
 details jsonb NOT NULL DEFAULT '{}'::jsonb, created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE notifications (
 id uuid PRIMARY KEY, user_id uuid NOT NULL REFERENCES users(id), type text NOT NULL,
 payload jsonb NOT NULL DEFAULT '{}', read_at timestamptz,
 created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX ledger_user_created_idx ON ledger(user_id,created_at DESC);
CREATE INDEX transfer_status_idx ON transfers(status,created_at);

-- +goose Down
DROP TABLE IF EXISTS notifications, audit_log, idempotency_keys, provider_events,
 ledger, transfers, splits, rules, beneficiaries, wallets, kyc, reset_tokens,
 sessions, users CASCADE;
DROP FUNCTION IF EXISTS prevent_ledger_mutation();
