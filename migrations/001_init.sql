-- +goose Up
CREATE EXTENSION IF NOT EXISTS pgcrypto;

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
 provider text, provider_ref text, updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE wallets (
 id uuid PRIMARY KEY, user_id uuid NOT NULL REFERENCES users(id), name text NOT NULL,
 kind text NOT NULL CHECK(kind IN ('collection','savings')), currency char(3) NOT NULL DEFAULT 'NGN',
 balance_kobo bigint NOT NULL DEFAULT 0 CHECK(balance_kobo >= 0), created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE beneficiaries (
 id uuid PRIMARY KEY, user_id uuid NOT NULL REFERENCES users(id), name text NOT NULL,
 account_ciphertext bytea NOT NULL, account_last4 char(4) NOT NULL, bank_code text NOT NULL,
 created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE rules (
 id uuid PRIMARY KEY, user_id uuid NOT NULL REFERENCES users(id), wallet_id uuid NOT NULL REFERENCES wallets(id),
 beneficiary_id uuid REFERENCES beneficiaries(id), kind text NOT NULL CHECK(kind IN ('fixed','percentage')),
 value bigint NOT NULL CHECK(value > 0), active boolean NOT NULL DEFAULT true, created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE splits (
 id uuid PRIMARY KEY, user_id uuid NOT NULL REFERENCES users(id), wallet_id uuid NOT NULL REFERENCES wallets(id),
 cycle_key text NOT NULL, status text NOT NULL, income_kobo bigint NOT NULL CHECK(income_kobo > 0),
 created_at timestamptz NOT NULL DEFAULT now(), UNIQUE(user_id,wallet_id,cycle_key)
);
CREATE TABLE transfers (
 id uuid PRIMARY KEY, split_id uuid NOT NULL REFERENCES splits(id), rule_id uuid NOT NULL REFERENCES rules(id),
 amount_kobo bigint NOT NULL CHECK(amount_kobo > 0), status text NOT NULL CHECK(status IN ('pending','processing','succeeded','failed')),
 idempotency_key text NOT NULL UNIQUE, provider_ref text, attempts integer NOT NULL DEFAULT 0,
 created_at timestamptz NOT NULL DEFAULT now(), updated_at timestamptz NOT NULL DEFAULT now(), UNIQUE(split_id,rule_id)
);
CREATE TABLE ledger (
 id uuid PRIMARY KEY, user_id uuid NOT NULL REFERENCES users(id), wallet_id uuid NOT NULL REFERENCES wallets(id),
 amount_kobo bigint NOT NULL CHECK(amount_kobo > 0), direction text NOT NULL CHECK(direction IN ('credit','debit')),
 description text NOT NULL, reference text NOT NULL UNIQUE, created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE idempotency_keys (
 user_id uuid NOT NULL REFERENCES users(id), key text NOT NULL, response jsonb, created_at timestamptz NOT NULL DEFAULT now(),
 PRIMARY KEY(user_id,key)
);
CREATE TABLE audit_log (
 id uuid PRIMARY KEY, user_id uuid NOT NULL REFERENCES users(id), action text NOT NULL,
 details jsonb NOT NULL DEFAULT '{}'::jsonb, created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX ledger_user_created_idx ON ledger(user_id,created_at DESC);
CREATE INDEX transfer_status_idx ON transfers(status,created_at);

-- +goose Down
DROP TABLE IF EXISTS audit_log, idempotency_keys, ledger, transfers, splits,
 rules, beneficiaries, wallets, kyc, reset_tokens, sessions, users CASCADE;
