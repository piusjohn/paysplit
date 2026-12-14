-- +goose Up
CREATE TABLE split_jobs (
 id uuid PRIMARY KEY,
 user_id uuid NOT NULL REFERENCES users(id),
 wallet_id uuid NOT NULL REFERENCES wallets(id),
 provider text NOT NULL,
 payment_reference text NOT NULL,
 event_id text NOT NULL,
 cycle_key text NOT NULL,
 idempotency_key text NOT NULL UNIQUE,
 split_id uuid REFERENCES splits(id),
 status text NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','processing','completed','failed')),
 attempts integer NOT NULL DEFAULT 0,
 last_error text,
 created_at timestamptz NOT NULL DEFAULT now(),
 updated_at timestamptz NOT NULL DEFAULT now(),
 UNIQUE(wallet_id,payment_reference),
 UNIQUE(user_id,wallet_id,cycle_key)
);
CREATE INDEX split_jobs_status_idx ON split_jobs(status,created_at);

-- +goose Down
DROP TABLE IF EXISTS split_jobs;
