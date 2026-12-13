# PaySplit API

Go API scaffold using Go 1.22, chi, pgx, PostgreSQL and goose migrations. Money uses integer kobo. Protected routes require a signed bearer JWT backed by a revocable server-side session. Passwords use Argon2id; beneficiary account numbers use AES-GCM with an external key.

## Local setup

Install Go 1.22+, PostgreSQL, and the Goose CLI. Create a local database and export the variables below. Never commit `.env` or provider secrets.

```sh
export DATABASE_URL='postgres://localhost/paysplit?sslmode=disable'
export JWT_SECRET="$(openssl rand -base64 48)"
export PII_ENCRYPTION_KEY="$(openssl rand -base64 48)"
go install github.com/pressly/goose/v3/cmd/goose@v3.24.1
goose -dir migrations postgres "$DATABASE_URL" up
go run ./cmd/api
```

The service listens on Render's `PORT` (or `:8080` locally). `GET /health` is a health check and `GET /openapi.yaml` serves the hand-written contract. Go does not load `.env` automatically; before running locally, use `set -a; source .env; set +a`. Required runtime variables: `DATABASE_URL`, `JWT_SECRET` (32+ bytes), and `PII_ENCRYPTION_KEY` (32+ bytes). ZeptoMail settings are `SMTP_HOST`, `SMTP_PORT`, `SMTP_USERNAME`, `SMTP_PASSWORD`, `SMTP_FROM`, and `PUBLIC_API_URL`.

## API

`POST /v1/auth/register`, `POST /v1/auth/login`, and password reset routes are public. Remaining `/v1` routes require `Authorization: Bearer <token>`.

- `POST /v1/auth/logout`, `GET /v1/me`
- `GET|POST /v1/wallets`
- `GET|POST /v1/beneficiaries` (account number is encrypted in Postgres; responses show last four only)
- `GET|POST /v1/rules` (exactly one of `destination_wallet_id` or `beneficiary_id`; fixed kobo amount, or percentage in basis points; 1000 = 10%; optional nonnegative `position` controls order within each rule kind)
- `POST /v1/splits` (no request body; requires `Idempotency-Key`; atomically splits the current collection balance, with remainder credited to the user's first-created savings wallet)
- `GET /v1/transactions`, `GET /v1/kyc`, `POST /v1/kyc/session` (starts a Dojah EasyOnboard session and returns its hosted URL)
- `POST /v1/collection-account` (KYC verified users provision a HePaid wallet funding account; the supplied NIN/BVN is passed to HePaid and not persisted)
- `POST /webhooks/dojah` and `POST /webhooks/hepaid` (provider signed webhook endpoints)
- `POST /internal/transfers/process` (worker endpoint protected by `TRANSFER_WORKER_TOKEN`; dispatches pending transfers)

The split planner applies fixed rules first, then percentage rules to the remaining balance, rounding down to whole kobo. Any remainder is credited to the user's first-created savings wallet. The unique `(user_id, wallet_id, cycle_key)` database constraint is the final defense against a repeated cycle. See the `internal/split` package.

Example registration and wallet calls:

```sh
curl -X POST http://localhost:8080/v1/auth/register \
  -H 'Content-Type: application/json' \
  -d '{"email":"you@example.com","password":"a-long-unique-password"}'
curl http://localhost:8080/v1/wallets -H "Authorization: Bearer $TOKEN"
```

## Current delivery status

Authentication, the split planner, PostgreSQL split transaction, HePaid wallet funding accounts and transfers, and signed, deduplicated provider event handling are implemented. Dojah sessions are created through its sandbox EasyOnboard endpoint; KYC is marked verified only from a valid signed webhook reporting a completed BVN/NIN flow with liveness. Configure a published EasyOnboard flow with liveness in Dojah and set `DOJAH_WIDGET_ID`, `DOJAH_API_KEY` (or `DOJAH_SECRET_KEY`), `DOJAH_APP_ID`, `DOJAH_WEBHOOK_SECRET`, and `DOJAH_API_BASE_URL=https://sandbox.dojah.io`. Register `POST /webhooks/dojah` with the `kyc_widget` service. Set HePaid API and webhook credentials, then register `POST /webhooks/hepaid` in the HePaid test console. Set a long random `TRANSFER_WORKER_TOKEN` and schedule authenticated POST requests to `/internal/transfers/process`.

Automated pay-cycle scheduling, transactional notification emails, deployment, and a live API URL remain to be completed. Password reset emails require ZeptoMail environment values.

## Running checks

```sh
gofmt -w cmd internal
go test ./...
go vet ./...
```

PostgreSQL-backed split integration tests are in `internal/api/split_integration_test.go`. They create and drop an isolated schema and apply the Goose migration. Set `TEST_DATABASE_URL` to a disposable, direct (non-pooled) PostgreSQL database URL with schema creation and extension permissions to run them; without it, those integration cases are skipped. Never point this variable at a production database.

The Docker entrypoint runs Goose migrations before starting the API. `render.yaml` describes the free Render web service; connect the repository, supply the unsynced environment values, and deploy. Render free web services can spin down after inactivity, so the first request after idle can be delayed.

See [TOOL_CHOICES.md](TOOL_CHOICES.md) for the stack and integration status.
