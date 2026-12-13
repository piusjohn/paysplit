# PaySplit API

PaySplit is a Go backend for salary allocation into savings wallets and beneficiary transfers. Amounts are integer kobo. Protected endpoints require a JWT backed by a revocable database session. Passwords use Argon2id; beneficiary account numbers are encrypted with AES-GCM.

**Deployed API:** <https://paysplit-six.vercel.app>
**Health:** <https://paysplit-six.vercel.app/health>
**OpenAPI:** <https://paysplit-six.vercel.app/openapi.yaml>
**Browser test console:** <https://paysplit-six.vercel.app/>

## Local setup

Install Go 1.22+ and PostgreSQL. Create a local database and set the variables below. Never commit `.env` or provider secrets.

```sh
set -a
source .env
set +a
go run ./cmd/api
```

The service listens on the host-provided `PORT` (or defaults to `:8080` locally) and applies Goose migrations on startup. `GET /health` is a health check and `GET /openapi.yaml` serves the hand-written contract. Go does not load `.env` automatically; before running locally, use `set -a; source .env; set +a`. Required runtime variables: `DATABASE_URL`, `JWT_SECRET` (32+ bytes), and `PII_ENCRYPTION_KEY` (32+ bytes). ZeptoMail settings are `SMTP_HOST`, `SMTP_PORT`, `SMTP_USERNAME`, `SMTP_PASSWORD`, `SMTP_FROM`, and `PUBLIC_API_URL`.

Open `http://localhost:8080/` (or the deployed console URL above) for the minimal browser test console. It uses the same-origin API and keeps the access token in the current tab's `sessionStorage`. Use sandbox identity and account details only. It does not simulate salary deposits; the collection wallet must receive a sandbox pay-in before a split can run.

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

## Delivery status

The Vercel deployment is live. `/health` returned `200`, database migrations ran at startup, and account registration returned `200`. The API uses Vercel environment variables; local Go does not load `.env` automatically.

**Dojah flow launch is being corrected to use the provider's published hosted flow link.** The former session code called an unsupported initiation endpoint and returned 400. Set `DOJAH_FLOW_URL` to the published Sandbox EasyOnboard flow link from Dojah's Integration settings, with NIN/BVN and liveness enabled. The API appends a unique `reference_id`, saves it, and returns the flow link. Configure `DOJAH_WEBHOOK_SECRET`, subscribe the `kyc_widget` webhook to `https://paysplit-six.vercel.app/webhooks/dojah`, and verify `GET /v1/kyc` after Dojah sends the signed result. Dojah documents flow-link integration [here](https://guides.dojah.io/user-manual/identity-verification/easyonboard/verification-flows/integration).

**HePaid integration is implemented but still needs an end-to-end sandbox run.** Configure `HEPAID_API_KEY` and `HEPAID_WEBHOOK_SECRET`, register `https://paysplit-six.vercel.app/webhooks/hepaid`, then test collection-account provisioning, a sandbox pay-in, manual split, and the protected `/internal/transfers/process` worker. Keep all provider credentials in Vercel environment settings or ignored local `.env`.

The following assessment items remain incomplete: automatic pay-cycle scheduling; update/delete endpoints for wallets, beneficiaries, and rules; transactional email notifications; and the 3–5 minute demo video. Password reset emails are also unavailable until all ZeptoMail variables are configured in Vercel.

## Running checks

```sh
gofmt -w cmd internal
go test ./...
go vet ./...
```

PostgreSQL-backed split integration tests are in `internal/api/split_integration_test.go`. They create and drop an isolated schema and apply the Goose migration. Set `TEST_DATABASE_URL` to a disposable, direct (non-pooled) PostgreSQL database URL with schema creation and extension permissions to run them; without it, those integration cases are skipped. Never point this variable at a production database.

`vercel.json` configures the Go build. The API runs Goose migrations at startup. The live API URL is listed at the top of this README.

See [TOOL_CHOICES.md](TOOL_CHOICES.md) for the stack and integration status.
