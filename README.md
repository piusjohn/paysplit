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

The service listens on `:8080`. `GET /health` is a health check, `GET /openapi.yaml` serves the hand-written contract, and Swagger UI is available at `/docs` in external tooling (for example, import the YAML into Swagger Editor). Required runtime variables: `DATABASE_URL`, `JWT_SECRET` (32+ bytes), and `PII_ENCRYPTION_KEY` (32+ bytes). ZeptoMail settings are `SMTP_HOST`, `SMTP_PORT`, `SMTP_USERNAME`, `SMTP_PASSWORD`, `SMTP_FROM`, and `PUBLIC_API_URL`.

## API

`POST /v1/auth/register`, `POST /v1/auth/login`, and password reset routes are public. Remaining `/v1` routes require `Authorization: Bearer <token>`.

- `POST /v1/auth/logout`, `GET /v1/me`
- `GET|POST /v1/wallets`
- `GET|POST /v1/beneficiaries` (account number is encrypted in Postgres; responses show last four only)
- `GET|POST /v1/rules` (exactly one of `destination_wallet_id` or `beneficiary_id`; fixed kobo amount, or percentage in basis points; 1000 = 10%; optional nonnegative `position` controls order within each rule kind)
- `POST /v1/splits` (no request body; requires `Idempotency-Key`; atomically splits the current collection balance, with remainder credited to the user's first-created savings wallet)
- `GET /v1/transactions`, `GET /v1/kyc`, `POST /v1/kyc/session`

The split planner applies fixed rules first, then percentage rules to the remaining balance, rounding down to whole kobo. Any remainder is credited to the user's first-created savings wallet. The unique `(user_id, wallet_id, cycle_key)` database constraint is the final defense against a repeated cycle. See the `internal/split` package.

Example registration and wallet calls:

```sh
curl -X POST http://localhost:8080/v1/auth/register \
  -H 'Content-Type: application/json' \
  -d '{"email":"you@example.com","password":"a-long-unique-password"}'
curl http://localhost:8080/v1/wallets -H "Authorization: Bearer $TOKEN"
```

## Current delivery status

Authentication, database schema, input validation, the pure split planner, and a small stdlib test suite are present. **This is not yet a complete fintech integration or a deployed assessment deliverable.** The Go toolchain is not installed in the current environment, so the code could not be compiled or tests executed here.

Dojah KYC, HePaid collection accounts/transfers/webhooks, idempotent provider transfer execution, automated cycle scheduling, and notification emails are not fully wired. Password reset token creation and confirmation are implemented, but sending requires ZeptoMail SMTP environment values. The supplied HePaid docs address could not be accessed, and Dojah credentials/configuration are absent; provider code must follow their verified sandbox contracts. Do not credit a wallet from a client supplied pay-in or mark KYC verified without a signed provider callback. Deployment and live URL are not configured.

## Running checks

```sh
gofmt -w cmd internal
go test ./...
go vet ./...
```

Migrate with Goose before starting the API. Production deployment needs TLS, rate limiting, managed PostgreSQL, secure secret injection, backups, monitoring, and provider webhook replay protection.

See [TOOL_CHOICES.md](TOOL_CHOICES.md) for the stack and integration status.
