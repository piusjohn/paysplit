# PaySplit API

PaySplit is a Go API for splitting a user's salary between savings wallets and beneficiary transfers. The API uses PostgreSQL, integer kobo amounts, JWT sessions, and an append-only ledger.

## Live project

- **Browser test console:** <https://paysplit-six.vercel.app/>
- **Health check:** <https://paysplit-six.vercel.app/health>
- **OpenAPI specification:** <https://paysplit-six.vercel.app/openapi.yaml>

The deployed health endpoint returned `200` during the submission checks. The browser console is served by the same API and uses the same-origin routes.

## Run locally

Requirements: Go 1.22+ and PostgreSQL.

1. Create a PostgreSQL database.
2. Copy `.env.example` to `.env` and set `DATABASE_URL`, `JWT_SECRET`, and `PII_ENCRYPTION_KEY`. Use at least 32 random bytes for the latter two. Add provider values only when testing those integrations. Set `CORS_ALLOWED_ORIGINS` to a comma-separated list of exact browser-client origins; native mobile clients do not use CORS.
3. Start the API:

```sh
set -a
source .env
set +a
go run ./cmd/api
```

The server defaults to port 8080 locally. Goose migrations run at startup. Go does not load `.env` automatically. Open <http://localhost:8080/> for the browser console.

Never commit `.env` or paste provider secrets into source control. Use sandbox identities and payment credentials only; the sample is not configured for real money.

## Exercise the API

Register or log in to receive an access token:

```sh
curl -X POST http://localhost:8080/v1/auth/register \
  -H 'Content-Type: application/json' \
  -d '{"email":"you@example.com","password":"a-long-unique-password"}'
```

Use the returned `access_token` on protected routes:

```sh
curl http://localhost:8080/v1/wallets \
  -H 'Authorization: Bearer YOUR_ACCESS_TOKEN'

curl -X POST http://localhost:8080/v1/splits \
  -H 'Authorization: Bearer YOUR_ACCESS_TOKEN' \
  -H 'Idempotency-Key: manual-demo-001'
```

The split endpoint takes no income amount from the client. It allocates the collection wallet's current balance. A zero balance returns `422`.

## API overview

Registration creates a collection wallet and a savings wallet. Protected routes require `Authorization: Bearer <token>`.

| Area | Routes | Notes |
| --- | --- | --- |
| Authentication | `POST /v1/auth/register`, `POST /v1/auth/login`, `POST /v1/auth/logout`, `GET /v1/me`, `DELETE /v1/me` | Argon2id password hashes; revocable database sessions. Failed sign-ins and password reset requests are rate limited per client, and failed sign-ins per account. Account deletion requires the account email and is refused while financial history exists; audit records are anonymized. |
| Wallets | `GET|POST /v1/wallets`, `GET|PATCH|DELETE /v1/wallets/{id}` | Delete is allowed only for empty savings wallets with no ledger or rule references. |
| Beneficiaries | `GET|POST /v1/beneficiaries`, `GET|PATCH|DELETE /v1/beneficiaries/{id}` | Account numbers are encrypted at rest; responses expose only the last four digits. Referenced beneficiaries cannot be deleted. |
| Rules | `GET|POST /v1/rules`, `GET|PUT|DELETE /v1/rules/{id}` | Fixed kobo values or percentage basis points; exactly one wallet or beneficiary destination. Rules with transfer history cannot be deleted. |
| Splits | `POST /v1/splits` | Requires `Idempotency-Key`; splits the collection balance within one database transaction and enforces the KYC per-split and daily caps below. |
| Ledger, statements, and KYC | `GET /v1/transactions`, `GET /v1/transactions/{id}`, `GET /v1/transactions.csv`, `GET /v1/kyc`, `POST /v1/kyc/session` | CSV statements cover a requested period up to 366 days. The KYC session returns the published Dojah flow URL with a unique reference ID. A Dojah callback marks the user verified only when the overall status and the identity and selfie/liveness steps all passed; a session that finished but failed is rejected, and a late in-progress event cannot reopen a decision. |
| Notifications | `GET /v1/notifications`, `POST /v1/notifications/{id}/read` | KYC, pay-in, split, and transfer events create in-app notifications and email outbox entries. |
| Collection account | `GET|POST /v1/collection-account` | Gets the authenticated user's account or provisions a HePaid funding account for a verified user. Submitted NIN/BVN is not persisted. |
| Provider callbacks | `POST /webhooks/dojah`, `POST /webhooks/hepaid` | Signed, deduplicated webhook handlers. |
| Worker | `POST /internal/transfers/process` | Protected by `TRANSFER_WORKER_TOKEN`; drains automatic split jobs, submits one beneficiary transfer, and sends one queued event email per call. |

The split engine applies fixed rules first, then percentage rules to the remaining amount. Percentage calculations round down to whole kobo; the remainder goes to savings. Savings allocations use paired ledger entries, and beneficiary allocations create pending transfers. A HePaid pay-in is deduplicated by provider event and transaction reference, credited to the collection wallet, and queued for an automatic split using a stable payment-cycle key. The webhook attempts the split immediately; the worker retries durable pending jobs. See [`internal/split`](internal/split).

Savings use internal ledger-backed wallets. Assessment-only split caps are ₦50,000 per split and ₦100,000 total split income per Nigeria calendar day for users who are not verified; verified users have ₦1,000,000 per split and ₦5,000,000 per day. An over-limit split is rejected before ledger changes, leaving the collection balance intact. These demo values are not regulatory guidance and must be replaced with approved policy before any real-money use.

Wallet, beneficiary, rule, split, and transfer row changes also create compact audit records in `audit_log` within the same database transaction. Audit details omit beneficiary account ciphertext and provider credentials; KYC outcomes are recorded separately without retaining the full identity payload.

The OpenAPI document is available at `/openapi.yaml` and in the repository as [`openapi.yaml`](openapi.yaml).

## Checks

```sh
gofmt -l cmd internal migrations
go vet ./...
go test ./...
```

CI runs the same checks on every push to `main` and every pull request ([`ci.yml`](.github/workflows/ci.yml)), with a disposable PostgreSQL service so the integration tests execute there as well. Split planner unit tests are in `internal/split`. PostgreSQL integration tests are in `internal/api/split_integration_test.go`; set `TEST_DATABASE_URL` to a disposable direct PostgreSQL URL to run them locally. Without it, database-backed cases skip. Never use a production database for these tests.

## Scheduled processing

The repository includes [a GitHub Actions workflow](.github/workflows/paysplit-worker.yml) that invokes the worker every five minutes and supports manual runs. Add these repository secrets in GitHub Actions settings:

- `PAYSPLIT_API_URL`: the deployed API origin, such as `https://paysplit-six.vercel.app`.
- `TRANSFER_WORKER_TOKEN`: the same strong random token configured in the API deployment.

The job processes queued split retries and advances the transfer and email queues. Keep the provider endpoints and credentials in the deployment secret store; use sandbox credentials only.

## Short demo outline

1. Register a test user and show the automatically created collection and savings wallets.
2. Start the Dojah hosted flow and show the verified callback result.
3. Create the HePaid collection account, fund it with a sandbox pay-in, and show the automatic split and ledger entries.
4. Show a beneficiary transfer moving through pending to its signed callback result, then show the notification and CSV statement.

The browser console at `/` is a step-by-step API demo client; it does not replace a recorded end-to-end sandbox demo.

For copyable API-only steps, see the [demo runbook](DEMO.md). It uses `curl` and does not require a frontend.

## Deployment

The Vercel build is configured in `vercel.json`. Runtime configuration is supplied through Vercel environment variables; migrations run when the service starts.

Migrations are skipped automatically when `VERCEL_ENV` is `preview`, because `DATABASE_URL` is normally shared between the preview and production environments and a branch preview must not migrate the production database. Set `SKIP_MIGRATIONS` to `1` or `0` to override that decision explicitly. The sign-in and password reset limits are in-process counters: they bound abuse per instance, and a shared counter store would be needed for a strict global quota. Configure Dojah with `DOJAH_FLOW_URL` and `DOJAH_WEBHOOK_SECRET`, HePaid with `HEPAID_API_KEY` and `HEPAID_WEBHOOK_SECRET`, and the transfer worker with `TRANSFER_WORKER_TOKEN`. ZeptoMail settings are optional and are listed in `.env.example`. Keep credentials in the deployment secret settings or ignored local `.env`. See [`TOOL_CHOICES.md`](TOOL_CHOICES.md) for the stack and provider choices.
