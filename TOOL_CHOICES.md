# Tool choices

| Concern | Choice | Why / state |
| --- | --- | --- |
| Language | Go 1.22+ | Compiled service with a small runtime footprint. |
| Router | chi | Small composable router and middleware. |
| Database | PostgreSQL on Neon | Managed PostgreSQL configured for the deployed API through `DATABASE_URL`; migrations run at startup. |
| Driver | pgx | Native PostgreSQL driver and pool. |
| Migrations | Goose | Versioned SQL migrations. |
| Queries | Plain pgx | Keeps this small assessment implementation direct; sqlc can be introduced when query count grows. |
| Validation | go-playground/validator | Struct tag validation at HTTP boundaries. |
| Authentication | golang-jwt + Argon2id | Signed short lived sessions with DB revocation; salted password hashes. Reset tokens are random, hashed, expiring and single use. |
| Money | `int64` kobo | No floating point money calculations. Percentage allocations round down. |
| Scheduling | External cron | GitHub Actions or cron-job.org can invoke protected worker endpoints on a schedule. |
| Queue | PostgreSQL transfers table | Durable transfer state with idempotency keys; a protected worker dispatches pending transfers through HePaid and signed webhooks reconcile outcomes. |
| KYC | Dojah EasyOnboard sandbox | Published hosted flow link with a per-session reference ID and signed `kyc_widget` webhook handling. |
| Payments | HePaid sandbox | Collection funding accounts, transfer processing, and signed wallet-credit/transfer webhooks. |
| Email | ZeptoMail SMTP | SMTP adapter for account email flows, configured through environment variables. |
| API docs | Handwritten `openapi.yaml` | Served at `/openapi.yaml`; import into Swagger UI/Scalar. |
| Hosting | Vercel Hobby + Neon | The Go API is deployed at `https://paysplit-six.vercel.app`; `vercel.json` configures the Go build and Goose migrations run at startup. |
| Secrets | Environment / deployment secret store | `.env` ignored by git; no credentials are hardcoded. |

Provider credentials are read from environment variables. Local values belong in ignored `.env`; deployment values belong in the host's secret settings. Do not put sandbox credentials in source control.
