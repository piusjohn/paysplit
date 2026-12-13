# Tool choices

| Concern | Choice | Why / state |
| --- | --- | --- |
| Language | Go 1.22+ | Compiled service with a small runtime footprint. |
| Router | chi | Small composable router and middleware. |
| Database | PostgreSQL on Neon free tier | Managed relational storage; PostgreSQL constraints enforce uniqueness and money invariants. Not provisioned yet. |
| Driver | pgx | Native PostgreSQL driver and pool. |
| Migrations | Goose | Versioned SQL migrations. |
| Queries | Plain pgx | Keeps this small assessment implementation direct; sqlc can be introduced when query count grows. |
| Validation | go-playground/validator | Struct tag validation at HTTP boundaries. |
| Authentication | golang-jwt + Argon2id | Signed short lived sessions with DB revocation; salted password hashes. Reset tokens are random, hashed, expiring and single use. |
| Money | `int64` kobo | No floating point money calculations. Percentage allocations round down. |
| Scheduling | External cron | The protected worker endpoint is ready for a scheduler; scheduled pay-cycle split triggering still needs an endpoint and cron configuration. |
| Queue | PostgreSQL transfers table | Durable transfer state and unique idempotency keys; a protected worker dispatches pending transfers through HePaid and signed webhooks reconcile outcomes. |
| KYC | Dojah EasyOnboard sandbox | Starts a hosted verification link through the API and trusts only the signed `kyc_widget` webhook. Configure a published widget with NIN/BVN plus liveness. |
| Payments | HePaid sandbox | Uses HePaid wallet funding accounts, idempotent transfers from those wallets, and signed wallet-credit/transfer webhooks. No client-supplied income is accepted. |
| Email | ZeptoMail SMTP | Reset email can use environment configured SMTP; credentials are not present in source. |
| API docs | Handwritten `openapi.yaml` | Served at `/openapi.yaml`; import into Swagger UI/Scalar. |
| Hosting | Vercel Hobby + Neon | Vercel's Go runtime supports the existing `chi` server; `vercel.json` configures the build and Goose migrations run at startup. Hobby is free for personal projects. |
| Secrets | Environment / deployment secret store | `.env` ignored by git; no credentials are hardcoded. |

Provider credentials are read from environment variables. Local values belong in ignored `.env`; deployment values belong in the host's secret settings. Do not put sandbox credentials in source control.
