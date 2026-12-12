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
| Scheduling | External cron | The intended trigger is a protected, idempotent server endpoint. Scheduler route is not implemented yet. |
| Queue | PostgreSQL transfers table | Durable transfer state and unique idempotency keys; provider worker/state machine still needs implementation. |
| KYC | Dojah sandbox | Chosen per the brief, but no credentials and verified sandbox callback details are configured yet. |
| Payments | HePaid sandbox | Chosen per the brief, but the supplied docs URL was unavailable to inspect; no guessed API contract is implemented. |
| Email | ZeptoMail SMTP | Reset email can use environment configured SMTP; credentials are not present in source. |
| API docs | Handwritten `openapi.yaml` | Served at `/openapi.yaml`; import into Swagger UI/Scalar. |
| Hosting | Render or Fly.io | Candidate free host, not deployed. Confirm current free tier and persistent database requirements before deployment. |
| Secrets | Environment / deployment secret store | `.env` ignored by git; no credentials are hardcoded. |

The request included rotation of the HePaid and SMTP credentials. I do not have access to those provider dashboards, so I could not rotate them. Rotate both from their respective consoles before using them; keep the new values only in the deployment secret store.
