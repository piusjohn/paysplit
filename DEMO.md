# PaySplit API demo

The guided demo UI is served at `/` by the API. Start the server below, then open `http://localhost:8080/` and follow the numbered steps. No separate frontend build is needed. The UI calls the API directly; use sandbox credentials and test identity data only.

You can also exercise each route with `curl` using the steps below.

## 1. Start the API

Configure `.env` with a disposable PostgreSQL `DATABASE_URL`, `JWT_SECRET`, and `PII_ENCRYPTION_KEY`, then start the service:

```sh
set -a
source .env
set +a
go run ./cmd/api
```

In a second terminal, set the API URL and demo account details. Use a new email for each registration:

```sh
export API_BASE=http://localhost:8080
export DEMO_EMAIL="demo-$(date +%s)@example.com"
export DEMO_PASSWORD='replace-this-with-a-long-test-password'
```

Check the service and API contract:

```sh
curl -fsS "$API_BASE/health"
curl -fsS "$API_BASE/openapi.yaml" -o /tmp/paysplit-openapi.yaml
```

## 2. Register and start KYC

```sh
AUTH=$(curl -fsS -X POST "$API_BASE/v1/auth/register" \
  -H 'Content-Type: application/json' \
  -d "{\"email\":\"$DEMO_EMAIL\",\"password\":\"$DEMO_PASSWORD\"}")
TOKEN=$(printf '%s' "$AUTH" | jq -r '.access_token')
test -n "$TOKEN" && test "$TOKEN" != null

curl -fsS -X POST "$API_BASE/v1/kyc/session" \
  -H "Authorization: Bearer $TOKEN"
```

Open the returned `verification_url` and complete the Dojah sandbox flow using its test identity. Wait for the signed callback, then check:

```sh
curl -fsS "$API_BASE/v1/kyc" -H "Authorization: Bearer $TOKEN"
```

Continue once the status is `verified`.

## 3. Create the collection account and split rule

Set `DEMO_BVN` or `DEMO_NIN` to a **provider-approved sandbox identity**. Do not use real identity details.

```sh
curl -fsS -X POST "$API_BASE/v1/collection-account" \
  -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  -d "{\"identity_type\":\"Bvn\",\"identity_number\":\"$DEMO_BVN\"}"

curl -fsS "$API_BASE/v1/wallets" -H "Authorization: Bearer $TOKEN"
```

Create a test beneficiary with the sandbox bank details from HePaid. Its account number is encrypted before storage:

```sh
BENEFICIARY=$(curl -fsS -X POST "$API_BASE/v1/beneficiaries" \
  -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"name":"Demo recipient","account_number":"0123456789","bank_code":"001"}')
BENEFICIARY_ID=$(printf '%s' "$BENEFICIARY" | jq -r '.id')
```

Replace the example account number and bank code with HePaid sandbox test details. Add a fixed ₦5,000 transfer rule (amounts are in kobo):

```sh
curl -fsS -X POST "$API_BASE/v1/rules" \
  -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  -d "{\"beneficiary_id\":\"$BENEFICIARY_ID\",\"kind\":\"fixed\",\"value\":500000,\"position\":0}"
```

## 4. Trigger and inspect the split

In the HePaid sandbox, send a test pay-in of at most ₦100,000 to the collection account. Configure the provider callback to reach:

```text
POST $API_BASE/webhooks/hepaid
```

For a local API, the provider needs a public HTTPS callback URL that forwards to your machine. Once the signed callback arrives, the API queues and attempts the automatic split. Run the protected worker to process retries, the beneficiary transfer, and one email:

```sh
curl -fsS -X POST "$API_BASE/internal/transfers/process" \
  -H "Authorization: Bearer $TRANSFER_WORKER_TOKEN"
```

Inspect the resulting movements and notifications:

```sh
curl -fsS "$API_BASE/v1/transactions" -H "Authorization: Bearer $TOKEN"
curl -fsS "$API_BASE/v1/notifications" -H "Authorization: Bearer $TOKEN"
```

Download a statement by supplying ISO 8601 `from` and `to` timestamps to `/v1/transactions.csv`.

## Before recording

- Configure the current Dojah, HePaid, email, and worker secrets in the deployment or local environment. Never paste them into this file or source control.
- Set Dojah and HePaid webhook URLs to the same API origin used for the demo.
- Complete KYC beforehand so the recording can focus on the pay-in and split.
- The demo caps are ₦50,000 per split / ₦100,000 daily for unverified users and ₦1,000,000 / ₦5,000,000 for verified users. They are assessment defaults, not production policy.
