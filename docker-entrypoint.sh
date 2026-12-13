#!/bin/sh
set -eu

: "${DATABASE_URL:?DATABASE_URL is required}"
/app/goose -dir /app/migrations postgres "$DATABASE_URL" up
exec /app/paysplit
