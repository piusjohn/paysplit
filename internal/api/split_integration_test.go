package api

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"
)

type splitFixture struct {
	db            *pgxpool.Pool
	api           *API
	userID        string
	collectionID  string
	savingsID     string
	destinationID string
}

func newSplitFixture(t *testing.T, balance int64) *splitFixture {
	t.Helper()
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("set TEST_DATABASE_URL to a disposable PostgreSQL database to run integration tests")
	}

	ctx := context.Background()
	admin, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal("connect to test PostgreSQL database")
	}
	t.Cleanup(admin.Close)

	schema := "paysplit_test_" + strings.ReplaceAll(newID(), "-", "")
	quotedSchema := pgx.Identifier{schema}.Sanitize()
	if _, err = admin.Exec(ctx, `CREATE SCHEMA `+quotedSchema); err != nil {
		t.Fatalf("create isolated test schema: %s", safePostgresError(err))
	}
	t.Cleanup(func() {
		_, _ = admin.Exec(context.Background(), `DROP SCHEMA `+quotedSchema+` CASCADE`)
	})

	parsed, err := url.Parse(dsn)
	if err != nil {
		t.Fatal("parse test database URL")
	}
	query := parsed.Query()
	query.Set("search_path", schema)
	parsed.RawQuery = query.Encode()
	isolatedDSN := parsed.String()

	connConfig, err := pgx.ParseConfig(isolatedDSN)
	if err != nil {
		t.Fatal("configure isolated test schema")
	}
	connConfig.DefaultQueryExecMode = pgx.QueryExecModeSimpleProtocol
	sqlDB := stdlib.OpenDB(*connConfig)
	sqlDB.SetMaxOpenConns(1)
	sqlDB.SetMaxIdleConns(1)
	t.Cleanup(func() { _ = sqlDB.Close() })
	sqlConn, err := sqlDB.Conn(ctx)
	if err != nil {
		t.Fatal("connect to isolated migration schema")
	}
	defer sqlConn.Close()
	if _, err = sqlConn.ExecContext(ctx, `SET search_path TO `+quotedSchema); err != nil {
		t.Fatal("select isolated migration schema")
	}
	var currentSchema string
	if err = sqlConn.QueryRowContext(ctx, `SELECT current_schema()`).Scan(&currentSchema); err != nil {
		t.Fatal("verify isolated migration schema")
	}
	if currentSchema != schema {
		t.Fatalf("database connection selected schema %q instead of its isolated schema", currentSchema)
	}
	var hasGooseTable bool
	if err = sqlConn.QueryRowContext(ctx, `SELECT to_regclass('goose_db_version') IS NOT NULL`).Scan(&hasGooseTable); err != nil {
		t.Fatal("verify isolated migration schema")
	}
	if hasGooseTable {
		t.Fatal("new isolated schema unexpectedly has a Goose migration table")
	}
	if err = sqlConn.Close(); err != nil {
		t.Fatal("release isolated migration connection")
	}
	if err = goose.SetDialect("postgres"); err != nil {
		t.Fatal("configure Goose")
	}
	if err = goose.Up(sqlDB, filepath.Join("..", "..", "migrations")); err != nil {
		t.Fatalf("apply migrations to isolated test schema: %s", safePostgresError(err))
	}

	poolConfig, err := pgxpool.ParseConfig(isolatedDSN)
	if err != nil {
		t.Fatal("configure isolated test connection pool")
	}
	poolConfig.ConnConfig.DefaultQueryExecMode = pgx.QueryExecModeSimpleProtocol
	poolConfig.AfterConnect = func(ctx context.Context, conn *pgx.Conn) error {
		_, err := conn.Exec(ctx, `SET search_path TO `+quotedSchema)
		return err
	}
	db, err := pgxpool.NewWithConfig(ctx, poolConfig)
	if err != nil {
		t.Fatal("connect to isolated test schema")
	}
	t.Cleanup(db.Close)

	fixture := &splitFixture{
		db:            db,
		api:           New(db),
		userID:        newID(),
		collectionID:  newID(),
		savingsID:     newID(),
		destinationID: newID(),
	}
	if _, err = db.Exec(ctx, `INSERT INTO users(id,email,password_hash,password_salt) VALUES($1,$2,$3,$4)`, fixture.userID, fixture.userID+"@test.invalid", []byte("hash"), []byte("salt")); err != nil {
		t.Fatal("insert test user")
	}
	if _, err = db.Exec(ctx, `INSERT INTO kyc(user_id,status) VALUES($1,'verified')`, fixture.userID); err != nil {
		t.Fatal("insert test KYC state")
	}
	_, err = db.Exec(ctx, `INSERT INTO wallets(id,user_id,name,kind,currency,balance_kobo) VALUES($1,$2,'Collection','collection','NGN',$3)`, fixture.collectionID, fixture.userID, balance)
	if err == nil {
		_, err = db.Exec(ctx, `INSERT INTO wallets(id,user_id,name,kind,currency,balance_kobo,created_at) VALUES($1,$2,'Savings','savings','NGN',0,now()-interval '1 day')`, fixture.savingsID, fixture.userID)
	}
	if err == nil {
		_, err = db.Exec(ctx, `INSERT INTO wallets(id,user_id,name,kind,currency,balance_kobo) VALUES($1,$2,'Goal savings','savings','NGN',0)`, fixture.destinationID, fixture.userID)
	}
	if err != nil {
		t.Fatal("insert test wallets")
	}
	return fixture
}

func safePostgresError(err error) string {
	var postgresError *pgconn.PgError
	if errors.As(err, &postgresError) {
		return fmt.Sprintf("PostgreSQL %s: %s", postgresError.Code, postgresError.Message)
	}
	return fmt.Sprintf("database operation failed (%T)", err)
}

func (f *splitFixture) addRule(t *testing.T, kind string, value int64, position int, destinationID, beneficiaryID any) string {
	t.Helper()
	id := newID()
	_, err := f.db.Exec(context.Background(), `
		INSERT INTO rules(id,user_id,destination_wallet_id,beneficiary_id,kind,value,position)
		VALUES($1,$2,$3,$4,$5,$6,$7)`, id, f.userID, destinationID, beneficiaryID, kind, value, position)
	if err != nil {
		t.Fatal("insert test rule")
	}
	return id
}

func (f *splitFixture) trigger(key, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "/v1/splits", strings.NewReader(body))
	req.Header.Set("Idempotency-Key", key)
	req = req.WithContext(context.WithValue(req.Context(), userKey, f.userID))
	response := httptest.NewRecorder()
	f.api.CreateSplit(response, req)
	return response
}

func (f *splitFixture) hePaidWebhook(t *testing.T, body []byte) *httptest.ResponseRecorder {
	t.Helper()
	const secret = "test-hepaid-webhook-secret"
	t.Setenv("HEPAID_WEBHOOK_SECRET", secret)
	timestamp := fmt.Sprintf("%d", time.Now().Unix())
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = fmt.Fprintf(mac, "%s.", timestamp)
	_, _ = mac.Write(body)
	req := httptest.NewRequest(http.MethodPost, "/webhooks/hepaid", bytes.NewReader(body))
	req.Header.Set("HePaid-Signature", "t="+timestamp+",v1="+hex.EncodeToString(mac.Sum(nil)))
	response := httptest.NewRecorder()
	f.api.HePaidWebhook(response, req)
	return response
}

func TestCreateSplitPostgresMovesSavingsAndReconciles(t *testing.T) {
	f := newSplitFixture(t, 10_003)
	f.addRule(t, "fixed", 1_000, 0, f.destinationID, nil)
	f.addRule(t, "percentage", 3_333, 1, f.destinationID, nil)
	f.addRule(t, "percentage", 3_333, 2, f.destinationID, nil)

	response := f.trigger("split-savings", `{"income_kobo":999999999}`)
	if response.Code != http.StatusOK {
		t.Fatalf("split status = %d, body = %s", response.Code, response.Body.String())
	}
	var body struct {
		SplitID       string `json:"split_id"`
		CycleKey      string `json:"cycle_key"`
		IncomeKobo    int64  `json:"income_kobo"`
		RemainderKobo int64  `json:"remainder_kobo"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
		t.Fatal("decode split response")
	}
	if body.IncomeKobo != 10_003 {
		t.Fatalf("split income = %d, want collection balance 10003", body.IncomeKobo)
	}
	if body.CycleKey != "manual:"+body.SplitID {
		t.Fatalf("cycle key = %q, want manual:<split UUID>", body.CycleKey)
	}
	if body.RemainderKobo != 3_003 {
		t.Fatalf("remainder = %d, want 3003", body.RemainderKobo)
	}

	var collectionBalance, destinationBalance, defaultSavingsBalance int64
	if err := f.db.QueryRow(context.Background(), `SELECT balance_kobo FROM wallets WHERE id=$1`, f.collectionID).Scan(&collectionBalance); err != nil {
		t.Fatal("read collection balance")
	}
	if err := f.db.QueryRow(context.Background(), `SELECT balance_kobo FROM wallets WHERE id=$1`, f.destinationID).Scan(&destinationBalance); err != nil {
		t.Fatal("read destination balance")
	}
	if err := f.db.QueryRow(context.Background(), `SELECT balance_kobo FROM wallets WHERE id=$1`, f.savingsID).Scan(&defaultSavingsBalance); err != nil {
		t.Fatal("read remainder savings balance")
	}
	if collectionBalance != 0 || destinationBalance != 7_000 || defaultSavingsBalance != 3_003 {
		t.Fatalf("balances collection=%d destination=%d default savings=%d", collectionBalance, destinationBalance, defaultSavingsBalance)
	}

	var ledgerRows int
	if err := f.db.QueryRow(context.Background(), `SELECT count(*) FROM ledger WHERE split_id=$1`, body.SplitID).Scan(&ledgerRows); err != nil {
		t.Fatal("count split ledger rows")
	}
	if ledgerRows != 8 {
		t.Fatalf("ledger row count = %d, want 8 (two per savings move)", ledgerRows)
	}
	var badReferences int
	if err := f.db.QueryRow(context.Background(), `
		SELECT count(*) FROM ledger
		WHERE split_id=$1 AND reference !~ ('^split:' || $1::text || ':(remainder|[0-9a-f-]{36})$')`, body.SplitID).Scan(&badReferences); err != nil {
		t.Fatal("check split ledger references")
	}
	if badReferences != 0 {
		t.Fatalf("found %d malformed split ledger references", badReferences)
	}
}

func TestCreateSplitPostgresCreatesPendingBeneficiaryTransfer(t *testing.T) {
	f := newSplitFixture(t, 500)
	beneficiaryID := newID()
	if _, err := f.db.Exec(context.Background(), `
		INSERT INTO beneficiaries(id,user_id,name,account_ciphertext,account_last4,bank_code)
		VALUES($1,$2,'Test recipient',$3,'1234','001')`, beneficiaryID, f.userID, []byte("ciphertext")); err != nil {
		t.Fatal("insert test beneficiary")
	}
	f.addRule(t, "fixed", 500, 0, nil, beneficiaryID)

	response := f.trigger("split-beneficiary", "")
	if response.Code != http.StatusOK {
		t.Fatalf("split status = %d, body = %s", response.Code, response.Body.String())
	}
	var splitID string
	if err := json.Unmarshal(response.Body.Bytes(), &struct {
		SplitID *string `json:"split_id"`
	}{SplitID: &splitID}); err != nil {
		t.Fatal("decode split response")
	}
	var transferUser, transferSplit, transferKey, transferStatus string
	var transferCount int
	if err := f.db.QueryRow(context.Background(), `
		SELECT user_id,split_id,idempotency_key,status
		FROM transfers WHERE rule_id=(SELECT id FROM rules WHERE user_id=$1)`, f.userID).
		Scan(&transferUser, &transferSplit, &transferKey, &transferStatus); err != nil {
		t.Fatal("read pending transfer")
	}
	if transferUser != f.userID || transferSplit != splitID || transferKey == "" || transferStatus != "pending" {
		t.Fatalf("unexpected pending transfer user=%s split=%s key_present=%t status=%s", transferUser, transferSplit, transferKey != "", transferStatus)
	}
	if err := f.db.QueryRow(context.Background(), `SELECT count(*) FROM transfers WHERE split_id=$1`, splitID).Scan(&transferCount); err != nil {
		t.Fatal("count pending transfers")
	}
	if transferCount != 1 {
		t.Fatalf("transfer count = %d, want 1", transferCount)
	}
	var collectionBalance int64
	if err := f.db.QueryRow(context.Background(), `SELECT balance_kobo FROM wallets WHERE id=$1`, f.collectionID).Scan(&collectionBalance); err != nil {
		t.Fatal("read collection balance")
	}
	if collectionBalance != 0 {
		t.Fatalf("collection balance = %d, want 0", collectionBalance)
	}
}

func TestCreateSplitPostgresIdempotencyReturnsStoredResponse(t *testing.T) {
	f := newSplitFixture(t, 250)
	first := f.trigger("same-key", "")
	second := f.trigger("same-key", "")
	if first.Code != http.StatusOK || second.Code != http.StatusOK {
		t.Fatalf("split response statuses = %d and %d", first.Code, second.Code)
	}
	var firstBody, secondBody map[string]any
	if err := json.Unmarshal(first.Body.Bytes(), &firstBody); err != nil {
		t.Fatal("decode first response")
	}
	if err := json.Unmarshal(second.Body.Bytes(), &secondBody); err != nil {
		t.Fatal("decode retried response")
	}
	if firstBody["split_id"] != secondBody["split_id"] {
		t.Fatalf("retry split IDs differ: %v and %v", firstBody["split_id"], secondBody["split_id"])
	}
	var splits, ledgerRows, idempotencyRows int
	if err := f.db.QueryRow(context.Background(), `SELECT count(*) FROM splits WHERE user_id=$1`, f.userID).Scan(&splits); err != nil {
		t.Fatal("count splits")
	}
	if err := f.db.QueryRow(context.Background(), `SELECT count(*) FROM ledger WHERE user_id=$1`, f.userID).Scan(&ledgerRows); err != nil {
		t.Fatal("count ledger entries")
	}
	if err := f.db.QueryRow(context.Background(), `SELECT count(*) FROM idempotency_keys WHERE user_id=$1`, f.userID).Scan(&idempotencyRows); err != nil {
		t.Fatal("count idempotency records")
	}
	if splits != 1 || ledgerRows != 2 || idempotencyRows != 1 {
		t.Fatalf("retry created extra records: splits=%d ledger=%d idempotency=%d", splits, ledgerRows, idempotencyRows)
	}
}

func TestCreateSplitPostgresZeroBalanceAndInvalidRulesRollback(t *testing.T) {
	t.Run("zero balance", func(t *testing.T) {
		f := newSplitFixture(t, 0)
		response := f.trigger("zero-balance", "")
		if response.Code != http.StatusUnprocessableEntity {
			t.Fatalf("status = %d, want 422; body=%s", response.Code, response.Body.String())
		}
		assertNoSplitWrites(t, f)
	})

	t.Run("fixed rules exceed balance", func(t *testing.T) {
		f := newSplitFixture(t, 100)
		f.addRule(t, "fixed", 101, 0, f.destinationID, nil)
		response := f.trigger("overspend", "")
		if response.Code != http.StatusUnprocessableEntity {
			t.Fatalf("status = %d, want 422; body=%s", response.Code, response.Body.String())
		}
		assertNoSplitWrites(t, f)
	})
}

func TestCreateSplitPostgresRejectsPercentageTotalAbove100Percent(t *testing.T) {
	f := newSplitFixture(t, 100)
	f.addRule(t, "percentage", 6_000, 0, f.destinationID, nil)
	f.addRule(t, "percentage", 4_001, 1, f.destinationID, nil)
	response := f.trigger("percentage-overflow", "")
	if response.Code != http.StatusUnprocessableEntity {
		t.Fatalf("status = %d, want 422; body=%s", response.Code, response.Body.String())
	}
	assertNoSplitWrites(t, f)
}

func TestCreateSplitPostgresConcurrentTriggersOnlyAllocateBalanceOnce(t *testing.T) {
	f := newSplitFixture(t, 1_000)
	var wg sync.WaitGroup
	responses := make(chan int, 2)
	for _, key := range []string{"parallel-a", "parallel-b"} {
		wg.Add(1)
		go func(key string) {
			defer wg.Done()
			responses <- f.trigger(key, "").Code
		}(key)
	}
	wg.Wait()
	close(responses)
	var success, zeroBalance int
	for status := range responses {
		switch status {
		case http.StatusOK:
			success++
		case http.StatusUnprocessableEntity:
			zeroBalance++
		default:
			t.Fatalf("unexpected concurrent split status %d", status)
		}
	}
	if success != 1 || zeroBalance != 1 {
		t.Fatalf("got %d successful and %d zero-balance responses, want one each", success, zeroBalance)
	}
	var count int
	if err := f.db.QueryRow(context.Background(), `SELECT count(*) FROM splits WHERE user_id=$1`, f.userID).Scan(&count); err != nil {
		t.Fatal("count concurrent split records")
	}
	if count != 1 {
		t.Fatalf("split count = %d, want 1", count)
	}
}

func assertNoSplitWrites(t *testing.T, f *splitFixture) {
	t.Helper()
	var splits, ledgerRows, transferRows, keyRows int
	queries := []struct {
		query string
		dest  *int
	}{
		{`SELECT count(*) FROM splits WHERE user_id=$1`, &splits},
		{`SELECT count(*) FROM ledger WHERE user_id=$1`, &ledgerRows},
		{`SELECT count(*) FROM transfers WHERE user_id=$1`, &transferRows},
		{`SELECT count(*) FROM idempotency_keys WHERE user_id=$1`, &keyRows},
	}
	for _, item := range queries {
		if err := f.db.QueryRow(context.Background(), item.query, f.userID).Scan(item.dest); err != nil {
			t.Fatal("count split transaction side effects")
		}
	}
	if splits != 0 || ledgerRows != 0 || transferRows != 0 || keyRows != 0 {
		t.Fatalf("failed split left writes: splits=%d ledger=%d transfers=%d idempotency=%d", splits, ledgerRows, transferRows, keyRows)
	}
}

func TestCreateSplitPostgresLedgerIsAppendOnly(t *testing.T) {
	f := newSplitFixture(t, 100)
	response := f.trigger("append-only", "")
	if response.Code != http.StatusOK {
		t.Fatalf("split status = %d, body = %s", response.Code, response.Body.String())
	}
	var ledgerID string
	if err := f.db.QueryRow(context.Background(), `SELECT id FROM ledger WHERE user_id=$1 LIMIT 1`, f.userID).Scan(&ledgerID); err != nil {
		t.Fatal("read split ledger row")
	}
	if _, err := f.db.Exec(context.Background(), `UPDATE ledger SET description='mutated' WHERE id=$1`, ledgerID); err == nil {
		t.Fatal("ledger UPDATE unexpectedly succeeded")
	}
	if _, err := f.db.Exec(context.Background(), `DELETE FROM ledger WHERE id=$1`, ledgerID); err == nil {
		t.Fatal("ledger DELETE unexpectedly succeeded")
	}
}

func TestHePaidPayinAutomaticallySplitsOncePerPaymentReference(t *testing.T) {
	f := newSplitFixture(t, 0)
	if _, err := f.db.Exec(context.Background(), `UPDATE wallets SET provider_ref='provider-wallet-1' WHERE id=$1`, f.collectionID); err != nil {
		t.Fatal("set provider wallet reference")
	}
	makeEvent := func(eventID string) []byte {
		body, err := json.Marshal(map[string]any{
			"id": eventID, "type": "wallet.credited",
			"data": map[string]any{
				"wallet":      map[string]string{"reference": "provider-wallet-1"},
				"transaction": map[string]any{"reference": "payment-reference-1", "amountPaid": 100_003, "fee": 3, "feePaidBy": "Recipient"},
			},
		})
		if err != nil {
			t.Fatal("encode HePaid event")
		}
		return body
	}
	first := f.hePaidWebhook(t, makeEvent("event-1"))
	if first.Code != http.StatusOK {
		t.Fatalf("first webhook status = %d, body = %s", first.Code, first.Body.String())
	}
	second := f.hePaidWebhook(t, makeEvent("event-2"))
	if second.Code != http.StatusOK {
		t.Fatalf("duplicate payment webhook status = %d, body = %s", second.Code, second.Body.String())
	}
	var collectionBalance, savingsBalance int64
	if err := f.db.QueryRow(context.Background(), `SELECT balance_kobo FROM wallets WHERE id=$1`, f.collectionID).Scan(&collectionBalance); err != nil {
		t.Fatal("read collection balance")
	}
	if err := f.db.QueryRow(context.Background(), `SELECT balance_kobo FROM wallets WHERE id=$1`, f.savingsID).Scan(&savingsBalance); err != nil {
		t.Fatal("read savings balance")
	}
	if collectionBalance != 0 || savingsBalance != 100_000 {
		t.Fatalf("balances collection=%d savings=%d, want 0 and 100000", collectionBalance, savingsBalance)
	}
	var credits, splitCount, jobCount, queuedEmails int
	if err := f.db.QueryRow(context.Background(), `SELECT count(*) FROM ledger WHERE user_id=$1 AND reference='hepaid:transaction:payment-reference-1' AND direction='credit'`, f.userID).Scan(&credits); err != nil {
		t.Fatal("count payin credits")
	}
	if err := f.db.QueryRow(context.Background(), `SELECT count(*) FROM splits WHERE user_id=$1`, f.userID).Scan(&splitCount); err != nil {
		t.Fatal("count automatic splits")
	}
	if err := f.db.QueryRow(context.Background(), `SELECT count(*) FROM split_jobs WHERE user_id=$1 AND payment_reference='payment-reference-1' AND status='completed'`, f.userID).Scan(&jobCount); err != nil {
		t.Fatal("read automatic split job")
	}
	if err := f.db.QueryRow(context.Background(), `SELECT count(*) FROM email_outbox WHERE user_id=$1 AND event_type IN ('payin.credited','split.completed') AND status='pending'`, f.userID).Scan(&queuedEmails); err != nil {
		t.Fatal("read notification email queue")
	}
	if credits != 1 || splitCount != 1 || jobCount != 1 || queuedEmails != 2 {
		t.Fatalf("credits=%d splits=%d completed_jobs=%d queued_emails=%d, want 1, 1, 1, 2", credits, splitCount, jobCount, queuedEmails)
	}
}

func TestHePaidFailedTransferRefundsCollectionWalletOnce(t *testing.T) {
	f := newSplitFixture(t, 500)
	beneficiaryID := newID()
	if _, err := f.db.Exec(context.Background(), `INSERT INTO beneficiaries(id,user_id,name,account_ciphertext,account_last4,bank_code) VALUES($1,$2,'Test recipient',$3,'1234','001')`, beneficiaryID, f.userID, []byte("ciphertext")); err != nil {
		t.Fatal("insert test beneficiary")
	}
	f.addRule(t, "fixed", 500, 0, nil, beneficiaryID)
	response := f.trigger("failed-transfer-refund", "")
	if response.Code != http.StatusOK {
		t.Fatalf("split status = %d, body = %s", response.Code, response.Body.String())
	}
	var transferID, key string
	if err := f.db.QueryRow(context.Background(), `SELECT id,idempotency_key FROM transfers WHERE user_id=$1`, f.userID).Scan(&transferID, &key); err != nil {
		t.Fatal("read pending transfer")
	}
	body, err := json.Marshal(map[string]any{"id": "transfer-failed-event", "type": "transfer.failed", "data": map[string]string{"reference": key, "status": "Failed", "failureReason": "sandbox rejection"}})
	if err != nil {
		t.Fatal("encode failed transfer event")
	}
	failed := f.hePaidWebhook(t, body)
	if failed.Code != http.StatusOK {
		t.Fatalf("failed transfer webhook status = %d, body = %s", failed.Code, failed.Body.String())
	}
	duplicate := f.hePaidWebhook(t, body)
	if duplicate.Code != http.StatusOK {
		t.Fatalf("duplicate transfer webhook status = %d, body = %s", duplicate.Code, duplicate.Body.String())
	}
	var collectionBalance int64
	if err = f.db.QueryRow(context.Background(), `SELECT balance_kobo FROM wallets WHERE id=$1`, f.collectionID).Scan(&collectionBalance); err != nil {
		t.Fatal("read refunded collection balance")
	}
	var refunds, statusCount int
	if err = f.db.QueryRow(context.Background(), `SELECT count(*) FROM ledger WHERE transfer_id=$1 AND direction='credit' AND reference=$2`, transferID, "transfer-refund:"+transferID).Scan(&refunds); err != nil {
		t.Fatal("count transfer refunds")
	}
	if err = f.db.QueryRow(context.Background(), `SELECT count(*) FROM transfers WHERE id=$1 AND status='failed'`, transferID).Scan(&statusCount); err != nil {
		t.Fatal("read transfer status")
	}
	if collectionBalance != 500 || refunds != 1 || statusCount != 1 {
		t.Fatalf("collection=%d refunds=%d failed_transfers=%d, want 500, 1, 1", collectionBalance, refunds, statusCount)
	}
}
