package api

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

const hePaidDefaultURL = "https://hepaid-be-dev-14573850302.europe-west1.run.app/v1"

// GetCollectionAccount returns the authenticated user's provisioned funding
// account so the demo client can resume after a reload without asking for
// identity details again.
func (a *API) GetCollectionAccount(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	var walletID, providerRef, accountNumber string
	err := a.db.QueryRow(r.Context(), `
		SELECT id,COALESCE(provider_ref,''),COALESCE(virtual_account_number,'')
		FROM wallets WHERE user_id=$1 AND kind='collection'`, userID(r)).Scan(&walletID, &providerRef, &accountNumber)
	if errors.Is(err, pgx.ErrNoRows) {
		fail(w, 404, "collection account has not been created")
		return
	}
	if err != nil {
		fail(w, 500, "could not load collection account")
		return
	}
	if providerRef == "" || accountNumber == "" {
		fail(w, 404, "collection account has not been created")
		return
	}
	writeJSON(w, 200, map[string]string{
		"wallet_id":          walletID,
		"provider_reference": providerRef,
		"account_number":     accountNumber,
	})
}

type hePaidEnvelope struct {
	Success bool            `json:"success"`
	Data    json.RawMessage `json:"data"`
	Error   *struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

func hePaidRequest(ctx *http.Request, method, path, key string, body any) (json.RawMessage, error) {
	apiKey := strings.TrimSpace(os.Getenv("HEPAID_API_KEY"))
	if apiKey == "" {
		return nil, fmt.Errorf("HePaid API key is not configured")
	}
	base := strings.TrimRight(strings.TrimSpace(os.Getenv("HEPAID_API_BASE_URL")), "/")
	if base == "" {
		base = hePaidDefaultURL
	}
	var requestBody io.Reader
	if body != nil {
		encoded, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		requestBody = bytes.NewReader(encoded)
	}
	req, err := http.NewRequestWithContext(ctx.Context(), method, base+path, requestBody)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+apiKey)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if key != "" {
		req.Header.Set("Idempotency-Key", key)
	}
	client := &http.Client{Timeout: 12 * time.Second}
	response, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	data, err := io.ReadAll(io.LimitReader(response.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	var envelope hePaidEnvelope
	if err := json.Unmarshal(data, &envelope); err != nil {
		return nil, fmt.Errorf("HePaid returned an invalid response")
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 || !envelope.Success {
		if envelope.Error != nil {
			return nil, fmt.Errorf("HePaid request failed (%s)", envelope.Error.Code)
		}
		return nil, fmt.Errorf("HePaid request failed with status %d", response.StatusCode)
	}
	return envelope.Data, nil
}

// CreateCollectionAccount opens the user's HePaid wallet and funding account.
// Identity data is passed through to HePaid and is never written to our database.
func (a *API) CreateCollectionAccount(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	var in struct {
		IdentityType   string `json:"identity_type" validate:"required,oneof=Bvn Nin"`
		IdentityNumber string `json:"identity_number" validate:"required,len=11,numeric"`
	}
	if !decode(w, r, &in) || !a.valid(w, in) {
		return
	}
	uid := userID(r)
	var status, email string
	if err := a.db.QueryRow(r.Context(), `SELECT k.status,u.email FROM kyc k JOIN users u ON u.id=k.user_id WHERE k.user_id=$1`, uid).Scan(&status, &email); err != nil {
		fail(w, 500, "could not load account")
		return
	}
	if status != "verified" {
		fail(w, 403, "identity verification is required before opening a collection account")
		return
	}
	var walletID, name, kind, providerRef string
	err := a.db.QueryRow(r.Context(), `SELECT id,name,kind,COALESCE(provider_ref,'') FROM wallets WHERE user_id=$1 AND kind='collection'`, uid).Scan(&walletID, &name, &kind, &providerRef)
	if errors.Is(err, pgx.ErrNoRows) {
		fail(w, 404, "collection wallet unavailable")
		return
	}
	if err != nil {
		fail(w, 500, "collection wallet unavailable")
		return
	}
	if providerRef != "" {
		var accountNumber string
		_ = a.db.QueryRow(r.Context(), `SELECT COALESCE(virtual_account_number,'') FROM wallets WHERE id=$1`, walletID).Scan(&accountNumber)
		writeJSON(w, 200, map[string]any{"wallet_id": walletID, "provider_reference": providerRef, "account_number": accountNumber})
		return
	}
	customerName := strings.TrimSpace(strings.Split(email, "@")[0])
	if customerName == "" {
		customerName = name
	}
	identityType := "Bvn"
	if strings.EqualFold(in.IdentityType, "Nin") {
		identityType = "Nin"
	}
	reference := "paysplit-" + strings.ReplaceAll(uid, "-", "")
	data, err := hePaidRequest(r, http.MethodPost, "/wallets", newID(), map[string]any{
		"reference":     reference,
		"customer":      map[string]string{"email": email, "name": customerName, "externalId": uid},
		"identity":      map[string]string{"type": identityType, "number": in.IdentityNumber},
		"currency":      "NGN",
		"topUpFeePayer": "Recipient",
		"metadata":      map[string]string{"paysplit_user_id": uid},
	})
	if err != nil {
		fail(w, 502, err.Error())
		return
	}
	var result struct {
		Reference      string `json:"reference"`
		Status         string `json:"status"`
		FundingAccount struct {
			Accounts []struct {
				AccountNumber string `json:"accountNumber"`
				BankName      string `json:"bankName"`
			} `json:"accounts"`
		} `json:"fundingAccount"`
	}
	if err = json.Unmarshal(data, &result); err != nil || result.Reference == "" || len(result.FundingAccount.Accounts) == 0 {
		fail(w, 502, "HePaid did not return a usable collection account")
		return
	}
	account := result.FundingAccount.Accounts[0]
	_, err = a.db.Exec(r.Context(), `UPDATE wallets SET provider_ref=$1,virtual_account_number=$2 WHERE id=$3 AND user_id=$4 AND kind='collection' AND provider_ref IS NULL`, result.Reference, account.AccountNumber, walletID, uid)
	if err != nil {
		fail(w, 500, "could not save collection account")
		return
	}
	writeJSON(w, 201, map[string]any{"wallet_id": walletID, "provider_reference": result.Reference, "account_number": account.AccountNumber, "bank_name": account.BankName, "status": result.Status})
}

type hePaidEvent struct {
	ID   string          `json:"id"`
	Type string          `json:"type"`
	Data json.RawMessage `json:"data"`
}

func hePaidPaymentReference(event hePaidEvent) (string, error) {
	var data struct {
		Transaction struct {
			Reference string `json:"reference"`
		} `json:"transaction"`
	}
	if err := json.Unmarshal(event.Data, &data); err != nil || data.Transaction.Reference == "" {
		return "", fmt.Errorf("wallet credit event has no transaction reference")
	}
	return data.Transaction.Reference, nil
}

func (a *API) HePaidWebhook(w http.ResponseWriter, r *http.Request) {
	secret := strings.TrimSpace(os.Getenv("HEPAID_WEBHOOK_SECRET"))
	if secret == "" {
		fail(w, 503, "HePaid webhook is not configured")
		return
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
	if err != nil {
		fail(w, 413, "webhook body too large")
		return
	}
	if !verifyHePaidSignature(raw, r.Header.Get("HePaid-Signature"), secret, time.Now()) {
		fail(w, 401, "invalid webhook signature")
		return
	}
	var event hePaidEvent
	if json.Unmarshal(raw, &event) != nil || event.ID == "" || event.Type == "" {
		fail(w, 400, "invalid webhook event")
		return
	}
	if headerID := r.Header.Get("HePaid-Event-Id"); headerID != "" && headerID != event.ID {
		fail(w, 400, "webhook event id mismatch")
		return
	}
	tx, err := a.db.Begin(r.Context())
	if err != nil {
		fail(w, 500, "database error")
		return
	}
	defer tx.Rollback(r.Context())
	inserted, err := tx.Exec(r.Context(), `INSERT INTO provider_events(id,provider,event_id,payload) VALUES($1,'hepaid',$2,$3::jsonb) ON CONFLICT(provider,event_id) DO NOTHING`, newID(), event.ID, string(raw))
	if err != nil {
		fail(w, 500, "could not record provider event")
		return
	}
	replay := inserted.RowsAffected() == 0
	if replay {
		if err = tx.Commit(r.Context()); err != nil {
			fail(w, 500, "could not commit duplicate provider event")
			return
		}
		if event.Type == "wallet.credited" {
			paymentReference, parseErr := hePaidPaymentReference(event)
			if parseErr == nil {
				if _, processErr := a.processSplitJob(r.Context(), paymentReference); processErr != nil {
					fail(w, 500, "automatic split is queued for retry")
					return
				}
			}
		}
		w.WriteHeader(http.StatusOK)
		return
	}
	switch event.Type {
	case "wallet.credited":
		if err = a.applyHePaidWalletCredit(r, tx, event); err != nil {
			fail(w, 500, "could not apply wallet credit")
			return
		}
	case "transfer.succeeded", "transfer.failed", "transfer.reversed":
		if err = a.applyHePaidTransferStatus(r, tx, event); err != nil {
			fail(w, 500, "could not apply transfer update")
			return
		}
	}
	if err = tx.Commit(r.Context()); err != nil {
		fail(w, 500, "could not commit provider event")
		return
	}
	if event.Type == "wallet.credited" {
		paymentReference, parseErr := hePaidPaymentReference(event)
		if parseErr == nil {
			if _, processErr := a.processSplitJob(r.Context(), paymentReference); processErr != nil {
				fail(w, 500, "automatic split is queued for retry")
				return
			}
		}
	}
	w.WriteHeader(http.StatusOK)
}

func verifyHePaidSignature(body []byte, header, secret string, now time.Time) bool {
	parts := strings.Split(header, ",")
	var timestamp, signature string
	for _, part := range parts {
		key, value, ok := strings.Cut(strings.TrimSpace(part), "=")
		if !ok {
			continue
		}
		switch key {
		case "t":
			timestamp = value
		case "v1":
			signature = value
		}
	}
	seconds, err := strconv.ParseInt(timestamp, 10, 64)
	if err != nil || signature == "" || absDuration(now.Sub(time.Unix(seconds, 0))) > 5*time.Minute {
		return false
	}
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = fmt.Fprintf(mac, "%d.", seconds)
	_, _ = mac.Write(body)
	expected, err := hex.DecodeString(signature)
	if err != nil || len(expected) != sha256.Size {
		return false
	}
	return subtle.ConstantTimeCompare(expected, mac.Sum(nil)) == 1
}

func absDuration(d time.Duration) time.Duration {
	if d < 0 {
		return -d
	}
	return d
}

func (a *API) applyHePaidWalletCredit(r *http.Request, tx pgx.Tx, event hePaidEvent) error {
	var data struct {
		Transaction struct {
			Reference  string `json:"reference"`
			AmountPaid int64  `json:"amountPaid"`
			Fee        int64  `json:"fee"`
			FeePaidBy  string `json:"feePaidBy"`
		} `json:"transaction"`
		Wallet struct {
			Reference string `json:"reference"`
		} `json:"wallet"`
	}
	if err := json.Unmarshal(event.Data, &data); err != nil || data.Wallet.Reference == "" || data.Transaction.Reference == "" || data.Transaction.AmountPaid <= 0 || data.Transaction.Fee < 0 || data.Transaction.Fee > data.Transaction.AmountPaid {
		return fmt.Errorf("malformed wallet credit event")
	}
	amount := data.Transaction.AmountPaid
	if data.Transaction.FeePaidBy == "Recipient" {
		amount -= data.Transaction.Fee
	}
	if amount <= 0 {
		return fmt.Errorf("non-positive wallet credit")
	}
	var walletID, uid string
	err := tx.QueryRow(r.Context(), `SELECT id,user_id FROM wallets WHERE provider_ref=$1 AND kind='collection' FOR UPDATE`, data.Wallet.Reference).Scan(&walletID, &uid)
	if err != nil {
		return err
	}
	ledgerReference := "hepaid:transaction:" + data.Transaction.Reference
	tag, err := tx.Exec(r.Context(), `INSERT INTO ledger(id,user_id,wallet_id,amount_kobo,direction,description,reference) VALUES($1,$2,$3,$4,'credit','HePaid salary pay-in',$5) ON CONFLICT(reference,wallet_id,direction) DO NOTHING`, newID(), uid, walletID, amount, ledgerReference)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return nil
	}
	if _, err = tx.Exec(r.Context(), `UPDATE wallets SET balance_kobo=balance_kobo+$1 WHERE id=$2`, amount, walletID); err != nil {
		return err
	}
	digest := sha256.Sum256([]byte(data.Wallet.Reference + "\x00" + data.Transaction.Reference))
	cycleKey := "hepaid:" + hex.EncodeToString(digest[:])
	if _, err = tx.Exec(r.Context(), `INSERT INTO split_jobs(id,user_id,wallet_id,provider,payment_reference,event_id,cycle_key,idempotency_key) VALUES($1,$2,$3,'hepaid',$4,$5,$6,$7) ON CONFLICT(wallet_id,payment_reference) DO NOTHING`, newID(), uid, walletID, data.Transaction.Reference, event.ID, cycleKey, "payin:"+hex.EncodeToString(digest[:])); err != nil {
		return err
	}
	_, err = tx.Exec(r.Context(), `INSERT INTO notifications(id,user_id,type,payload) VALUES($1,$2,'payin.credited',jsonb_build_object('amount_kobo',$3,'event_id',$4))`, newID(), uid, amount, event.ID)
	return err
}

func (a *API) applyHePaidTransferStatus(r *http.Request, tx pgx.Tx, event hePaidEvent) error {
	var data struct {
		Reference     string `json:"reference"`
		Status        string `json:"status"`
		FailureReason string `json:"failureReason"`
	}
	if err := json.Unmarshal(event.Data, &data); err != nil || data.Reference == "" {
		return fmt.Errorf("malformed transfer event")
	}
	status := "processing"
	if event.Type == "transfer.succeeded" || data.Status == "Succeeded" {
		status = "succeeded"
	}
	if event.Type == "transfer.failed" || event.Type == "transfer.reversed" || data.Status == "Failed" || data.Status == "Reversed" {
		status = "failed"
	}
	var transferID, uid, splitID string
	var amount int64
	err := tx.QueryRow(r.Context(), `UPDATE transfers SET status=$1,failure_reason=NULLIF($2,''),updated_at=now() WHERE idempotency_key=$3 AND status IN ('pending','processing') RETURNING id,user_id,split_id,amount_kobo`, status, data.FailureReason, data.Reference).Scan(&transferID, &uid, &splitID, &amount)
	if err == pgx.ErrNoRows {
		return nil
	}
	if err != nil {
		return err
	}
	if status == "failed" {
		if err = refundFailedTransfer(r.Context(), tx, transferID, splitID, uid, amount); err != nil {
			return err
		}
	}
	if err = refreshSplitStatus(r.Context(), tx, splitID); err != nil {
		return err
	}
	_, err = tx.Exec(r.Context(), `INSERT INTO notifications(id,user_id,type,payload) VALUES($1,$2,$3,jsonb_build_object('transfer_reference',$4,'status',$5))`, newID(), uid, "transfer."+status, data.Reference, status)
	return err
}

// ProcessTransfers is intended for an external scheduler/worker. The fixed
// provider idempotency key makes retries safe if the HTTP outcome is unknown.
func (a *API) ProcessTransfers(w http.ResponseWriter, r *http.Request) {
	token := strings.TrimSpace(os.Getenv("TRANSFER_WORKER_TOKEN"))
	provided := strings.TrimSpace(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
	if token == "" || len(token) != len(provided) || subtle.ConstantTimeCompare([]byte(token), []byte(provided)) != 1 {
		fail(w, 401, "worker authorization required")
		return
	}
	var pendingJobs, pendingTransfers int
	if err := a.db.QueryRow(r.Context(), `SELECT count(*) FROM split_jobs WHERE status='pending' OR (status='processing' AND updated_at < now()-interval '2 minutes')`).Scan(&pendingJobs); err != nil {
		fail(w, 500, "database error")
		return
	}
	processed := 0
	for i := 0; i < pendingJobs && i < 10; i++ {
		worked, err := a.processNextSplitJob(r.Context())
		if !worked {
			break
		}
		processed++
		if err != nil {
			break
		}
	}
	if err := a.db.QueryRow(r.Context(), `SELECT count(*) FROM transfers t JOIN kyc k ON k.user_id=t.user_id WHERE k.status='verified' AND (t.status='pending' OR (t.status='processing' AND t.updated_at < now()-interval '2 minutes'))`).Scan(&pendingTransfers); err != nil {
		fail(w, 500, "database error")
		return
	}
	failed := 0
	if pendingTransfers > 0 {
		if err := a.processOneTransfer(r); err != nil {
			failed++
		} else {
			processed++
		}
	}
	worked, err := a.processNextEmail(r.Context())
	if worked {
		processed++
	}
	if err != nil {
		failed++
	}
	writeJSON(w, 200, map[string]int{"processed": processed, "failed": failed})
}

func (a *API) processNextEmail(ctx context.Context) (bool, error) {
	tx, err := a.db.Begin(ctx)
	if err != nil {
		return false, err
	}
	defer tx.Rollback(ctx)
	var id, recipient, eventType string
	var payload []byte
	err = tx.QueryRow(ctx, `SELECT id,recipient,event_type,payload FROM email_outbox WHERE status='pending' OR (status='processing' AND updated_at<now()-interval '2 minutes') ORDER BY created_at FOR UPDATE SKIP LOCKED LIMIT 1`).Scan(&id, &recipient, &eventType, &payload)
	if err == pgx.ErrNoRows {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if _, err = tx.Exec(ctx, `UPDATE email_outbox SET status='processing',attempts=attempts+1,updated_at=now() WHERE id=$1`, id); err != nil {
		return false, err
	}
	if err = tx.Commit(ctx); err != nil {
		return false, err
	}

	subject := "PaySplit account update"
	switch eventType {
	case "kyc.verified":
		subject = "PaySplit identity verification complete"
	case "kyc.rejected":
		subject = "PaySplit identity verification update"
	case "payin.credited":
		subject = "PaySplit salary payment received"
	case "split.completed":
		subject = "PaySplit allocation complete"
	case "split.failed":
		subject = "PaySplit allocation needs attention"
	case "transfer.succeeded":
		subject = "PaySplit transfer complete"
	case "transfer.failed":
		subject = "PaySplit transfer failed"
	}
	body := "There is an update to your PaySplit account.\n\nEvent: " + eventType + "\nDetails: " + string(payload) + "\n"
	err = sendSMTPMail(recipient, subject, body)
	if err != nil {
		message := err.Error()
		if len(message) > 500 {
			message = message[:500]
		}
		_, updateErr := a.db.Exec(ctx, `UPDATE email_outbox SET status='pending',last_error=$1,updated_at=now() WHERE id=$2`, message, id)
		if updateErr != nil {
			return true, updateErr
		}
		return true, err
	}
	_, err = a.db.Exec(ctx, `UPDATE email_outbox SET status='sent',last_error=NULL,sent_at=now(),updated_at=now() WHERE id=$1`, id)
	return true, err
}

type automaticSplitJob struct {
	ID             string
	UserID         string
	CycleKey       string
	IdempotencyKey string
}

func (a *API) processNextSplitJob(ctx context.Context) (bool, error) {
	return a.processSplitJob(ctx, "")
}

func (a *API) processSplitJob(ctx context.Context, paymentReference string) (bool, error) {
	tx, err := a.db.Begin(ctx)
	if err != nil {
		return false, err
	}
	defer tx.Rollback(ctx)
	var job automaticSplitJob
	query := `SELECT id,user_id,cycle_key,idempotency_key FROM split_jobs WHERE (status='pending' OR (status='processing' AND updated_at<now()-interval '2 minutes'))`
	args := []any{}
	if paymentReference != "" {
		query += ` AND payment_reference=$1`
		args = append(args, paymentReference)
	}
	query += ` ORDER BY created_at FOR UPDATE SKIP LOCKED LIMIT 1`
	err = tx.QueryRow(ctx, query, args...).Scan(&job.ID, &job.UserID, &job.CycleKey, &job.IdempotencyKey)
	if err == pgx.ErrNoRows {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if _, err = tx.Exec(ctx, `UPDATE split_jobs SET status='processing',attempts=attempts+1,updated_at=now() WHERE id=$1`, job.ID); err != nil {
		return false, err
	}
	if err = tx.Commit(ctx); err != nil {
		return false, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "/v1/splits", nil)
	if err != nil {
		return true, err
	}
	req.Header.Set("Idempotency-Key", job.IdempotencyKey)
	ctx = context.WithValue(req.Context(), userKey, job.UserID)
	ctx = context.WithValue(ctx, splitCycleContextKey{}, job.CycleKey)
	recorder := httptest.NewRecorder()
	a.CreateSplit(recorder, req.WithContext(ctx))
	if recorder.Code == http.StatusOK {
		var response struct {
			SplitID string `json:"split_id"`
		}
		if err = json.Unmarshal(recorder.Body.Bytes(), &response); err != nil || response.SplitID == "" {
			return true, a.updateSplitJob(ctx, job.ID, "pending", "", "invalid split response")
		}
		return true, a.updateSplitJob(ctx, job.ID, "completed", response.SplitID, "")
	}
	message := strings.TrimSpace(recorder.Body.String())
	if len(message) > 500 {
		message = message[:500]
	}
	// A 429 means the KYC per-split or daily cap rejected the split. Those caps
	// reset, so the job stays queued instead of failing permanently; 409 means a
	// concurrent attempt holds the idempotency key.
	if recorder.Code >= 500 || recorder.Code == http.StatusConflict || recorder.Code == http.StatusTooManyRequests {
		if err = a.updateSplitJob(ctx, job.ID, "pending", "", message); err != nil {
			return true, err
		}
		return true, fmt.Errorf("automatic split retryable response: %d", recorder.Code)
	}
	if err = a.updateSplitJob(ctx, job.ID, "failed", "", message); err != nil {
		return true, err
	}
	_, err = a.db.Exec(ctx, `INSERT INTO notifications(id,user_id,type,payload) VALUES($1,$2,'split.failed',jsonb_build_object('cycle_key',$3,'error',$4))`, newID(), job.UserID, job.CycleKey, message)
	return true, err
}

func (a *API) updateSplitJob(ctx context.Context, jobID, status, splitID, message string) error {
	_, err := a.db.Exec(ctx, `UPDATE split_jobs SET status=$1,split_id=NULLIF($2,'')::uuid,last_error=NULLIF($3,''),updated_at=now() WHERE id=$4`, status, splitID, message, jobID)
	return err
}

func (a *API) processOneTransfer(r *http.Request) error {
	tx, err := a.db.Begin(r.Context())
	if err != nil {
		return err
	}
	defer tx.Rollback(r.Context())
	var transferID, uid, key, collectionRef string
	var amount int64
	var encrypted []byte
	var bankCode string
	err = tx.QueryRow(r.Context(), `
		SELECT t.id,t.user_id,t.idempotency_key,t.amount_kobo,w.provider_ref,b.account_ciphertext,b.bank_code
		FROM transfers t JOIN splits s ON s.id=t.split_id JOIN wallets w ON w.id=s.wallet_id
		JOIN rules r ON r.id=t.rule_id JOIN beneficiaries b ON b.id=r.beneficiary_id
		JOIN kyc k ON k.user_id=t.user_id
		WHERE (t.status='pending' OR (t.status='processing' AND t.updated_at < now()-interval '2 minutes')) AND k.status='verified'
		ORDER BY t.created_at FOR UPDATE OF t SKIP LOCKED LIMIT 1`).Scan(&transferID, &uid, &key, &amount, &collectionRef, &encrypted, &bankCode)
	if err == pgx.ErrNoRows {
		return nil
	}
	if err != nil {
		return err
	}
	_, err = tx.Exec(r.Context(), `UPDATE transfers SET status='processing',attempts=attempts+1,updated_at=now() WHERE id=$1`, transferID)
	if err != nil {
		return err
	}
	if err = tx.Commit(r.Context()); err != nil {
		return err
	}
	account, err := decryptBeneficiaryAccount(uid, encrypted)
	if err != nil {
		return a.markTransferFailed(r, transferID, "beneficiary account could not be decrypted")
	}
	query := url.Values{}
	query.Set("currency", "NGN")
	query.Set("bankCode", bankCode)
	query.Set("accountNumber", account)
	resolved, err := hePaidRequest(r, http.MethodGet, "/transfers/resolve-bank-account?"+query.Encode(), "", nil)
	if err != nil {
		return a.markTransferFailed(r, transferID, "bank account name enquiry failed")
	}
	var recipient struct {
		AccountName string `json:"accountName"`
		BankName    string `json:"bankName"`
	}
	if err = json.Unmarshal(resolved, &recipient); err != nil || recipient.AccountName == "" {
		return a.markTransferFailed(r, transferID, "bank did not return an account name")
	}
	body := map[string]any{
		"reference": key, "amount": amount, "currency": "NGN", "narration": "PaySplit allocation",
		"sourceWallet": collectionRef,
		"recipient":    map[string]string{"bankCode": bankCode, "bankName": recipient.BankName, "accountNumber": account, "accountName": recipient.AccountName},
		"metadata":     map[string]string{"paysplit_transfer_id": transferID},
	}
	data, err := hePaidRequest(r, http.MethodPost, "/transfers", key, body)
	if err != nil {
		// Keep processing: provider idempotency protects the retry from paying twice.
		return err
	}
	var response struct {
		Reference string `json:"reference"`
		Status    string `json:"status"`
	}
	if err = json.Unmarshal(data, &response); err != nil || response.Reference != key {
		return fmt.Errorf("HePaid returned an invalid transfer response")
	}
	status := "processing"
	if response.Status == "Succeeded" {
		status = "succeeded"
	} else if response.Status == "Failed" || response.Status == "Reversed" {
		status = "failed"
	}
	tx, err = a.db.Begin(r.Context())
	if err != nil {
		return err
	}
	defer tx.Rollback(r.Context())
	var splitID string
	var transferAmount int64
	err = tx.QueryRow(r.Context(), `UPDATE transfers SET status=$1,provider_ref=$2,updated_at=now() WHERE id=$3 AND status='processing' RETURNING user_id,split_id,amount_kobo`, status, response.Reference, transferID).Scan(&uid, &splitID, &transferAmount)
	if err != nil && err != pgx.ErrNoRows {
		return err
	}
	if err == nil {
		if status == "failed" {
			if err = refundFailedTransfer(r.Context(), tx, transferID, splitID, uid, transferAmount); err != nil {
				return err
			}
		}
		if err = refreshSplitStatus(r.Context(), tx, splitID); err != nil {
			return err
		}
		if status == "succeeded" || status == "failed" {
			if _, err = tx.Exec(r.Context(), `INSERT INTO notifications(id,user_id,type,payload) VALUES($1,$2,$3,jsonb_build_object('transfer_reference',$4,'status',$5))`, newID(), uid, "transfer."+status, response.Reference, status); err != nil {
				return err
			}
		}
	}
	return tx.Commit(r.Context())
}

func (a *API) markTransferFailed(r *http.Request, transferID, reason string) error {
	tx, err := a.db.Begin(r.Context())
	if err != nil {
		return err
	}
	defer tx.Rollback(r.Context())
	var uid, splitID string
	var amount int64
	err = tx.QueryRow(r.Context(), `UPDATE transfers SET status='failed',failure_reason=$1,updated_at=now() WHERE id=$2 AND status='processing' RETURNING user_id,split_id,amount_kobo`, reason, transferID).Scan(&uid, &splitID, &amount)
	if err == pgx.ErrNoRows {
		return nil
	}
	if err != nil {
		return err
	}
	if err = refundFailedTransfer(r.Context(), tx, transferID, splitID, uid, amount); err != nil {
		return err
	}
	if err = refreshSplitStatus(r.Context(), tx, splitID); err != nil {
		return err
	}
	if _, err = tx.Exec(r.Context(), `INSERT INTO notifications(id,user_id,type,payload) VALUES($1,$2,'transfer.failed',jsonb_build_object('transfer_id',$3,'reason',$4))`, newID(), uid, transferID, reason); err != nil {
		return err
	}
	return tx.Commit(r.Context())
}

func refundFailedTransfer(ctx context.Context, tx pgx.Tx, transferID, splitID, uid string, amount int64) error {
	var collectionID string
	if err := tx.QueryRow(ctx, `SELECT wallet_id FROM splits WHERE id=$1 FOR UPDATE`, splitID).Scan(&collectionID); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE wallets SET balance_kobo=balance_kobo+$1 WHERE id=$2 AND user_id=$3`, amount, collectionID, uid); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, `INSERT INTO ledger(id,user_id,wallet_id,split_id,transfer_id,amount_kobo,direction,description,reference) VALUES($1,$2,$3,$4,$5,$6,'credit','Failed beneficiary transfer refund',$7)`, newID(), uid, collectionID, splitID, transferID, amount, "transfer-refund:"+transferID)
	return err
}

func refreshSplitStatus(ctx context.Context, tx pgx.Tx, splitID string) error {
	var uid, status string
	err := tx.QueryRow(ctx, `UPDATE splits SET status=CASE WHEN EXISTS(SELECT 1 FROM transfers WHERE split_id=$1 AND status='failed') THEN 'failed' ELSE 'completed' END WHERE id=$1 AND status='pending' AND NOT EXISTS(SELECT 1 FROM transfers WHERE split_id=$1 AND status IN ('pending','processing')) RETURNING user_id,status`, splitID).Scan(&uid, &status)
	if err == pgx.ErrNoRows {
		return nil
	}
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `INSERT INTO notifications(id,user_id,type,payload) VALUES($1,$2,$3,jsonb_build_object('split_id',$4,'status',$5))`, newID(), uid, "split."+status, splitID, status)
	return err
}

func decryptBeneficiaryAccount(uid string, encrypted []byte) (string, error) {
	key := os.Getenv("PII_ENCRYPTION_KEY")
	if len(key) < 32 || len(encrypted) < 12 {
		return "", fmt.Errorf("invalid encryption configuration or ciphertext")
	}
	keyHash := sha256.Sum256([]byte(key))
	block, err := aes.NewCipher(keyHash[:])
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonceSize := gcm.NonceSize()
	if len(encrypted) < nonceSize {
		return "", fmt.Errorf("invalid ciphertext")
	}
	plaintext, err := gcm.Open(nil, encrypted[:nonceSize], encrypted[nonceSize:], []byte(uid))
	return string(plaintext), err
}
