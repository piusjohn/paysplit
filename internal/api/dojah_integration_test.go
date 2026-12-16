package api

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
)

// kycEvent builds a Dojah kyc_widget payload shaped like the documented one:
// https://docs.dojah.io/api-reference/core-concepts/webhooks-signatures
func kycEvent(topLevelStatus bool, verificationStatus, idType, mode string, idStep, selfieStep bool) []byte {
	return []byte(fmt.Sprintf(`{
		"reference_id": "paysplit-ref-1",
		"verification_status": %q,
		"status": %t,
		"id_type": %q,
		"verification_type": "BVN",
		"verification_mode": %q,
		"data": {
			"id": {"status": %t, "message": "identity step"},
			"selfie": {"status": %t, "message": "liveness step"},
			"aml": {"status": false}
		}
	}`, verificationStatus, topLevelStatus, idType, mode, idStep, selfieStep))
}

func (f *splitFixture) dojahWebhook(t *testing.T, body []byte) *httptest.ResponseRecorder {
	t.Helper()
	const secret = "test-dojah-webhook-secret"
	t.Setenv("DOJAH_WEBHOOK_SECRET", secret)
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write(body)
	req := httptest.NewRequest(http.MethodPost, "/webhooks/dojah", bytes.NewReader(body))
	req.Header.Set("x-dojah-signature", hex.EncodeToString(mac.Sum(nil)))
	response := httptest.NewRecorder()
	f.api.DojahWebhook(response, req)
	return response
}

func (f *splitFixture) setPendingKYC(t *testing.T) {
	t.Helper()
	if _, err := f.db.Exec(context.Background(),
		`UPDATE kyc SET status='pending',provider='dojah',provider_ref='paysplit-ref-1' WHERE user_id=$1`, f.userID); err != nil {
		t.Fatal("set pending KYC state")
	}
}

func (f *splitFixture) kycState(t *testing.T) (string, int) {
	t.Helper()
	var status string
	var tier int
	if err := f.db.QueryRow(context.Background(),
		`SELECT status,tier FROM kyc WHERE user_id=$1`, f.userID).Scan(&status, &tier); err != nil {
		t.Fatal("read KYC state")
	}
	return status, tier
}

func TestDojahWebhookVerifiesFullyPassedSession(t *testing.T) {
	f := newSplitFixture(t, 0)
	f.setPendingKYC(t)
	response := f.dojahWebhook(t, kycEvent(true, "Completed", "BVN", "LIVENESS", true, true))
	if response.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body = %s", response.Code, response.Body.String())
	}
	status, tier := f.kycState(t)
	if status != "verified" || tier != 1 {
		t.Fatalf("state = %s/%d, want verified/1", status, tier)
	}
	var notifications, audits int
	if err := f.db.QueryRow(context.Background(), `SELECT count(*) FROM notifications WHERE user_id=$1 AND type='kyc.verified'`, f.userID).Scan(&notifications); err != nil {
		t.Fatal("count KYC notifications")
	}
	if err := f.db.QueryRow(context.Background(), `SELECT count(*) FROM audit_log WHERE user_id=$1 AND action='kyc.result'`, f.userID).Scan(&audits); err != nil {
		t.Fatal("count KYC audit rows")
	}
	if notifications != 1 || audits != 1 {
		t.Fatalf("notifications = %d, audit rows = %d, want 1 and 1", notifications, audits)
	}
}

func TestDojahWebhookRejectsInvalidSignature(t *testing.T) {
	f := newSplitFixture(t, 0)
	f.setPendingKYC(t)
	t.Setenv("DOJAH_WEBHOOK_SECRET", "test-dojah-webhook-secret")
	req := httptest.NewRequest(http.MethodPost, "/webhooks/dojah",
		bytes.NewReader(kycEvent(true, "Completed", "BVN", "LIVENESS", true, true)))
	req.Header.Set("x-dojah-signature", "deadbeef")
	response := httptest.NewRecorder()
	f.api.DojahWebhook(response, req)
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", response.Code)
	}
	if status, tier := f.kycState(t); status != "pending" || tier != 0 {
		t.Fatalf("invalid signature changed state to %s/%d", status, tier)
	}
}

// A Completed session only means the flow finished. Dojah can complete a session
// whose identity step failed, and approving it would hand out verified limits.
func TestDojahWebhookRejectsCompletedSessionWithFailedIdentityStep(t *testing.T) {
	f := newSplitFixture(t, 0)
	f.setPendingKYC(t)
	response := f.dojahWebhook(t, kycEvent(true, "Completed", "BVN", "LIVENESS", false, true))
	if response.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body = %s", response.Code, response.Body.String())
	}
	status, tier := f.kycState(t)
	if status != "rejected" || tier != 0 {
		t.Fatalf("state = %s/%d, want rejected/0 when the identity step failed", status, tier)
	}
}

func TestDojahWebhookRejectsSessionWhoseOverallStatusFailed(t *testing.T) {
	f := newSplitFixture(t, 0)
	f.setPendingKYC(t)
	f.dojahWebhook(t, kycEvent(false, "Completed", "BVN", "LIVENESS", true, true))
	if status, tier := f.kycState(t); status != "rejected" || tier != 0 {
		t.Fatalf("state = %s/%d, want rejected/0 when the overall status is false", status, tier)
	}
}

func TestDojahWebhookMapsAbandonedAndFailedOutcomes(t *testing.T) {
	f := newSplitFixture(t, 0)
	f.setPendingKYC(t)
	f.dojahWebhook(t, kycEvent(false, "Abandoned", "BVN", "LIVENESS", false, false))
	if status, _ := f.kycState(t); status != "unverified" {
		t.Fatalf("abandoned session state = %s, want unverified", status)
	}
	f.setPendingKYC(t)
	f.dojahWebhook(t, kycEvent(false, "Failed", "BVN", "LIVENESS", false, false))
	if status, _ := f.kycState(t); status != "rejected" {
		t.Fatalf("failed session state = %s, want rejected", status)
	}
}

// A late in-progress delivery must not reopen a decision already made.
func TestDojahWebhookIgnoresLateInProgressEventAfterRejection(t *testing.T) {
	f := newSplitFixture(t, 0)
	f.setPendingKYC(t)
	f.dojahWebhook(t, kycEvent(true, "Completed", "BVN", "LIVENESS", false, true))
	if status, _ := f.kycState(t); status != "rejected" {
		t.Fatalf("setup state = %s, want rejected", status)
	}
	f.dojahWebhook(t, kycEvent(false, "Ongoing", "BVN", "LIVENESS", false, false))
	if status, _ := f.kycState(t); status != "rejected" {
		t.Fatalf("late Ongoing event changed state to %s, want rejected", status)
	}
}

func TestDojahWebhookDeduplicatesReplayedDelivery(t *testing.T) {
	f := newSplitFixture(t, 0)
	f.setPendingKYC(t)
	body := kycEvent(true, "Completed", "BVN", "LIVENESS", true, true)
	first := f.dojahWebhook(t, body)
	second := f.dojahWebhook(t, body)
	if first.Code != http.StatusOK || second.Code != http.StatusOK {
		t.Fatalf("statuses = %d and %d, want 200 and 200", first.Code, second.Code)
	}
	var notifications int
	if err := f.db.QueryRow(context.Background(),
		`SELECT count(*) FROM notifications WHERE user_id=$1 AND type LIKE 'kyc.%'`, f.userID).Scan(&notifications); err != nil {
		t.Fatal("count KYC notifications")
	}
	if notifications != 1 {
		t.Fatalf("replayed delivery created %d notifications, want 1", notifications)
	}
}
