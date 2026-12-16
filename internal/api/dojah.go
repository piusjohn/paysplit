package api

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"

	"github.com/jackc/pgx/v5"
)

func (a *API) KYCSession(w http.ResponseWriter, r *http.Request) {
	flowURL := strings.TrimSpace(os.Getenv("DOJAH_FLOW_URL"))
	parsedURL, err := url.Parse(flowURL)
	if flowURL == "" || err != nil || parsedURL.Scheme != "https" || parsedURL.Hostname() == "" ||
		(parsedURL.Hostname() != "dojah.io" && !strings.HasSuffix(parsedURL.Hostname(), ".dojah.io")) || parsedURL.User != nil {
		fail(w, 503, "published Dojah HTTPS flow link is required in DOJAH_FLOW_URL")
		return
	}
	uid := userID(r)
	var currentStatus, email string
	if err := a.db.QueryRow(r.Context(), `SELECT k.status,u.email FROM kyc k JOIN users u ON u.id=k.user_id WHERE k.user_id=$1`, uid).Scan(&currentStatus, &email); err != nil {
		fail(w, 500, "could not load KYC status")
		return
	}
	if currentStatus == "verified" {
		fail(w, 409, "identity is already verified")
		return
	}
	ref := "paysplit-" + strings.ReplaceAll(newID(), "-", "")
	query := parsedURL.Query()
	query.Set("reference_id", ref)
	parsedURL.RawQuery = query.Encode()
	_, err = a.db.Exec(r.Context(), `UPDATE kyc SET status='pending',provider='dojah',provider_ref=$1,updated_at=now() WHERE user_id=$2`, ref, uid)
	if err != nil {
		fail(w, 500, "could not save verification session")
		return
	}
	writeJSON(w, 200, map[string]string{"status": "pending", "reference_id": ref, "verification_url": parsedURL.String(), "email": email})
}

func (a *API) DojahWebhook(w http.ResponseWriter, r *http.Request) {
	secret := strings.TrimSpace(os.Getenv("DOJAH_WEBHOOK_SECRET"))
	if secret == "" {
		fail(w, 503, "Dojah webhook is not configured")
		return
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 2<<20))
	if err != nil {
		fail(w, 413, "webhook body too large")
		return
	}
	if !verifyDojahSignature(raw, r.Header.Get("x-dojah-signature"), secret) {
		fail(w, 401, "invalid Dojah webhook signature")
		return
	}
	var event struct {
		ReferenceID        string          `json:"reference_id"`
		VerificationStatus string          `json:"verification_status"`
		Status             bool            `json:"status"`
		IDType             string          `json:"id_type"`
		VerificationMode   string          `json:"verification_mode"`
		Data               json.RawMessage `json:"data"`
	}
	if json.Unmarshal(raw, &event) != nil || event.ReferenceID == "" {
		fail(w, 400, "invalid Dojah event")
		return
	}
	eventDigest := sha256.Sum256(raw)
	eventID := "sha256:" + hex.EncodeToString(eventDigest[:])
	// Persist only the outcome fields; full KYC payloads contain identity and
	// biometric data and are not needed for replay protection.
	auditPayload, _ := json.Marshal(map[string]any{
		"reference_id":        event.ReferenceID,
		"verification_status": event.VerificationStatus,
		"status":              event.Status,
		"id_type":             event.IDType,
		"verification_mode":   event.VerificationMode,
	})
	tx, err := a.db.Begin(r.Context())
	if err != nil {
		fail(w, 500, "database error")
		return
	}
	defer tx.Rollback(r.Context())
	inserted, err := tx.Exec(r.Context(), `INSERT INTO provider_events(id,provider,event_id,payload) VALUES($1,'dojah',$2,$3::jsonb) ON CONFLICT(provider,event_id) DO NOTHING`, newID(), eventID, string(auditPayload))
	if err != nil {
		fail(w, 500, "could not record Dojah event")
		return
	}
	if inserted.RowsAffected() == 0 {
		w.WriteHeader(http.StatusOK)
		return
	}
	var uid, previousStatus string
	err = tx.QueryRow(r.Context(), `SELECT user_id,status FROM kyc WHERE provider='dojah' AND provider_ref=$1 FOR UPDATE`, event.ReferenceID).Scan(&uid, &previousStatus)
	if err != nil {
		if err == pgx.ErrNoRows {
			fail(w, 404, "verification reference not found")
			return
		}
		fail(w, 500, "could not locate verification")
		return
	}
	if previousStatus == "verified" {
		if err = tx.Commit(r.Context()); err != nil {
			fail(w, 500, "could not commit duplicate KYC result")
			return
		}
		w.WriteHeader(http.StatusOK)
		return
	}
	verified := event.Status && strings.EqualFold(event.VerificationStatus, "Completed") &&
		(strings.EqualFold(event.IDType, "BVN") || strings.EqualFold(event.IDType, "NIN")) && strings.Contains(strings.ToUpper(event.VerificationMode), "LIVENESS") &&
		dojahStepsPassed(event.Data)
	newStatus, tier := "rejected", 0
	if strings.EqualFold(event.VerificationStatus, "Pending") || strings.EqualFold(event.VerificationStatus, "Ongoing") {
		newStatus = "pending"
	} else if verified {
		newStatus, tier = "verified", 1
	} else if strings.EqualFold(event.VerificationStatus, "Abandoned") {
		newStatus = "unverified"
	}
	// A late in-progress delivery must not reopen a decision that was already
	// made: Dojah can deliver Ongoing after a terminal outcome arrives.
	if newStatus == "pending" && previousStatus == "rejected" {
		if err = tx.Commit(r.Context()); err != nil {
			fail(w, 500, "could not commit stale KYC event")
			return
		}
		w.WriteHeader(http.StatusOK)
		return
	}
	if _, err = tx.Exec(r.Context(), `UPDATE kyc SET status=$1,tier=$2,updated_at=now() WHERE user_id=$3`, newStatus, tier, uid); err != nil {
		fail(w, 500, "could not update KYC result")
		return
	}
	if _, err = tx.Exec(r.Context(), `INSERT INTO notifications(id,user_id,type,payload) VALUES($1,$2,$3,jsonb_build_object('status',$4))`, newID(), uid, "kyc."+newStatus, newStatus); err != nil {
		fail(w, 500, "could not record KYC notification")
		return
	}
	if _, err = tx.Exec(r.Context(), `INSERT INTO audit_log(id,user_id,action,details) VALUES($1,$2,'kyc.result',jsonb_build_object('provider','dojah','status',$3,'reference_id',$4))`, newID(), uid, newStatus, event.ReferenceID); err != nil {
		fail(w, 500, "could not audit KYC result")
		return
	}
	if err = tx.Commit(r.Context()); err != nil {
		fail(w, 500, "could not commit KYC result")
		return
	}
	w.WriteHeader(http.StatusOK)
}

func verifyDojahSignature(body []byte, signature, secret string) bool {
	if signature == "" {
		return false
	}
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write(body)
	expected := hex.EncodeToString(mac.Sum(nil))
	return len(signature) == len(expected) && subtle.ConstantTimeCompare([]byte(strings.ToLower(signature)), []byte(expected)) == 1
}

// dojahStepsPassed reports whether the individual checks in a kyc_widget
// payload passed. Dojah's verification_status only says the flow finished, so a
// Completed session can still contain a failed identity or biometric check, and
// approving it would grant the higher verification limits to an unverified
// identity.
//
// Approval requires an explicitly passing selfie/liveness step and no failed
// identity step. Step keys that are missing from the payload are ignored so that
// flows using other step names keep working; an identity step that is present
// but failed always blocks approval.
func dojahStepsPassed(raw json.RawMessage) bool {
	var steps map[string]json.RawMessage
	if json.Unmarshal(raw, &steps) != nil {
		return false
	}
	statusOf := func(key string) (present, passed bool) {
		body, ok := steps[key]
		if !ok {
			return false, false
		}
		var step struct {
			Status *bool `json:"status"`
		}
		if json.Unmarshal(body, &step) != nil || step.Status == nil {
			return true, false
		}
		return true, *step.Status
	}
	biometricPassed := false
	for _, key := range []string{"selfie", "liveness"} {
		if _, passed := statusOf(key); passed {
			biometricPassed = true
		}
	}
	if !biometricPassed {
		return false
	}
	for _, key := range []string{"id", "nin", "bvn", "drivers_license", "passport"} {
		if present, passed := statusOf(key); present && !passed {
			return false
		}
	}
	return true
}
