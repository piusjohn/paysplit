package api

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

const dojahSandboxURL = "https://sandbox.dojah.io"

func dojahCredentials() (string, string) {
	secret := strings.TrimSpace(os.Getenv("DOJAH_API_KEY"))
	if secret == "" {
		secret = strings.TrimSpace(os.Getenv("DOJAH_SECRET_KEY"))
	}
	return secret, strings.TrimSpace(os.Getenv("DOJAH_APP_ID"))
}

func dojahCall(ctx context.Context, method, path string, body any) (json.RawMessage, error) {
	secret, appID := dojahCredentials()
	if secret == "" || appID == "" {
		return nil, fmt.Errorf("Dojah credentials are not configured")
	}
	base := strings.TrimRight(strings.TrimSpace(os.Getenv("DOJAH_API_BASE_URL")), "/")
	if base == "" {
		base = dojahSandboxURL
	}
	var requestBody io.Reader
	if body != nil {
		encoded, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		requestBody = bytes.NewReader(encoded)
	}
	req, err := http.NewRequestWithContext(ctx, method, base+path, requestBody)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", secret)
	req.Header.Set("AppId", appID)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	response, err := (&http.Client{Timeout: 15 * time.Second}).Do(req)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	data, err := io.ReadAll(io.LimitReader(response.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		var providerError struct {
			Code  string `json:"code"`
			Error string `json:"error"`
		}
		_ = json.Unmarshal(data, &providerError)
		code := strings.TrimSpace(providerError.Code)
		if code == "" {
			code = strings.TrimSpace(providerError.Error)
		}
		if len(code) > 80 {
			code = code[:80]
		}
		if code != "" {
			return nil, fmt.Errorf("Dojah request failed with status %d (code: %s)", response.StatusCode, code)
		}
		return nil, fmt.Errorf("Dojah request failed with status %d", response.StatusCode)
	}
	return data, nil
}

func (a *API) KYCSession(w http.ResponseWriter, r *http.Request) {
	secret, appID := dojahCredentials()
	widgetID := strings.TrimSpace(os.Getenv("DOJAH_WIDGET_ID"))
	if secret == "" || appID == "" || widgetID == "" {
		fail(w, 503, "Dojah credentials and published widget are required")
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
	clientRef := "paysplit-" + strings.ReplaceAll(newID(), "-", "")
	body := map[string]any{
		"widget_id":    widgetID,
		"reference_id": clientRef,
		"metadata":     map[string]string{"paysplit_user_id": uid},
	}
	data, err := dojahCall(r.Context(), http.MethodPost, "/api/v1/kyc/verification/initiate", body)
	if err != nil {
		fail(w, 502, "could not start Dojah verification: "+err.Error())
		return
	}
	var response struct {
		Entity struct {
			UCode       string `json:"ucode"`
			ReferenceID string `json:"reference_id"`
		} `json:"entity"`
	}
	if json.Unmarshal(data, &response) != nil || response.Entity.UCode == "" {
		fail(w, 502, "Dojah returned an invalid verification session")
		return
	}
	ref := response.Entity.ReferenceID
	if ref == "" {
		ref = clientRef
	}
	_, err = a.db.Exec(r.Context(), `UPDATE kyc SET status='pending',provider='dojah',provider_ref=$1,updated_at=now() WHERE user_id=$2`, ref, uid)
	if err != nil {
		fail(w, 500, "could not save verification session")
		return
	}
	verificationURL := "https://identity.dojah.io/verify/" + url.PathEscape(response.Entity.UCode)
	writeJSON(w, 200, map[string]string{"status": "pending", "reference_id": ref, "verification_url": verificationURL, "email": email})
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
		dojahSelfiePassed(event.Data)
	newStatus, tier := "rejected", 0
	if strings.EqualFold(event.VerificationStatus, "Pending") || strings.EqualFold(event.VerificationStatus, "Ongoing") {
		newStatus = "pending"
	} else if verified {
		newStatus, tier = "verified", 1
	} else if strings.EqualFold(event.VerificationStatus, "Abandoned") {
		newStatus = "unverified"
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

func dojahSelfiePassed(raw json.RawMessage) bool {
	var data map[string]json.RawMessage
	if json.Unmarshal(raw, &data) != nil {
		return false
	}
	var selfie struct {
		Status bool `json:"status"`
	}
	if json.Unmarshal(data["selfie"], &selfie) == nil && selfie.Status {
		return true
	}
	// Some published flows call the biometric step "liveness".
	if json.Unmarshal(data["liveness"], &selfie) == nil && selfie.Status {
		return true
	}
	return false
}
