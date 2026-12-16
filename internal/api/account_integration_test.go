package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// deleteAccount calls the account deletion handler as the fixture user.
func (f *splitFixture) deleteAccount(email string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodDelete, "/v1/me", strings.NewReader(`{"email":"`+email+`"}`))
	req = req.WithContext(context.WithValue(req.Context(), userKey, f.userID))
	response := httptest.NewRecorder()
	f.api.DeleteMe(response, req)
	return response
}

func (f *splitFixture) count(t *testing.T, query string) int {
	t.Helper()
	var value int
	if err := f.db.QueryRow(context.Background(), query, f.userID).Scan(&value); err != nil {
		t.Fatalf("count query failed: %v", err)
	}
	return value
}

func TestDeleteMeRemovesAccountWithoutFinancialHistory(t *testing.T) {
	f := newSplitFixture(t, 0)
	response := f.deleteAccount(f.userID + "@test.invalid")
	if response.Code != http.StatusNoContent {
		t.Fatalf("status = %d, want 204; body = %s", response.Code, response.Body.String())
	}
	checks := map[string]string{
		"users":         `SELECT count(*) FROM users WHERE id=$1`,
		"wallets":       `SELECT count(*) FROM wallets WHERE user_id=$1`,
		"kyc":           `SELECT count(*) FROM kyc WHERE user_id=$1`,
		"notifications": `SELECT count(*) FROM notifications WHERE user_id=$1`,
		"email outbox":  `SELECT count(*) FROM email_outbox WHERE user_id=$1`,
		"audit linkage": `SELECT count(*) FROM audit_log WHERE user_id=$1`,
	}
	for name, query := range checks {
		if remaining := f.count(t, query); remaining != 0 {
			t.Errorf("%s still references the deleted account: %d rows", name, remaining)
		}
	}
}

func TestDeleteMeRejectsMismatchedEmail(t *testing.T) {
	f := newSplitFixture(t, 0)
	response := f.deleteAccount("someone-else@test.invalid")
	if response.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400; body = %s", response.Code, response.Body.String())
	}
	if remaining := f.count(t, `SELECT count(*) FROM users WHERE id=$1`); remaining != 1 {
		t.Fatalf("account was deleted despite an email mismatch: %d rows", remaining)
	}
}

func TestDeleteMeRejectsAccountWithFinancialHistory(t *testing.T) {
	f := newSplitFixture(t, 100)
	if response := f.trigger("delete-with-history", ""); response.Code != http.StatusOK {
		t.Fatalf("split status = %d, want 200; body = %s", response.Code, response.Body.String())
	}
	response := f.deleteAccount(f.userID + "@test.invalid")
	if response.Code != http.StatusConflict {
		t.Fatalf("status = %d, want 409; body = %s", response.Code, response.Body.String())
	}
	if remaining := f.count(t, `SELECT count(*) FROM users WHERE id=$1`); remaining != 1 {
		t.Fatal("account with financial history was deleted")
	}
}
