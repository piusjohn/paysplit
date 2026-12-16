package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func (f *splitFixture) postAuth(t *testing.T, path, body string) int {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
	response := httptest.NewRecorder()
	switch path {
	case "/v1/auth/login":
		f.api.Login(response, req)
	case "/v1/auth/password/reset/request":
		f.api.PasswordResetRequest(response, req)
	default:
		t.Fatalf("unsupported path %q", path)
	}
	return response.Code
}

func TestLoginThrottlesRepeatedFailuresForAnAccount(t *testing.T) {
	f := newSplitFixture(t, 0)
	body := `{"email":"` + f.userID + `@test.invalid","password":"definitely-wrong"}`

	for attempt := 1; attempt <= 10; attempt++ {
		if code := f.postAuth(t, "/v1/auth/login", body); code != http.StatusUnauthorized {
			t.Fatalf("attempt %d returned %d, want 401 before the limit is reached", attempt, code)
		}
	}
	if code := f.postAuth(t, "/v1/auth/login", body); code != http.StatusTooManyRequests {
		t.Fatalf("attempt 11 returned %d, want 429 once the account limit is reached", code)
	}
}

func TestPasswordResetRequestsAreThrottledPerClient(t *testing.T) {
	f := newSplitFixture(t, 0)
	body := `{"email":"` + f.userID + `@test.invalid"}`

	// SMTP is not configured in the test environment, so these requests are
	// rejected with 503; the limiter runs first and must still count them.
	for attempt := 1; attempt <= 5; attempt++ {
		if code := f.postAuth(t, "/v1/auth/password/reset/request", body); code != http.StatusServiceUnavailable {
			t.Fatalf("request %d returned %d, want 503 before the limit is reached", attempt, code)
		}
	}
	if code := f.postAuth(t, "/v1/auth/password/reset/request", body); code != http.StatusTooManyRequests {
		t.Fatalf("request 6 returned %d, want 429 once the client limit is reached", code)
	}
}
