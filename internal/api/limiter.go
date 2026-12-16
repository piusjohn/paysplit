package api

import (
	"net"
	"net/http"
	"sync"
	"time"
)

// rateLimiter is a small in-process fixed-window limiter. It exists to make
// online password guessing and reset-email flooding expensive.
//
// Serverless deployments run several short-lived instances, so the counters are
// per instance and reset on recycle: treat this as a best-effort guard that
// removes the trivial unthrottled attack, not as a strict global quota. A shared
// counter store would be required for a global limit.
type rateLimiter struct {
	mu      sync.Mutex
	limit   int
	window  time.Duration
	now     func() time.Time
	entries map[string]rateWindow
}

type rateWindow struct {
	count int
	reset time.Time
}

// maxTrackedKeys bounds memory if an attacker sends unbounded distinct keys.
const maxTrackedKeys = 20000

func newRateLimiter(limit int, window time.Duration) *rateLimiter {
	return &rateLimiter{limit: limit, window: window, now: time.Now, entries: make(map[string]rateWindow)}
}

// Exceeded reports whether the key has reached its limit without recording a
// new event, so callers can count only the attempts that should count.
func (l *rateLimiter) Exceeded(key string) bool {
	if l == nil || key == "" {
		return false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	entry, ok := l.entries[key]
	if !ok {
		return false
	}
	if now.After(entry.reset) {
		delete(l.entries, key)
		return false
	}
	return entry.count >= l.limit
}

// Record counts one event against the key, starting a new window on first use.
func (l *rateLimiter) Record(key string) {
	if l == nil || key == "" {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	entry, ok := l.entries[key]
	if !ok || now.After(entry.reset) {
		l.prune(now)
		l.entries[key] = rateWindow{count: 1, reset: now.Add(l.window)}
		return
	}
	entry.count++
	l.entries[key] = entry
}

// prune drops expired windows and, as a last resort, clears the table so an
// attacker cannot exhaust memory. Failing open is deliberate: losing counters is
// preferable to an out-of-memory crash.
func (l *rateLimiter) prune(now time.Time) {
	if len(l.entries) < maxTrackedKeys {
		return
	}
	for key, entry := range l.entries {
		if now.After(entry.reset) {
			delete(l.entries, key)
		}
	}
	if len(l.entries) >= maxTrackedKeys {
		l.entries = make(map[string]rateWindow)
	}
}

// clientAddress returns the caller's IP, honouring the X-Forwarded-For value
// that middleware.RealIP places in RemoteAddr.
func clientAddress(r *http.Request) string {
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		return host
	}
	return r.RemoteAddr
}
