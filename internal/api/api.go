package api

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"embed"
	"encoding/base64"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/smtp"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/go-playground/validator/v10"
	"github.com/golang-jwt/jwt/v5"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/piusjohn/paysplit/internal/split"
	"golang.org/x/crypto/argon2"
)

type API struct {
	db       *pgxpool.Pool
	validate *validator.Validate
	jwtKey   []byte

	// Best-effort anti-abuse limits; see limiter.go for the caveats.
	loginByClient  *rateLimiter
	loginBySubject *rateLimiter
	resetByClient  *rateLimiter
}

//go:embed openapi.yaml
var openAPISpec embed.FS

//go:embed app.html
var appPage []byte

//go:embed reset.html
var resetPage []byte

type contextKey string

type splitCycleContextKey struct{}

const userKey contextKey = "user_id"

// Demo-only KYC caps. Amounts are stored in kobo and are intentionally kept
// conservative for the assessment sandbox; these are not regulatory limits.
const (
	unverifiedSplitLimitKobo int64 = 5_000_000   // NGN 50,000
	unverifiedDailyLimitKobo int64 = 10_000_000  // NGN 100,000
	verifiedSplitLimitKobo   int64 = 100_000_000 // NGN 1,000,000
	verifiedDailyLimitKobo   int64 = 500_000_000 // NGN 5,000,000
)

type claims struct {
	UserID string `json:"uid"`
	jwt.RegisteredClaims
}

func New(db *pgxpool.Pool) *API {
	return &API{
		db:       db,
		validate: validator.New(),
		jwtKey:   []byte(os.Getenv("JWT_SECRET")),
		// Thirty failed sign-ins per client and ten per account per five
		// minutes; five reset requests per client per hour.
		loginByClient:  newRateLimiter(30, 5*time.Minute),
		loginBySubject: newRateLimiter(10, 5*time.Minute),
		resetByClient:  newRateLimiter(5, time.Hour),
	}
}
func (a *API) Health(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, 200, map[string]string{"status": "ok"})
}
func (a *API) App(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(appPage)
}
func (a *API) PasswordResetPage(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(resetPage)
}
func (a *API) OpenAPI(w http.ResponseWriter, _ *http.Request) {
	data, err := openAPISpec.ReadFile("openapi.yaml")
	if err != nil {
		fail(w, 500, "OpenAPI spec unavailable")
		return
	}
	w.Header().Set("Content-Type", "application/yaml; charset=utf-8")
	w.WriteHeader(200)
	_, _ = w.Write(data)
}

func (a *API) Register(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Email    string `json:"email" validate:"required,email,max=254"`
		Password string `json:"password" validate:"required,min=12,max=128"`
	}
	if !decode(w, r, &in) || !a.valid(w, in) {
		return
	}
	uid := newID()
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		fail(w, 500, "internal error")
		return
	}
	hash := argon2.IDKey([]byte(in.Password), salt, 2, 64*1024, 2, 32)
	tx, err := a.db.Begin(r.Context())
	if err != nil {
		fail(w, 500, "database error")
		return
	}
	defer tx.Rollback(r.Context())
	_, err = tx.Exec(r.Context(), `INSERT INTO users(id,email,password_hash,password_salt) VALUES($1,$2,$3,$4)`, uid, strings.ToLower(in.Email), hash, salt)
	if err != nil {
		if isUniqueViolation(err) {
			fail(w, 409, "email already registered")
			return
		}
		fail(w, 500, "database error")
		return
	}
	_, err = tx.Exec(r.Context(), `INSERT INTO kyc(user_id,status) VALUES($1,'unverified')`, uid)
	if err != nil {
		fail(w, 500, "database error")
		return
	}
	_, err = tx.Exec(r.Context(), `INSERT INTO wallets(id,user_id,name,kind,currency) VALUES($1,$2,'Salary collection','collection','NGN')`, newID(), uid)
	if err != nil {
		fail(w, 500, "database error")
		return
	}
	_, err = tx.Exec(r.Context(), `INSERT INTO wallets(id,user_id,name,kind,currency) VALUES($1,$2,'Savings','savings','NGN')`, newID(), uid)
	if err != nil {
		fail(w, 500, "database error")
		return
	}
	if err = tx.Commit(r.Context()); err != nil {
		fail(w, 500, "database error")
		return
	}
	issue(w, r, uid, a)
}

func (a *API) Login(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Email    string `json:"email" validate:"required,email"`
		Password string `json:"password" validate:"required"`
	}
	if !decode(w, r, &in) || !a.valid(w, in) {
		return
	}
	clientKey := "client:" + clientAddress(r)
	subjectKey := "subject:" + strings.ToLower(in.Email)
	if a.loginByClient.Exceeded(clientKey) || a.loginBySubject.Exceeded(subjectKey) {
		fail(w, 429, "too many sign-in attempts; try again later")
		return
	}
	var uid string
	var hash, salt []byte
	err := a.db.QueryRow(r.Context(), `SELECT id,password_hash,password_salt FROM users WHERE email=$1`, strings.ToLower(in.Email)).Scan(&uid, &hash, &salt)
	if err != nil || !equal(hash, argon2.IDKey([]byte(in.Password), salt, 2, 64*1024, 2, 32)) {
		a.loginByClient.Record(clientKey)
		a.loginBySubject.Record(subjectKey)
		fail(w, 401, "invalid email or password")
		return
	}
	issue(w, r, uid, a)
}

func issue(w http.ResponseWriter, r *http.Request, uid string, a *API) {
	if len(a.jwtKey) < 32 {
		fail(w, 503, "JWT_SECRET must be configured with at least 32 bytes")
		return
	}
	ttl := time.Duration(intEnv("JWT_TTL_MINUTES", 60)) * time.Minute
	c := claims{uid, jwt.RegisteredClaims{Subject: uid, ExpiresAt: jwt.NewNumericDate(time.Now().Add(ttl)), IssuedAt: jwt.NewNumericDate(time.Now()), ID: newID()}}
	token, err := jwt.NewWithClaims(jwt.SigningMethodHS256, c).SignedString(a.jwtKey)
	if err != nil {
		fail(w, 500, "token error")
		return
	}
	h := sha256.Sum256([]byte(token))
	_, err = a.db.Exec(r.Context(), `INSERT INTO sessions(token_hash,user_id,expires_at) VALUES($1,$2,$3)`, hex.EncodeToString(h[:]), uid, time.Now().Add(ttl))
	if err != nil {
		fail(w, 500, "session error")
		return
	}
	writeJSON(w, 200, map[string]any{"access_token": token, "token_type": "Bearer", "expires_in": int(ttl.Seconds())})
}

func (a *API) Authenticate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		parts := strings.SplitN(r.Header.Get("Authorization"), " ", 2)
		if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
			fail(w, 401, "bearer token required")
			return
		}
		t := parts[1]
		parsed, err := jwt.ParseWithClaims(t, &claims{}, func(token *jwt.Token) (any, error) {
			if token.Method != jwt.SigningMethodHS256 {
				return nil, errors.New("unexpected signing method")
			}
			return a.jwtKey, nil
		})
		if err != nil || !parsed.Valid {
			fail(w, 401, "invalid or expired session")
			return
		}
		c, ok := parsed.Claims.(*claims)
		if !ok {
			fail(w, 401, "invalid session")
			return
		}
		h := sha256.Sum256([]byte(t))
		var one int
		err = a.db.QueryRow(r.Context(), `SELECT 1 FROM sessions WHERE token_hash=$1 AND expires_at>now()`, hex.EncodeToString(h[:])).Scan(&one)
		if err != nil {
			fail(w, 401, "session revoked")
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), userKey, c.UserID)))
	})
}

func (a *API) Logout(w http.ResponseWriter, r *http.Request) {
	t := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	h := sha256.Sum256([]byte(t))
	_, err := a.db.Exec(r.Context(), `DELETE FROM sessions WHERE token_hash=$1`, hex.EncodeToString(h[:]))
	if err != nil {
		fail(w, 500, "database error")
		return
	}
	w.WriteHeader(204)
}
func (a *API) Me(w http.ResponseWriter, r *http.Request) {
	var email, kyc string
	err := a.db.QueryRow(r.Context(), `SELECT u.email,k.status FROM users u JOIN kyc k ON k.user_id=u.id WHERE u.id=$1`, userID(r)).Scan(&email, &kyc)
	if errors.Is(err, pgx.ErrNoRows) {
		fail(w, 404, "account not found")
		return
	}
	if err != nil {
		fail(w, 500, "database error")
		return
	}
	writeJSON(w, 200, map[string]string{"id": userID(r), "email": email, "kyc_status": kyc})
}

// DeleteMe deletes an account with no financial history after the signed-in
// user confirms ownership by entering the account email.
func (a *API) DeleteMe(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Email string `json:"email" validate:"required,email,max=254"`
	}
	if !decode(w, r, &in) || !a.valid(w, in) {
		return
	}
	uid := userID(r)
	tx, err := a.db.Begin(r.Context())
	if err != nil {
		fail(w, 500, "database error")
		return
	}
	defer tx.Rollback(r.Context())
	var email string
	if err = tx.QueryRow(r.Context(), `SELECT email FROM users WHERE id=$1 FOR UPDATE`, uid).Scan(&email); err != nil {
		fail(w, 404, "account not found")
		return
	}
	if !strings.EqualFold(strings.TrimSpace(in.Email), email) {
		fail(w, 400, "email does not match this account")
		return
	}
	var hasHistory bool
	err = tx.QueryRow(r.Context(), `SELECT EXISTS(SELECT 1 FROM ledger WHERE user_id=$1) OR EXISTS(SELECT 1 FROM transfers WHERE user_id=$1) OR EXISTS(SELECT 1 FROM splits WHERE user_id=$1) OR EXISTS(SELECT 1 FROM split_jobs WHERE user_id=$1)`, uid).Scan(&hasHistory)
	if err != nil {
		fail(w, 500, "database error")
		return
	}
	if hasHistory {
		fail(w, 409, "account cannot be deleted while it has financial history")
		return
	}
	for _, query := range []string{`DELETE FROM notifications WHERE user_id=$1`, `DELETE FROM idempotency_keys WHERE user_id=$1`, `DELETE FROM rules WHERE user_id=$1`, `DELETE FROM beneficiaries WHERE user_id=$1`, `DELETE FROM split_jobs WHERE user_id=$1`, `DELETE FROM wallets WHERE user_id=$1`} {
		if _, err = tx.Exec(r.Context(), query, uid); err != nil {
			fail(w, 500, "could not delete account")
			return
		}
	}
	if _, err = tx.Exec(r.Context(), `UPDATE audit_log SET user_id=NULL WHERE user_id=$1`, uid); err != nil {
		fail(w, 500, "could not anonymize account audit records")
		return
	}
	if _, err = tx.Exec(r.Context(), `DELETE FROM users WHERE id=$1`, uid); err != nil {
		fail(w, 500, "could not delete account")
		return
	}
	if err = tx.Commit(r.Context()); err != nil {
		fail(w, 500, "database error")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *API) ListWallets(w http.ResponseWriter, r *http.Request) {
	rows, err := a.db.Query(r.Context(), `SELECT id,name,kind,currency,balance_kobo FROM wallets WHERE user_id=$1 ORDER BY created_at`, userID(r))
	if err != nil {
		fail(w, 500, "database error")
		return
	}
	defer rows.Close()
	out := []map[string]any{}
	for rows.Next() {
		var id, name, kind, currency string
		var bal int64
		if rows.Scan(&id, &name, &kind, &currency, &bal) != nil {
			fail(w, 500, "database error")
			return
		}
		out = append(out, map[string]any{"id": id, "name": name, "kind": kind, "currency": currency, "balance_kobo": bal})
	}
	writeJSON(w, 200, out)
}
func (a *API) CreateWallet(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Name string `json:"name" validate:"required,max=80"`
		Kind string `json:"kind" validate:"required,oneof=savings"`
	}
	if !decode(w, r, &in) || !a.valid(w, in) {
		return
	}
	id := newID()
	_, err := a.db.Exec(r.Context(), `INSERT INTO wallets(id,user_id,name,kind,currency) VALUES($1,$2,$3,$4,'NGN')`, id, userID(r), in.Name, in.Kind)
	if err != nil {
		fail(w, 500, "database error")
		return
	}
	writeJSON(w, 201, map[string]any{"id": id, "name": in.Name, "kind": in.Kind, "currency": "NGN", "balance_kobo": 0})
}

func (a *API) GetWallet(w http.ResponseWriter, r *http.Request) {
	var id, name, kind, currency string
	var balance int64
	err := a.db.QueryRow(r.Context(), `SELECT id,name,kind,currency,balance_kobo FROM wallets WHERE id=$1 AND user_id=$2`, chi.URLParam(r, "walletID"), userID(r)).Scan(&id, &name, &kind, &currency, &balance)
	if err == pgx.ErrNoRows {
		fail(w, 404, "wallet not found")
		return
	}
	if err != nil {
		fail(w, 500, "database error")
		return
	}
	writeJSON(w, 200, map[string]any{"id": id, "name": name, "kind": kind, "currency": currency, "balance_kobo": balance})
}

func (a *API) UpdateWallet(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Name string `json:"name" validate:"required,max=80"`
	}
	if !decode(w, r, &in) || !a.valid(w, in) {
		return
	}
	var id, kind, currency string
	var balance int64
	err := a.db.QueryRow(r.Context(), `UPDATE wallets SET name=$1 WHERE id=$2 AND user_id=$3 AND kind='savings' RETURNING id,kind,currency,balance_kobo`, in.Name, chi.URLParam(r, "walletID"), userID(r)).Scan(&id, &kind, &currency, &balance)
	if err == pgx.ErrNoRows {
		fail(w, 404, "savings wallet not found")
		return
	}
	if err != nil {
		fail(w, 500, "database error")
		return
	}
	writeJSON(w, 200, map[string]any{"id": id, "name": in.Name, "kind": kind, "currency": currency, "balance_kobo": balance})
}

func (a *API) DeleteWallet(w http.ResponseWriter, r *http.Request) {
	tag, err := a.db.Exec(r.Context(), `DELETE FROM wallets w WHERE id=$1 AND user_id=$2 AND kind='savings' AND balance_kobo=0 AND NOT EXISTS(SELECT 1 FROM ledger l WHERE l.wallet_id=w.id) AND NOT EXISTS(SELECT 1 FROM rules x WHERE x.destination_wallet_id=w.id)`, chi.URLParam(r, "walletID"), userID(r))
	if err != nil {
		fail(w, 500, "database error")
		return
	}
	if tag.RowsAffected() == 0 {
		fail(w, 409, "wallet not found or cannot be deleted while it has a balance or history")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *API) CreateBeneficiary(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Name    string `json:"name" validate:"required,max=100"`
		Account string `json:"account_number" validate:"required,len=10,numeric"`
		Bank    string `json:"bank_code" validate:"required,min=3,max=10"`
	}
	if !decode(w, r, &in) || !a.valid(w, in) {
		return
	}
	key := os.Getenv("PII_ENCRYPTION_KEY")
	if len(key) < 32 {
		fail(w, 503, "PII_ENCRYPTION_KEY is not configured")
		return
	}
	keyHash := sha256.Sum256([]byte(key))
	block, err := aes.NewCipher(keyHash[:])
	if err != nil {
		fail(w, 500, "encryption error")
		return
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		fail(w, 500, "encryption error")
		return
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err = rand.Read(nonce); err != nil {
		fail(w, 500, "encryption error")
		return
	}
	encrypted := gcm.Seal(nonce, nonce, []byte(in.Account), []byte(userID(r)))
	id := newID()
	_, err = a.db.Exec(r.Context(), `INSERT INTO beneficiaries(id,user_id,name,account_ciphertext,account_last4,bank_code) VALUES($1,$2,$3,$4,$5,$6)`, id, userID(r), in.Name, encrypted, in.Account[len(in.Account)-4:], in.Bank)
	if err != nil {
		fail(w, 500, "database error")
		return
	}
	writeJSON(w, 201, map[string]string{"id": id, "name": in.Name, "account_last4": in.Account[len(in.Account)-4:], "bank_code": in.Bank})
}

func (a *API) ListBeneficiaries(w http.ResponseWriter, r *http.Request) {
	rows, err := a.db.Query(r.Context(), `SELECT id,name,account_last4,bank_code FROM beneficiaries WHERE user_id=$1`, userID(r))
	if err != nil {
		fail(w, 500, "database error")
		return
	}
	defer rows.Close()
	out := []map[string]string{}
	for rows.Next() {
		var id, name, last, bank string
		if rows.Scan(&id, &name, &last, &bank) != nil {
			fail(w, 500, "database error")
			return
		}
		out = append(out, map[string]string{"id": id, "name": name, "account_last4": last, "bank_code": bank})
	}
	writeJSON(w, 200, out)
}

func (a *API) GetBeneficiary(w http.ResponseWriter, r *http.Request) {
	var id, name, last4, bank string
	err := a.db.QueryRow(r.Context(), `SELECT id,name,account_last4,bank_code FROM beneficiaries WHERE id=$1 AND user_id=$2`, chi.URLParam(r, "beneficiaryID"), userID(r)).Scan(&id, &name, &last4, &bank)
	if err == pgx.ErrNoRows {
		fail(w, 404, "beneficiary not found")
		return
	}
	if err != nil {
		fail(w, 500, "database error")
		return
	}
	writeJSON(w, 200, map[string]string{"id": id, "name": name, "account_last4": last4, "bank_code": bank})
}

func (a *API) UpdateBeneficiary(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Name    string `json:"name" validate:"omitempty,max=100"`
		Account string `json:"account_number" validate:"omitempty,len=10,numeric"`
		Bank    string `json:"bank_code" validate:"omitempty,min=3,max=10"`
	}
	if !decode(w, r, &in) || !a.valid(w, in) {
		return
	}
	if in.Name == "" && in.Account == "" && in.Bank == "" {
		fail(w, 422, "at least one beneficiary field is required")
		return
	}
	tx, err := a.db.Begin(r.Context())
	if err != nil {
		fail(w, 500, "database error")
		return
	}
	defer tx.Rollback(r.Context())
	var name, last4, bank string
	var encrypted []byte
	err = tx.QueryRow(r.Context(), `SELECT name,account_last4,bank_code,account_ciphertext FROM beneficiaries WHERE id=$1 AND user_id=$2 FOR UPDATE`, chi.URLParam(r, "beneficiaryID"), userID(r)).Scan(&name, &last4, &bank, &encrypted)
	if err == pgx.ErrNoRows {
		fail(w, 404, "beneficiary not found")
		return
	}
	if err != nil {
		fail(w, 500, "database error")
		return
	}
	if in.Name != "" {
		name = in.Name
	}
	if in.Bank != "" {
		bank = in.Bank
	}
	if in.Account != "" {
		key := os.Getenv("PII_ENCRYPTION_KEY")
		if len(key) < 32 {
			fail(w, 503, "PII_ENCRYPTION_KEY is not configured")
			return
		}
		keyHash := sha256.Sum256([]byte(key))
		block, cipherErr := aes.NewCipher(keyHash[:])
		if cipherErr != nil {
			fail(w, 500, "encryption error")
			return
		}
		gcm, cipherErr := cipher.NewGCM(block)
		if cipherErr != nil {
			fail(w, 500, "encryption error")
			return
		}
		nonce := make([]byte, gcm.NonceSize())
		if _, cipherErr = rand.Read(nonce); cipherErr != nil {
			fail(w, 500, "encryption error")
			return
		}
		encrypted = gcm.Seal(nonce, nonce, []byte(in.Account), []byte(userID(r)))
		last4 = in.Account[len(in.Account)-4:]
	}
	_, err = tx.Exec(r.Context(), `UPDATE beneficiaries SET name=$1,bank_code=$2,account_ciphertext=$3,account_last4=$4 WHERE id=$5 AND user_id=$6`, name, bank, encrypted, last4, chi.URLParam(r, "beneficiaryID"), userID(r))
	if err != nil {
		fail(w, 500, "database error")
		return
	}
	if err = tx.Commit(r.Context()); err != nil {
		fail(w, 500, "database error")
		return
	}
	writeJSON(w, 200, map[string]string{"id": chi.URLParam(r, "beneficiaryID"), "name": name, "account_last4": last4, "bank_code": bank})
}

func (a *API) DeleteBeneficiary(w http.ResponseWriter, r *http.Request) {
	tag, err := a.db.Exec(r.Context(), `DELETE FROM beneficiaries b WHERE id=$1 AND user_id=$2 AND NOT EXISTS(SELECT 1 FROM rules x WHERE x.beneficiary_id=b.id)`, chi.URLParam(r, "beneficiaryID"), userID(r))
	if err != nil {
		fail(w, 500, "database error")
		return
	}
	if tag.RowsAffected() == 0 {
		fail(w, 409, "beneficiary not found or still referenced by a split rule")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *API) CreateRule(w http.ResponseWriter, r *http.Request) {
	var in struct {
		DestinationWalletID string `json:"destination_wallet_id" validate:"omitempty,uuid4"`
		BeneficiaryID       string `json:"beneficiary_id" validate:"omitempty,uuid4"`
		Kind                string `json:"kind" validate:"required,oneof=fixed percentage"`
		Value               int64  `json:"value" validate:"gt=0"`
		Position            int    `json:"position" validate:"gte=0"`
	}
	if !decode(w, r, &in) || !a.valid(w, in) {
		return
	}
	if (in.DestinationWalletID == "") == (in.BeneficiaryID == "") {
		fail(w, 422, "exactly one destination_wallet_id or beneficiary_id is required")
		return
	}
	if in.Kind == "percentage" && in.Value > 10000 {
		fail(w, 422, "percentage value uses basis points and cannot exceed 10000")
		return
	}
	id := newID()
	var destinationID, beneficiaryID any
	if in.DestinationWalletID != "" {
		destinationID = in.DestinationWalletID
	}
	if in.BeneficiaryID != "" {
		beneficiaryID = in.BeneficiaryID
	}
	tag, err := a.db.Exec(r.Context(), `INSERT INTO rules(id,user_id,destination_wallet_id,beneficiary_id,kind,value,position)
		SELECT $1,$2,$3,$4,$5,$6,$7
		WHERE ($3::uuid IS NULL OR EXISTS(SELECT 1 FROM wallets WHERE id=$3 AND user_id=$2 AND kind='savings'))
		AND ($4::uuid IS NULL OR EXISTS(SELECT 1 FROM beneficiaries WHERE id=$4 AND user_id=$2))`,
		id, userID(r), destinationID, beneficiaryID, in.Kind, in.Value, in.Position)
	if err != nil {
		fail(w, 404, "wallet/beneficiary not found or invalid")
		return
	}
	if tag.RowsAffected() != 1 {
		fail(w, 404, "wallet/beneficiary not found")
		return
	}
	writeJSON(w, 201, map[string]any{
		"id":                    id,
		"destination_wallet_id": destinationID,
		"beneficiary_id":        beneficiaryID,
		"kind":                  in.Kind,
		"value":                 in.Value,
		"position":              in.Position,
	})
}

func (a *API) ListRules(w http.ResponseWriter, r *http.Request) {
	rows, err := a.db.Query(r.Context(), `SELECT id,destination_wallet_id,beneficiary_id,kind,value,position,active FROM rules WHERE user_id=$1 ORDER BY position,created_at`, userID(r))
	if err != nil {
		fail(w, 500, "database error")
		return
	}
	defer rows.Close()
	type rule struct {
		ID                  string  `json:"id"`
		DestinationWalletID *string `json:"destination_wallet_id"`
		BeneficiaryID       *string `json:"beneficiary_id"`
		Kind                string  `json:"kind"`
		Value               int64   `json:"value"`
		Position            int     `json:"position"`
		Active              bool    `json:"active"`
	}
	out := []rule{}
	for rows.Next() {
		var x rule
		if rows.Scan(&x.ID, &x.DestinationWalletID, &x.BeneficiaryID, &x.Kind, &x.Value, &x.Position, &x.Active) != nil {
			fail(w, 500, "database error")
			return
		}
		out = append(out, x)
	}
	writeJSON(w, 200, out)
}

func (a *API) GetRule(w http.ResponseWriter, r *http.Request) {
	var id, kind string
	var destinationID, beneficiaryID *string
	var value int64
	var position int
	var active bool
	err := a.db.QueryRow(r.Context(), `SELECT id,destination_wallet_id,beneficiary_id,kind,value,position,active FROM rules WHERE id=$1 AND user_id=$2`, chi.URLParam(r, "ruleID"), userID(r)).Scan(&id, &destinationID, &beneficiaryID, &kind, &value, &position, &active)
	if err == pgx.ErrNoRows {
		fail(w, 404, "rule not found")
		return
	}
	if err != nil {
		fail(w, 500, "database error")
		return
	}
	writeJSON(w, 200, map[string]any{"id": id, "destination_wallet_id": destinationID, "beneficiary_id": beneficiaryID, "kind": kind, "value": value, "position": position, "active": active})
}

func (a *API) UpdateRule(w http.ResponseWriter, r *http.Request) {
	var in struct {
		DestinationWalletID *string `json:"destination_wallet_id" validate:"omitempty,uuid4"`
		BeneficiaryID       *string `json:"beneficiary_id" validate:"omitempty,uuid4"`
		Kind                string  `json:"kind" validate:"required,oneof=fixed percentage"`
		Value               int64   `json:"value" validate:"gt=0"`
		Position            *int    `json:"position" validate:"required,gte=0"`
		Active              *bool   `json:"active" validate:"required"`
	}
	if !decode(w, r, &in) || !a.valid(w, in) {
		return
	}
	if (in.DestinationWalletID == nil) == (in.BeneficiaryID == nil) {
		fail(w, 422, "exactly one destination_wallet_id or beneficiary_id is required")
		return
	}
	if in.Kind == "percentage" && in.Value > 10000 {
		fail(w, 422, "percentage value uses basis points and cannot exceed 10000")
		return
	}
	var destinationID, beneficiaryID any
	if in.DestinationWalletID != nil {
		destinationID = *in.DestinationWalletID
	}
	if in.BeneficiaryID != nil {
		beneficiaryID = *in.BeneficiaryID
	}
	var id, kind string
	var savedDestination, savedBeneficiary *string
	var value int64
	var position int
	var active bool
	err := a.db.QueryRow(r.Context(), `UPDATE rules SET destination_wallet_id=$1,beneficiary_id=$2,kind=$3,value=$4,position=$5,active=$6
		WHERE id=$7 AND user_id=$8
		AND (($1::uuid IS NOT NULL AND $2::uuid IS NULL AND EXISTS(SELECT 1 FROM wallets WHERE id=$1 AND user_id=$8 AND kind='savings'))
		OR ($1::uuid IS NULL AND $2::uuid IS NOT NULL AND EXISTS(SELECT 1 FROM beneficiaries WHERE id=$2 AND user_id=$8)))
		RETURNING id,destination_wallet_id,beneficiary_id,kind,value,position,active`, destinationID, beneficiaryID, in.Kind, in.Value, *in.Position, *in.Active, chi.URLParam(r, "ruleID"), userID(r)).Scan(&id, &savedDestination, &savedBeneficiary, &kind, &value, &position, &active)
	if err == pgx.ErrNoRows {
		fail(w, 404, "rule or destination not found")
		return
	}
	if err != nil {
		fail(w, 500, "database error")
		return
	}
	writeJSON(w, 200, map[string]any{"id": id, "destination_wallet_id": savedDestination, "beneficiary_id": savedBeneficiary, "kind": kind, "value": value, "position": position, "active": active})
}

func (a *API) DeleteRule(w http.ResponseWriter, r *http.Request) {
	tag, err := a.db.Exec(r.Context(), `DELETE FROM rules x WHERE id=$1 AND user_id=$2 AND NOT EXISTS(SELECT 1 FROM transfers t WHERE t.rule_id=x.id)`, chi.URLParam(r, "ruleID"), userID(r))
	if err != nil {
		fail(w, 500, "database error")
		return
	}
	if tag.RowsAffected() == 0 {
		fail(w, 409, "rule not found or already used by a transfer")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *API) CreateSplit(w http.ResponseWriter, r *http.Request) {
	idempotencyKey := strings.TrimSpace(r.Header.Get("Idempotency-Key"))
	if idempotencyKey == "" || len(idempotencyKey) > 255 {
		fail(w, 400, "Idempotency-Key required")
		return
	}

	tx, err := a.db.Begin(r.Context())
	if err != nil {
		fail(w, 500, "database error")
		return
	}
	defer tx.Rollback(r.Context())

	var collectionID string
	var income int64
	err = tx.QueryRow(r.Context(), `
		SELECT id,balance_kobo
		FROM wallets
		WHERE user_id=$1 AND kind='collection'
		FOR UPDATE`, userID(r)).Scan(&collectionID, &income)
	if errors.Is(err, pgx.ErrNoRows) {
		fail(w, 404, "collection wallet not found")
		return
	}
	if err != nil {
		fail(w, 500, "database error")
		return
	}

	tag, err := tx.Exec(r.Context(), `
		INSERT INTO idempotency_keys(user_id,key,response)
		VALUES($1,$2,NULL)
		ON CONFLICT(user_id,key) DO NOTHING`, userID(r), idempotencyKey)
	if err != nil {
		fail(w, 500, "database error")
		return
	}
	if tag.RowsAffected() == 0 {
		var stored []byte
		if err = tx.QueryRow(r.Context(), `
			SELECT response FROM idempotency_keys
			WHERE user_id=$1 AND key=$2`, userID(r), idempotencyKey).Scan(&stored); err != nil {
			fail(w, 409, "idempotent request is still processing")
			return
		}
		if len(stored) == 0 {
			fail(w, 409, "idempotent request has no stored response")
			return
		}
		if err = tx.Commit(r.Context()); err != nil {
			fail(w, 500, "database error")
			return
		}
		writeJSONBytes(w, 200, stored)
		return
	}

	if income == 0 {
		fail(w, 422, "collection wallet balance is zero")
		return
	}

	var kycStatus string
	if err = tx.QueryRow(r.Context(), `SELECT status FROM kyc WHERE user_id=$1`, userID(r)).Scan(&kycStatus); err != nil {
		fail(w, 500, "could not load KYC tier")
		return
	}
	perSplitLimit, dailyLimit := unverifiedSplitLimitKobo, unverifiedDailyLimitKobo
	if kycStatus == "verified" {
		perSplitLimit, dailyLimit = verifiedSplitLimitKobo, verifiedDailyLimitKobo
	}
	if income > perSplitLimit {
		fail(w, 429, "split exceeds the KYC per-transaction limit")
		return
	}
	var dailySplitTotal int64
	if err = tx.QueryRow(r.Context(), `
		SELECT COALESCE(sum(income_kobo),0)
		FROM splits
		WHERE user_id=$1 AND (created_at AT TIME ZONE 'Africa/Lagos')::date = (now() AT TIME ZONE 'Africa/Lagos')::date`, userID(r)).Scan(&dailySplitTotal); err != nil {
		fail(w, 500, "could not load daily transaction total")
		return
	}
	if dailySplitTotal > dailyLimit-income {
		fail(w, 429, "split exceeds the KYC daily limit")
		return
	}

	ruleRows, err := tx.Query(r.Context(), `
		SELECT id,destination_wallet_id,beneficiary_id,kind,value
		FROM rules
		WHERE user_id=$1 AND active=true
		ORDER BY CASE WHEN kind='fixed' THEN 0 ELSE 1 END, position, created_at, id`, userID(r))
	if err != nil {
		fail(w, 500, "could not load split rules")
		return
	}
	type splitRule struct {
		id                  string
		destinationWalletID *string
		beneficiaryID       *string
		kind                string
		value               int64
	}
	var planRules []split.Rule
	var rules []splitRule
	rulesByID := make(map[string]splitRule)
	for ruleRows.Next() {
		var rule splitRule
		if err = ruleRows.Scan(&rule.id, &rule.destinationWalletID, &rule.beneficiaryID, &rule.kind, &rule.value); err != nil {
			ruleRows.Close()
			fail(w, 500, "could not load split rules")
			return
		}
		rulesByID[rule.id] = rule
		rules = append(rules, rule)
		planRules = append(planRules, split.Rule{ID: rule.id, Kind: rule.kind, Value: rule.value})
	}
	if err = ruleRows.Err(); err != nil {
		ruleRows.Close()
		fail(w, 500, "could not load split rules")
		return
	}
	ruleRows.Close()

	allocations, remainder, err := split.Plan(income, planRules)
	if err != nil {
		fail(w, 422, err.Error())
		return
	}

	type savingsWallet struct {
		balance int64
		created time.Time
	}
	savings := make(map[string]savingsWallet)
	savingsRows, err := tx.Query(r.Context(), `
		SELECT id,balance_kobo,created_at
		FROM wallets
		WHERE user_id=$1 AND kind='savings'
		ORDER BY created_at,id
		FOR UPDATE`, userID(r))
	if err != nil {
		fail(w, 500, "could not lock savings wallets")
		return
	}
	var defaultSavingsID string
	for savingsRows.Next() {
		var id string
		var wallet savingsWallet
		if err = savingsRows.Scan(&id, &wallet.balance, &wallet.created); err != nil {
			savingsRows.Close()
			fail(w, 500, "could not lock savings wallets")
			return
		}
		if defaultSavingsID == "" {
			defaultSavingsID = id
		}
		savings[id] = wallet
	}
	if err = savingsRows.Err(); err != nil {
		savingsRows.Close()
		fail(w, 500, "could not lock savings wallets")
		return
	}
	savingsRows.Close()
	if defaultSavingsID == "" {
		defaultSavingsID = newID()
		_, err = tx.Exec(r.Context(), `
			INSERT INTO wallets(id,user_id,name,kind,currency)
			VALUES($1,$2,'Savings','savings','NGN')`, defaultSavingsID, userID(r))
		if err != nil {
			fail(w, 500, "could not create savings wallet")
			return
		}
		savings[defaultSavingsID] = savingsWallet{}
	}

	for _, rule := range rules {
		if rule.destinationWalletID == nil {
			continue
		}
		if _, ok := savings[*rule.destinationWalletID]; !ok {
			fail(w, 422, "rule destination must be a savings wallet owned by the user")
			return
		}
	}

	splitID := newID()
	cycleKey := "manual:" + splitID
	if automaticCycle, ok := r.Context().Value(splitCycleContextKey{}).(string); ok && automaticCycle != "" {
		cycleKey = automaticCycle
	}
	_, err = tx.Exec(r.Context(), `
		INSERT INTO splits(id,user_id,wallet_id,cycle_key,status,income_kobo)
		VALUES($1,$2,$3,$4,'pending',$5)`, splitID, userID(r), collectionID, cycleKey, income)
	if err != nil {
		fail(w, 500, "could not create split record")
		return
	}
	transferCount := 0
	creditedSavings := make(map[string]int64)
	responseAllocations := make([]map[string]any, 0, len(allocations)+1)
	for _, allocation := range allocations {
		rule := rulesByID[allocation.RuleID]
		reference := fmt.Sprintf("split:%s:%s", splitID, rule.id)
		allocationResponse := map[string]any{"rule_id": rule.id, "amount_kobo": allocation.Amount}
		var transferID any
		if rule.beneficiaryID != nil {
			newTransferID := newID()
			transferID = newTransferID
			transferKey := newID()
			_, err = tx.Exec(r.Context(), `
				INSERT INTO transfers(id,user_id,split_id,rule_id,amount_kobo,status,idempotency_key)
				VALUES($1,$2,$3,$4,$5,'pending',$6)`,
				newTransferID, userID(r), splitID, rule.id, allocation.Amount, transferKey)
			if err != nil {
				fail(w, 500, "could not create pending transfer")
				return
			}
			allocationResponse["transfer_id"] = newTransferID
			transferCount++
		} else {
			destinationID := *rule.destinationWalletID
			creditedSavings[destinationID] += allocation.Amount
			allocationResponse["destination_wallet_id"] = destinationID
		}
		if err = insertLedgerEntry(r.Context(), tx, userID(r), collectionID, splitID, transferID, allocation.Amount, "debit", "Split allocation", reference); err != nil {
			fail(w, 500, "could not record split debit")
			return
		}
		if rule.destinationWalletID != nil {
			if err = insertLedgerEntry(r.Context(), tx, userID(r), *rule.destinationWalletID, splitID, nil, allocation.Amount, "credit", "Savings allocation", reference); err != nil {
				fail(w, 500, "could not record savings credit")
				return
			}
		}
		responseAllocations = append(responseAllocations, allocationResponse)
	}

	if remainder > 0 {
		reference := fmt.Sprintf("split:%s:remainder", splitID)
		creditedSavings[defaultSavingsID] += remainder
		if err = insertLedgerEntry(r.Context(), tx, userID(r), collectionID, splitID, nil, remainder, "debit", "Split remainder", reference); err != nil {
			fail(w, 500, "could not record remainder debit")
			return
		}
		if err = insertLedgerEntry(r.Context(), tx, userID(r), defaultSavingsID, splitID, nil, remainder, "credit", "Savings remainder", reference); err != nil {
			fail(w, 500, "could not record remainder credit")
			return
		}
		responseAllocations = append(responseAllocations, map[string]any{
			"rule_id":               "remainder",
			"amount_kobo":           remainder,
			"destination_wallet_id": defaultSavingsID,
		})
	}

	status := "completed"
	if transferCount > 0 {
		status = "pending"
	}
	_, err = tx.Exec(r.Context(), `UPDATE splits SET status=$1 WHERE id=$2`, status, splitID)
	if err != nil {
		fail(w, 500, "could not update split status")
		return
	}
	if status == "completed" {
		if _, err = tx.Exec(r.Context(), `INSERT INTO notifications(id,user_id,type,payload) VALUES($1,$2,'split.completed',jsonb_build_object('split_id',$3,'cycle_key',$4,'amount_kobo',$5))`, newID(), userID(r), splitID, cycleKey, income); err != nil {
			fail(w, 500, "could not create split notification")
			return
		}
	}
	if _, err = tx.Exec(r.Context(), `UPDATE wallets SET balance_kobo=balance_kobo-$1 WHERE id=$2`, income, collectionID); err != nil {
		fail(w, 500, "could not debit collection wallet")
		return
	}
	for walletID, credit := range creditedSavings {
		if _, err = tx.Exec(r.Context(), `UPDATE wallets SET balance_kobo=balance_kobo+$1 WHERE id=$2 AND user_id=$3`, credit, walletID, userID(r)); err != nil {
			fail(w, 500, "could not credit savings wallet")
			return
		}
	}

	response := map[string]any{
		"split_id":       splitID,
		"cycle_key":      cycleKey,
		"status":         status,
		"income_kobo":    income,
		"remainder_kobo": remainder,
		"allocations":    responseAllocations,
	}
	responseJSON, err := json.Marshal(response)
	if err != nil {
		fail(w, 500, "could not encode split response")
		return
	}
	if _, err = tx.Exec(r.Context(), `
		UPDATE idempotency_keys SET response=$1::jsonb
		WHERE user_id=$2 AND key=$3`, string(responseJSON), userID(r), idempotencyKey); err != nil {
		fail(w, 500, "could not save idempotent response")
		return
	}
	if err = tx.Commit(r.Context()); err != nil {
		fail(w, 500, "could not commit split")
		return
	}
	writeJSONBytes(w, 200, responseJSON)
}

func insertLedgerEntry(ctx context.Context, tx pgx.Tx, userID, walletID, splitID string, transferID any, amount int64, direction, description, reference string) error {
	_, err := tx.Exec(ctx, `
		INSERT INTO ledger(id,user_id,wallet_id,split_id,transfer_id,amount_kobo,direction,description,reference)
		VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
		newID(), userID, walletID, splitID, transferID, amount, direction, description, reference)
	return err
}

func (a *API) Transactions(w http.ResponseWriter, r *http.Request) {
	rows, err := a.db.Query(r.Context(), `SELECT id,wallet_id,amount_kobo,direction,description,reference,created_at FROM ledger WHERE user_id=$1 ORDER BY created_at DESC LIMIT 200`, userID(r))
	if err != nil {
		fail(w, 500, "database error")
		return
	}
	defer rows.Close()
	out := []map[string]any{}
	for rows.Next() {
		var id, wid, dir, desc, ref string
		var amount int64
		var at time.Time
		if rows.Scan(&id, &wid, &amount, &dir, &desc, &ref, &at) != nil {
			fail(w, 500, "database error")
			return
		}
		out = append(out, map[string]any{"id": id, "wallet_id": wid, "amount_kobo": amount, "direction": dir, "description": desc, "reference": ref, "created_at": at})
	}
	writeJSON(w, 200, out)
}

func (a *API) GetTransaction(w http.ResponseWriter, r *http.Request) {
	var id, walletID, direction, description, reference string
	var amount int64
	var createdAt time.Time
	err := a.db.QueryRow(r.Context(), `SELECT id,wallet_id,amount_kobo,direction,description,reference,created_at FROM ledger WHERE id=$1 AND user_id=$2`, chi.URLParam(r, "transactionID"), userID(r)).Scan(&id, &walletID, &amount, &direction, &description, &reference, &createdAt)
	if err == pgx.ErrNoRows {
		fail(w, 404, "transaction not found")
		return
	}
	if err != nil {
		fail(w, 500, "database error")
		return
	}
	writeJSON(w, 200, map[string]any{"id": id, "wallet_id": walletID, "amount_kobo": amount, "direction": direction, "description": description, "reference": reference, "created_at": createdAt})
}

func (a *API) TransactionStatement(w http.ResponseWriter, r *http.Request) {
	to := time.Now().UTC()
	from := to.AddDate(0, -3, 0)
	var err error
	if value := r.URL.Query().Get("to"); value != "" {
		to, err = time.Parse(time.RFC3339, value)
		if err != nil {
			fail(w, 400, "to must be RFC3339")
			return
		}
	}
	if value := r.URL.Query().Get("from"); value != "" {
		from, err = time.Parse(time.RFC3339, value)
		if err != nil {
			fail(w, 400, "from must be RFC3339")
			return
		}
	}
	if !from.Before(to) || to.Sub(from) > 366*24*time.Hour {
		fail(w, 422, "statement period must be positive and no longer than 366 days")
		return
	}
	var rowCount int
	if err = a.db.QueryRow(r.Context(), `SELECT count(*) FROM ledger WHERE user_id=$1 AND created_at >= $2 AND created_at < $3`, userID(r), from, to).Scan(&rowCount); err != nil {
		fail(w, 500, "database error")
		return
	}
	if rowCount > 10000 {
		fail(w, 413, "statement contains more than 10000 rows; request a shorter period")
		return
	}
	rows, err := a.db.Query(r.Context(), `SELECT id,created_at,wallet_id,amount_kobo,direction,description,reference FROM ledger WHERE user_id=$1 AND created_at >= $2 AND created_at < $3 ORDER BY created_at`, userID(r), from, to)
	if err != nil {
		fail(w, 500, "database error")
		return
	}
	defer rows.Close()
	data := make([][]string, 0, rowCount+1)
	data = append(data, []string{"transaction_id", "created_at", "wallet_id", "amount_kobo", "direction", "description", "reference"})
	for rows.Next() {
		var id, walletID, direction, description, reference string
		var amount int64
		var createdAt time.Time
		if err = rows.Scan(&id, &createdAt, &walletID, &amount, &direction, &description, &reference); err != nil {
			fail(w, 500, "database error")
			return
		}
		if len(data) > 10000 {
			fail(w, 413, "statement contains more than 10000 rows; request a shorter period")
			return
		}
		data = append(data, []string{id, createdAt.UTC().Format(time.RFC3339), walletID, strconv.FormatInt(amount, 10), direction, description, reference})
	}
	if err = rows.Err(); err != nil {
		fail(w, 500, "database error")
		return
	}
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="paysplit-statement.csv"`)
	w.WriteHeader(http.StatusOK)
	writer := csv.NewWriter(w)
	_ = writer.WriteAll(data)
	writer.Flush()
}
func (a *API) KYCStatus(w http.ResponseWriter, r *http.Request) {
	var state string
	err := a.db.QueryRow(r.Context(), `SELECT status FROM kyc WHERE user_id=$1`, userID(r)).Scan(&state)
	if errors.Is(err, pgx.ErrNoRows) {
		fail(w, 404, "KYC record not found")
		return
	}
	if err != nil {
		fail(w, 500, "database error")
		return
	}
	writeJSON(w, 200, map[string]string{"status": state})
}

func (a *API) ListNotifications(w http.ResponseWriter, r *http.Request) {
	rows, err := a.db.Query(r.Context(), `SELECT id,type,payload,created_at,read_at FROM notifications WHERE user_id=$1 ORDER BY created_at DESC LIMIT 100`, userID(r))
	if err != nil {
		fail(w, 500, "database error")
		return
	}
	defer rows.Close()
	type notification struct {
		ID        string          `json:"id"`
		Type      string          `json:"type"`
		Payload   json.RawMessage `json:"payload"`
		CreatedAt time.Time       `json:"created_at"`
		ReadAt    *time.Time      `json:"read_at"`
	}
	out := []notification{}
	for rows.Next() {
		var item notification
		if err = rows.Scan(&item.ID, &item.Type, &item.Payload, &item.CreatedAt, &item.ReadAt); err != nil {
			fail(w, 500, "database error")
			return
		}
		out = append(out, item)
	}
	writeJSON(w, 200, out)
}

func (a *API) MarkNotificationRead(w http.ResponseWriter, r *http.Request) {
	tag, err := a.db.Exec(r.Context(), `UPDATE notifications SET read_at=COALESCE(read_at,now()) WHERE id=$1 AND user_id=$2`, chi.URLParam(r, "notificationID"), userID(r))
	if err != nil {
		fail(w, 500, "database error")
		return
	}
	if tag.RowsAffected() == 0 {
		fail(w, 404, "notification not found")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *API) PasswordResetRequest(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Email string `json:"email" validate:"required,email"`
	}
	if !decode(w, r, &in) || !a.valid(w, in) {
		return
	}
	clientKey := "reset:" + clientAddress(r)
	if a.resetByClient.Exceeded(clientKey) {
		fail(w, 429, "too many password reset requests; try again later")
		return
	}
	a.resetByClient.Record(clientKey)
	if os.Getenv("SMTP_HOST") == "" || os.Getenv("SMTP_USERNAME") == "" || os.Getenv("SMTP_PASSWORD") == "" || os.Getenv("SMTP_FROM") == "" || os.Getenv("PUBLIC_API_URL") == "" {
		fail(w, 503, "password reset email is unavailable")
		return
	}
	var uid string
	err := a.db.QueryRow(r.Context(), `SELECT id FROM users WHERE email=$1`, strings.ToLower(in.Email)).Scan(&uid)
	if err != nil {
		writeJSON(w, 200, map[string]string{"message": "If the account exists, reset instructions will be sent."})
		return
	}
	token := randomToken(32)
	sum := sha256.Sum256([]byte(token))
	expires := time.Now().Add(30 * time.Minute)
	_, err = a.db.Exec(r.Context(), `INSERT INTO reset_tokens(token_hash,user_id,expires_at) VALUES($1,$2,$3) ON CONFLICT(token_hash) DO NOTHING`, hex.EncodeToString(sum[:]), uid, expires)
	if err != nil {
		fail(w, 500, "could not create reset token")
		return
	}
	if err = sendResetEmail(in.Email, os.Getenv("PUBLIC_API_URL"), token); err != nil {
		log.Printf("password reset email delivery failed: %v", err)
		_, _ = a.db.Exec(r.Context(), `DELETE FROM reset_tokens WHERE token_hash=$1`, hex.EncodeToString(sum[:]))
		fail(w, 503, "password reset email is unavailable")
		return
	}
	writeJSON(w, 200, map[string]string{"message": "If the account exists, reset instructions will be sent."})
}
func (a *API) PasswordResetConfirm(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Token    string `json:"token" validate:"required,min=32,max=256"`
		Password string `json:"new_password" validate:"required,min=12,max=128"`
	}
	if !decode(w, r, &in) || !a.valid(w, in) {
		return
	}
	sum := sha256.Sum256([]byte(in.Token))
	tx, err := a.db.Begin(r.Context())
	if err != nil {
		fail(w, 500, "database error")
		return
	}
	defer tx.Rollback(r.Context())
	var uid string
	err = tx.QueryRow(r.Context(), `SELECT user_id FROM reset_tokens WHERE token_hash=$1 AND expires_at>now() AND used_at IS NULL FOR UPDATE`, hex.EncodeToString(sum[:])).Scan(&uid)
	if err != nil {
		fail(w, 400, "invalid or expired reset token")
		return
	}
	salt := make([]byte, 16)
	if _, err = rand.Read(salt); err != nil {
		fail(w, 500, "internal error")
		return
	}
	hash := argon2.IDKey([]byte(in.Password), salt, 2, 64*1024, 2, 32)
	_, err = tx.Exec(r.Context(), `UPDATE users SET password_hash=$1,password_salt=$2 WHERE id=$3`, hash, salt, uid)
	if err != nil {
		fail(w, 500, "database error")
		return
	}
	_, err = tx.Exec(r.Context(), `UPDATE reset_tokens SET used_at=now() WHERE token_hash=$1`, hex.EncodeToString(sum[:]))
	if err != nil {
		fail(w, 500, "database error")
		return
	}
	_, err = tx.Exec(r.Context(), `DELETE FROM sessions WHERE user_id=$1`, uid)
	if err != nil {
		fail(w, 500, "database error")
		return
	}
	if err = tx.Commit(r.Context()); err != nil {
		fail(w, 500, "database error")
		return
	}
	w.WriteHeader(204)
}

func (a *API) valid(w http.ResponseWriter, v any) bool {
	if err := a.validate.Struct(v); err != nil {
		fail(w, 422, "invalid request")
		return false
	}
	return true
}
func decode(w http.ResponseWriter, r *http.Request, dst any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		fail(w, 400, "invalid JSON body")
		return false
	}
	var extra any
	if dec.Decode(&extra) != io.EOF {
		fail(w, 400, "request must contain one JSON object")
		return false
	}
	return true
}
func fail(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}
func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}
func writeJSONBytes(w http.ResponseWriter, code int, data []byte) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_, _ = w.Write(data)
}
func userID(r *http.Request) string { v, _ := r.Context().Value(userKey).(string); return v }
func newID() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	h := hex.EncodeToString(b)
	return fmt.Sprintf("%s-%s-%s-%s-%s", h[:8], h[8:12], h[12:16], h[16:20], h[20:])
}
func intEnv(k string, fallback int) int {
	n, e := strconv.Atoi(os.Getenv(k))
	if e != nil || n < 1 {
		return fallback
	}
	return n
}
func equal(a, b []byte) bool { return subtle.ConstantTimeCompare(a, b) == 1 }

// isUniqueViolation reports whether err is a PostgreSQL unique constraint
// failure, so callers can distinguish "already exists" from a real fault.
func isUniqueViolation(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23505"
}
func randomToken(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}
func sendResetEmail(to, baseURL, token string) error {
	if baseURL == "" {
		return errors.New("PUBLIC_API_URL is missing")
	}
	link := strings.TrimRight(baseURL, "/") + "/reset-password#token=" + token
	body := "Use this one-time link within 30 minutes to reset your password:\r\n" + link + "\r\n"
	return sendSMTPMail(to, "PaySplit password reset", body)
}

func sendSMTPMail(to, subject, body string) error {
	host := os.Getenv("SMTP_HOST")
	user := os.Getenv("SMTP_USERNAME")
	pass := os.Getenv("SMTP_PASSWORD")
	from := os.Getenv("SMTP_FROM")
	if host == "" || user == "" || pass == "" || from == "" || to == "" {
		return errors.New("SMTP settings missing")
	}
	addr := host + ":" + envDefault(os.Getenv("SMTP_PORT"), "465")
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", addr, &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12})
	if err != nil {
		return fmt.Errorf("connect to SMTP server: %w", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(12 * time.Second))
	c, err := smtp.NewClient(conn, host)
	if err != nil {
		return fmt.Errorf("start SMTP session: %w", err)
	}
	defer c.Close()
	if err = c.Auth(smtp.PlainAuth("", user, pass, host)); err != nil {
		return fmt.Errorf("SMTP authentication: %w", err)
	}
	if err = c.Mail(from); err != nil {
		return fmt.Errorf("SMTP sender rejected: %w", err)
	}
	if err = c.Rcpt(to); err != nil {
		return fmt.Errorf("SMTP recipient rejected: %w", err)
	}
	w, err := c.Data()
	if err != nil {
		return fmt.Errorf("start SMTP message: %w", err)
	}
	_, err = fmt.Fprintf(w, "To: %s\r\nFrom: %s\r\nSubject: %s\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\n%s", to, from, subject, body)
	if err != nil {
		_ = w.Close()
		return fmt.Errorf("write SMTP message: %w", err)
	}
	if err = w.Close(); err != nil {
		return fmt.Errorf("send SMTP message: %w", err)
	}
	if err = c.Quit(); err != nil {
		return fmt.Errorf("close SMTP session: %w", err)
	}
	return nil
}
func envDefault(value, fallback string) string {
	if value != "" {
		return value
	}
	return fallback
}
