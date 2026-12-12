package api

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/smtp"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/go-playground/validator/v10"
	"github.com/golang-jwt/jwt/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"golang.org/x/crypto/argon2"
)

type API struct {
	db       *pgxpool.Pool
	validate *validator.Validate
	jwtKey   []byte
}
type contextKey string

const userKey contextKey = "user_id"

type claims struct {
	UserID string `json:"uid"`
	jwt.RegisteredClaims
}

func New(db *pgxpool.Pool) *API {
	return &API{db: db, validate: validator.New(), jwtKey: []byte(os.Getenv("JWT_SECRET"))}
}
func (a *API) Health(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, 200, map[string]string{"status": "ok"})
}
func (a *API) OpenAPI(w http.ResponseWriter, _ *http.Request) {
	data, err := os.ReadFile("openapi.yaml")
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
		fail(w, 409, "email already registered")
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
	var uid string
	var hash, salt []byte
	err := a.db.QueryRow(r.Context(), `SELECT id,password_hash,password_salt FROM users WHERE email=$1`, strings.ToLower(in.Email)).Scan(&uid, &hash, &salt)
	if err != nil || !equal(hash, argon2.IDKey([]byte(in.Password), salt, 2, 64*1024, 2, 32)) {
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
	if err != nil {
		fail(w, 500, "database error")
		return
	}
	writeJSON(w, 200, map[string]string{"id": userID(r), "email": email, "kyc_status": kyc})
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

func (a *API) CreateRule(w http.ResponseWriter, r *http.Request) {
	var in struct {
		DestinationWalletID string `json:"destination_wallet_id" validate:"omitempty,uuid4"`
		BeneficiaryID       string `json:"beneficiary_id" validate:"omitempty,uuid4"`
		Kind                string `json:"kind" validate:"required,oneof=fixed percentage"`
		Value               int64  `json:"value" validate:"gt=0"`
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
	tag, err := a.db.Exec(r.Context(), `INSERT INTO rules(id,user_id,destination_wallet_id,beneficiary_id,kind,value)
		SELECT $1,$2,$3,$4,$5,$6
		WHERE ($3::uuid IS NULL OR EXISTS(SELECT 1 FROM wallets WHERE id=$3 AND user_id=$2))
		AND ($4::uuid IS NULL OR EXISTS(SELECT 1 FROM beneficiaries WHERE id=$4 AND user_id=$2))`,
		id, userID(r), destinationID, beneficiaryID, in.Kind, in.Value)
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
	})
}

func (a *API) ListRules(w http.ResponseWriter, r *http.Request) {
	rows, err := a.db.Query(r.Context(), `SELECT id,destination_wallet_id,beneficiary_id,kind,value,active FROM rules WHERE user_id=$1 ORDER BY position,created_at`, userID(r))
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
		Active              bool    `json:"active"`
	}
	out := []rule{}
	for rows.Next() {
		var x rule
		if rows.Scan(&x.ID, &x.DestinationWalletID, &x.BeneficiaryID, &x.Kind, &x.Value, &x.Active) != nil {
			fail(w, 500, "database error")
			return
		}
		out = append(out, x)
	}
	writeJSON(w, 200, out)
}

// Split execution fails closed until the signed payment sandbox contract is configured.
func (a *API) CreateSplit(w http.ResponseWriter, r *http.Request) {
	var in struct {
		WalletID string `json:"wallet_id" validate:"required,uuid4"`
		Cycle    string `json:"cycle_key" validate:"required,max=100"`
		Income   int64  `json:"income_kobo" validate:"gt=0"`
	}
	if !decode(w, r, &in) || !a.valid(w, in) {
		return
	}
	if r.Header.Get("Idempotency-Key") == "" {
		fail(w, 400, "Idempotency-Key required")
		return
	}
	fail(w, 503, "payment sandbox is not configured; split execution is disabled")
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
func (a *API) KYCStatus(w http.ResponseWriter, r *http.Request) {
	var state string
	err := a.db.QueryRow(r.Context(), `SELECT status FROM kyc WHERE user_id=$1`, userID(r)).Scan(&state)
	if err != nil {
		fail(w, 500, "database error")
		return
	}
	writeJSON(w, 200, map[string]string{"status": state})
}
func (a *API) KYCSession(w http.ResponseWriter, r *http.Request) {
	fail(w, 503, "Dojah sandbox is not configured")
}

func (a *API) PasswordResetRequest(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Email string `json:"email" validate:"required,email"`
	}
	if !decode(w, r, &in) || !a.valid(w, in) {
		return
	}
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
func randomToken(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}
func sendResetEmail(to, baseURL, token string) error {
	host := os.Getenv("SMTP_HOST")
	user := os.Getenv("SMTP_USERNAME")
	pass := os.Getenv("SMTP_PASSWORD")
	from := os.Getenv("SMTP_FROM")
	if host == "" || user == "" || pass == "" || from == "" || baseURL == "" {
		return errors.New("SMTP settings missing")
	}
	addr := host + ":" + envDefault(os.Getenv("SMTP_PORT"), "465")
	conn, err := tls.Dial("tcp", addr, &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12})
	if err != nil {
		return err
	}
	defer conn.Close()
	c, err := smtp.NewClient(conn, host)
	if err != nil {
		return err
	}
	defer c.Close()
	if err = c.Auth(smtp.PlainAuth("", user, pass, host)); err != nil {
		return err
	}
	if err = c.Mail(from); err != nil {
		return err
	}
	if err = c.Rcpt(to); err != nil {
		return err
	}
	w, err := c.Data()
	if err != nil {
		return err
	}
	link := strings.TrimRight(baseURL, "/") + "/reset-password?token=" + token
	_, err = fmt.Fprintf(w, "To: %s\r\nFrom: %s\r\nSubject: PaySplit password reset\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\nUse this one-time link within 30 minutes to reset your password:\r\n%s\r\n", to, from, link)
	if err != nil {
		_ = w.Close()
		return err
	}
	if err = w.Close(); err != nil {
		return err
	}
	return c.Quit()
}
func envDefault(value, fallback string) string {
	if value != "" {
		return value
	}
	return fallback
}
