package main

import (
	"context"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/piusjohn/paysplit/internal/api"
	"github.com/piusjohn/paysplit/migrations"
	"github.com/pressly/goose/v3"
)

func main() {
	ctx := context.Background()
	dsn := os.Getenv("DATABASE_URL")
	if dsn == "" {
		log.Fatal("DATABASE_URL is required")
	}
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		log.Fatal(err)
	}
	defer pool.Close()
	if err := pool.Ping(ctx); err != nil {
		log.Fatal(err)
	}
	if !migrationsEnabled() {
		log.Print("database migrations skipped: SKIP_MIGRATIONS is set or this is a preview deployment")
	} else if err := runMigrations(ctx, pool); err != nil {
		log.Fatalf("database migrations failed: %v", err)
	}

	service := api.New(pool)
	r := chi.NewRouter()
	r.Use(middleware.RequestID, middleware.RealIP, middleware.RequestLogger(pathOnlyLogFormatter{}), middleware.Recoverer, middleware.Timeout(55*time.Second), cors)
	r.Get("/", service.App)
	r.Get("/reset-password", service.PasswordResetPage)
	r.Get("/health", service.Health)
	r.Get("/openapi.yaml", service.OpenAPI)
	r.Route("/v1", func(r chi.Router) {
		r.Post("/auth/register", service.Register)
		r.Post("/auth/login", service.Login)
		r.Post("/auth/password/reset/request", service.PasswordResetRequest)
		r.Post("/auth/password/reset/confirm", service.PasswordResetConfirm)
		r.Group(func(r chi.Router) {
			r.Use(service.Authenticate)
			r.Post("/auth/logout", service.Logout)
			r.Get("/me", service.Me)
			r.Delete("/me", service.DeleteMe)
			r.Get("/wallets", service.ListWallets)
			r.Post("/wallets", service.CreateWallet)
			r.Get("/wallets/{walletID}", service.GetWallet)
			r.Patch("/wallets/{walletID}", service.UpdateWallet)
			r.Delete("/wallets/{walletID}", service.DeleteWallet)
			r.Get("/beneficiaries", service.ListBeneficiaries)
			r.Post("/beneficiaries", service.CreateBeneficiary)
			r.Get("/beneficiaries/{beneficiaryID}", service.GetBeneficiary)
			r.Patch("/beneficiaries/{beneficiaryID}", service.UpdateBeneficiary)
			r.Delete("/beneficiaries/{beneficiaryID}", service.DeleteBeneficiary)
			r.Get("/rules", service.ListRules)
			r.Post("/rules", service.CreateRule)
			r.Get("/rules/{ruleID}", service.GetRule)
			r.Put("/rules/{ruleID}", service.UpdateRule)
			r.Delete("/rules/{ruleID}", service.DeleteRule)
			r.Get("/notifications", service.ListNotifications)
			r.Post("/notifications/{notificationID}/read", service.MarkNotificationRead)
			r.Post("/splits", service.CreateSplit)
			r.Get("/transactions", service.Transactions)
			r.Get("/transactions.csv", service.TransactionStatement)
			r.Get("/transactions/{transactionID}", service.GetTransaction)
			r.Get("/kyc", service.KYCStatus)
			r.Post("/kyc/session", service.KYCSession)
			r.Get("/collection-account", service.GetCollectionAccount)
			r.Post("/collection-account", service.CreateCollectionAccount)
		})
	})
	r.Post("/webhooks/hepaid", service.HePaidWebhook)
	r.Post("/webhooks/dojah", service.DojahWebhook)
	r.Post("/internal/transfers/process", service.ProcessTransfers)
	addr := os.Getenv("HTTP_ADDR")
	if addr == "" {
		port := env("PORT", "8080")
		addr = "0.0.0.0:" + port
	}
	server := &http.Server{Addr: addr, Handler: r, ReadHeaderTimeout: 5 * time.Second}
	go func() {
		log.Printf("PaySplit API listening on %s", server.Addr)
		if err := server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatal(err)
		}
	}()
	stop, cancel := signal.NotifyContext(ctx, os.Interrupt)
	defer cancel()
	<-stop.Done()
	shutdown, done := context.WithTimeout(context.Background(), 10*time.Second)
	defer done()
	if err := server.Shutdown(shutdown); err != nil {
		log.Printf("shutdown: %v", err)
	}
}

func runMigrations(ctx context.Context, pool *pgxpool.Pool) error {
	if err := goose.SetDialect("postgres"); err != nil {
		return err
	}
	goose.SetBaseFS(migrations.FS)
	db := stdlib.OpenDBFromPool(pool)
	defer db.Close()
	return goose.UpContext(ctx, db, ".")
}

// migrationsEnabled stops preview deployments from migrating a database they
// share with production. Set SKIP_MIGRATIONS=1 to skip explicitly, or =0 to run
// migrations in a preview anyway.
func migrationsEnabled() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("SKIP_MIGRATIONS"))) {
	case "1", "true", "yes", "on":
		return false
	case "0", "false", "no", "off":
		return true
	}
	return !strings.EqualFold(os.Getenv("VERCEL_ENV"), "preview")
}

func env(k, fallback string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return fallback
}

func cors(next http.Handler) http.Handler {
	allowed := make(map[string]struct{})
	for _, origin := range strings.Split(os.Getenv("CORS_ALLOWED_ORIGINS"), ",") {
		if origin = strings.TrimSpace(origin); origin != "" {
			allowed[origin] = struct{}{}
		}
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := r.Header.Get("Origin")
		if origin != "" {
			if _, ok := allowed[origin]; ok {
				w.Header().Set("Access-Control-Allow-Origin", origin)
				w.Header().Add("Vary", "Origin")
				w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS")
				w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type, Idempotency-Key")
				w.Header().Set("Access-Control-Max-Age", "600")
			}
		}
		if r.Method == http.MethodOptions && origin != "" {
			if _, ok := allowed[origin]; !ok {
				http.Error(w, "origin not allowed", http.StatusForbidden)
				return
			}
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}

type pathOnlyLogFormatter struct{}

func (pathOnlyLogFormatter) NewLogEntry(r *http.Request) middleware.LogEntry {
	clean := r.Clone(r.Context())
	clean.RequestURI = r.URL.EscapedPath()
	return (&middleware.DefaultLogFormatter{Logger: log.Default(), NoColor: true}).NewLogEntry(clean)
}
