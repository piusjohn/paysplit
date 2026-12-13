package main

import (
	"context"
	"log"
	"net/http"
	"os"
	"os/signal"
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
	if err := runMigrations(ctx, pool); err != nil {
		log.Fatalf("database migrations failed: %v", err)
	}

	service := api.New(pool)
	r := chi.NewRouter()
	r.Use(middleware.RequestID, middleware.RealIP, middleware.Logger, middleware.Recoverer, middleware.Timeout(55*time.Second))
	r.Get("/", service.App)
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
			r.Get("/wallets", service.ListWallets)
			r.Post("/wallets", service.CreateWallet)
			r.Get("/beneficiaries", service.ListBeneficiaries)
			r.Post("/beneficiaries", service.CreateBeneficiary)
			r.Get("/rules", service.ListRules)
			r.Post("/rules", service.CreateRule)
			r.Post("/splits", service.CreateSplit)
			r.Get("/transactions", service.Transactions)
			r.Get("/kyc", service.KYCStatus)
			r.Post("/kyc/session", service.KYCSession)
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

func env(k, fallback string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return fallback
}
