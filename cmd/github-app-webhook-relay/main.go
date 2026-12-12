// Command github-app-webhook-relay receives GitHub's workflow_run webhook and
// revokes every token the github-app secrets engine issued to a run once the run
// completes. See internal/webhookrelay for why this runs outside Vault.
//
// Configuration is by environment:
//
//	GITHUB_WEBHOOK_SECRET  the App's webhook secret (required)
//	VAULT_ADDR, VAULT_TOKEN and the other standard VAULT_* variables
//	GITHUB_APP_MOUNT            secrets engine mount path (default "github-app")
//	LISTEN_ADDR            listen address (default ":8080")
//
// The Vault token needs only: path "<mount>/runs/+/revoke" { capabilities = ["update"] }.
// Run it behind TLS (a load balancer or reverse proxy) and keep the token
// fresh with Vault Agent or a periodic token.
package main

import (
	"log/slog"
	"net/http"
	"os"
	"time"

	vault "github.com/hashicorp/vault/api"

	"github.com/ashleyconnor/vault-plugin-secrets-github-app/internal/webhookrelay"
)

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	secret := os.Getenv("GITHUB_WEBHOOK_SECRET")
	if secret == "" {
		log.Error("GITHUB_WEBHOOK_SECRET is required")
		os.Exit(1)
	}
	client, err := vault.NewClient(vault.DefaultConfig()) // reads VAULT_ADDR, VAULT_TOKEN, TLS settings
	if err != nil {
		log.Error("vault client", "error", err)
		os.Exit(1)
	}
	mount := envOr("GITHUB_APP_MOUNT", "github-app")
	addr := envOr("LISTEN_ADDR", ":8080")

	mux := http.NewServeMux()
	mux.Handle("/webhook", &webhookrelay.Handler{
		Secret:  []byte(secret),
		Revoker: &webhookrelay.VaultRevoker{Mount: mount, Client: client},
		Log:     log,
		Timeout: 8 * time.Second,
	})
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })

	srv := &http.Server{
		Addr:              addr,
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    64 << 10,
	}
	log.Info("listening (plain HTTP: terminate TLS in front of the relay)", "addr", addr, "mount", mount)
	if err := srv.ListenAndServe(); err != nil {
		log.Error("server stopped", "error", err)
		os.Exit(1)
	}
}

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}
