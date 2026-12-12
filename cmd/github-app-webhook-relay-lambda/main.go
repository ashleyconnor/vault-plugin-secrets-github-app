// Command github-app-webhook-relay-lambda is the webhook relay for AWS Lambda.
// One binary serves both functions; RELAY_LAMBDA_MODE picks which. See
// internal/lambdarelay and examples/terraform/aws-lambda.
//
// receiver (behind a function URL):
//
//	GITHUB_WEBHOOK_SECRET_ARN  Secrets Manager secret holding the webhook secret
//	GITHUB_WEBHOOK_SECRET      or the secret itself
//	RELAY_QUEUE_URL            SQS queue to send completed runs to (required)
//
// worker (reads the queue):
//
//	VAULT_ADDR and the other standard VAULT_* variables. With the Vault
//	Lambda extension in proxy mode, VAULT_ADDR is http://127.0.0.1:8200 and
//	no token is needed.
//	GITHUB_APP_MOUNT           secrets engine mount path (default "github-app")
//
// Build for the provided.al2023 runtime as a file named bootstrap:
//
//	GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -tags lambda.norpc -o bootstrap ./cmd/github-app-webhook-relay-lambda
package main

import (
	"context"
	"log/slog"
	"net/http"
	"os"
	"time"

	"github.com/aws/aws-lambda-go/lambda"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager"
	"github.com/aws/aws-sdk-go-v2/service/sqs"
	vault "github.com/hashicorp/vault/api"

	"github.com/ashleyconnor/vault-plugin-secrets-github-app/internal/lambdarelay"
	"github.com/ashleyconnor/vault-plugin-secrets-github-app/internal/webhookrelay"
)

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	ctx := context.Background()
	switch mode := os.Getenv("RELAY_LAMBDA_MODE"); mode {
	case "receiver":
		lambda.Start(receiver(ctx, log))
	case "worker":
		lambda.Start(worker(log))
	default:
		log.Error("RELAY_LAMBDA_MODE must be receiver or worker", "got", mode)
		os.Exit(1)
	}
}

func receiver(ctx context.Context, log *slog.Logger) any {
	cfg, err := config.LoadDefaultConfig(ctx)
	if err != nil {
		fatal(log, "aws config", err)
	}
	secret := os.Getenv("GITHUB_WEBHOOK_SECRET")
	if arn := os.Getenv("GITHUB_WEBHOOK_SECRET_ARN"); arn != "" {
		out, err := secretsmanager.NewFromConfig(cfg).GetSecretValue(ctx, &secretsmanager.GetSecretValueInput{SecretId: aws.String(arn)})
		if err != nil {
			fatal(log, "read webhook secret", err)
		}
		secret = aws.ToString(out.SecretString)
	}
	if secret == "" {
		fatal(log, "GITHUB_WEBHOOK_SECRET_ARN or GITHUB_WEBHOOK_SECRET is required", nil)
	}
	queueURL := os.Getenv("RELAY_QUEUE_URL")
	if queueURL == "" {
		fatal(log, "RELAY_QUEUE_URL is required", nil)
	}

	mux := http.NewServeMux()
	mux.Handle("/webhook", &webhookrelay.Handler{
		Secret:  []byte(secret),
		Queue:   &lambdarelay.SQSQueue{Client: sqs.NewFromConfig(cfg), URL: queueURL},
		Log:     log,
		Timeout: 5 * time.Second,
	})
	return lambdarelay.Receiver(mux)
}

func worker(log *slog.Logger) any {
	client, err := vault.NewClient(vault.DefaultConfig()) // reads VAULT_ADDR, VAULT_TOKEN, TLS settings
	if err != nil {
		fatal(log, "vault client", err)
	}
	w := &lambdarelay.Worker{
		Revoker: &webhookrelay.VaultRevoker{Mount: envOr("GITHUB_APP_MOUNT", "github-app"), Client: client},
		Log:     log,
	}
	return w.Handle
}

func fatal(log *slog.Logger, msg string, err error) {
	if err != nil {
		log.Error(msg, "error", err)
	} else {
		log.Error(msg)
	}
	os.Exit(1)
}

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}
