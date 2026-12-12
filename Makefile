.PHONY: build test integration vet fmt dev-up dev-as-repo dev-down
# Release builds set VERSION (e.g. make build VERSION=v0.1.0) so the plugin
# reports it to Vault; register with the same -version.
VERSION ?=
LDFLAGS := -X github.com/ashleyconnor/vault-plugin-secrets-github-app/internal/version.Version=$(VERSION)
build:
	CGO_ENABLED=0 go build -ldflags "$(LDFLAGS)" -o bin/vault-plugin-secrets-github-app ./cmd/vault-plugin-secrets-github-app
	go build -o bin/github-app-webhook-relay ./cmd/github-app-webhook-relay
test:
	go test -race -count=1 ./...
# Runs the plugin in a real Vault container against a fake GitHub API. Needs Docker.
integration:
	go test -tags integration -count=1 -v -timeout 10m ./integration/...
vet:
	go vet ./...
	go vet -tags integration ./...
fmt:
	gofmt -l -w .
# Local Vault in Docker with the plugin and your real App. Needs GITHUB_APP_ID,
# GITHUB_APP_INSTALLATION_ID and GITHUB_APP_PRIVATE_KEY_BASE64. More commands: dev/vault-dev.sh.
dev-up:
	dev/vault-dev.sh up
# make dev-as-repo REPO=owner/name
dev-as-repo:
	dev/vault-dev.sh as-repo $(REPO)
dev-down:
	dev/vault-dev.sh down
