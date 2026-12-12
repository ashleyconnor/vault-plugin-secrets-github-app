.PHONY: build lambda dist test integration vet fmt dev-up dev-as-repo dev-down
# Release builds set VERSION (e.g. make build VERSION=v0.1.0) so the plugin
# reports it to Vault; register with the same -version.
VERSION ?=
LDFLAGS := -X github.com/ashleyconnor/vault-plugin-secrets-github-app/internal/version.Version=$(VERSION)
build:
	CGO_ENABLED=0 go build -ldflags "$(LDFLAGS)" -o bin/vault-plugin-secrets-github-app ./cmd/vault-plugin-secrets-github-app
	go build -o bin/github-app-webhook-relay ./cmd/github-app-webhook-relay
# Lambda relay for examples/terraform/aws-lambda: bin/lambda/bootstrap for the
# provided.al2023 runtime. LAMBDA_ARCH=amd64 for x86_64 functions.
LAMBDA_ARCH ?= arm64
lambda:
	mkdir -p bin/lambda
	CGO_ENABLED=0 GOOS=linux GOARCH=$(LAMBDA_ARCH) go build -tags lambda.norpc -trimpath -ldflags "$(LDFLAGS)" \
		-o bin/lambda/bootstrap ./cmd/github-app-webhook-relay-lambda
# Release binaries for every platform in PLATFORMS, plus SHA256SUMS, in dist/.
# Used by .github/workflows/release.yml. Plugin hashes go to `vault plugin register -sha256`.
PLATFORMS ?= linux/amd64 linux/arm64 darwin/amd64 darwin/arm64
dist:
	@test -n "$(VERSION)" || { echo "VERSION is required, e.g. make dist VERSION=v0.1.0" >&2; exit 1; }
	rm -rf dist && mkdir -p dist
	for p in $(PLATFORMS); do \
		os=$${p%/*}; arch=$${p#*/}; \
		CGO_ENABLED=0 GOOS=$$os GOARCH=$$arch go build -trimpath -ldflags "$(LDFLAGS)" \
			-o dist/vault-plugin-secrets-github-app_$(VERSION)_$${os}_$${arch} ./cmd/vault-plugin-secrets-github-app || exit 1; \
		CGO_ENABLED=0 GOOS=$$os GOARCH=$$arch go build -trimpath -ldflags "$(LDFLAGS)" \
			-o dist/github-app-webhook-relay_$(VERSION)_$${os}_$${arch} ./cmd/github-app-webhook-relay || exit 1; \
	done
	cd dist && shasum -a 256 * > SHA256SUMS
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
