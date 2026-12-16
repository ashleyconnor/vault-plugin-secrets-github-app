# vault-plugin-secrets-github-app

[![CI](https://github.com/ashleyconnor/vault-plugin-secrets-github-app/actions/workflows/ci.yml/badge.svg)](https://github.com/ashleyconnor/vault-plugin-secrets-github-app/actions/workflows/ci.yml)
[![License: MPL-2.0](https://img.shields.io/badge/license-MPL--2.0-blue.svg)](LICENSE)

A HashiCorp Vault secrets engine that mints short-lived, narrowly scoped **GitHub App installation tokens** and **revokes them early** when the Vault lease is revoked. Built for GitHub Actions workflows that authenticate with OIDC.

> **Status: pre-release.** The v1 features in `docs/DESIGN.md` are built and pass unit tests and integration tests in a real Vault container against a fake GitHub API. Not yet run against real GitHub beyond the revocation scripts.

## Install
Download the plugin for your Vault server's platform from the [latest release](https://github.com/ashleyconnor/vault-plugin-secrets-github-app/releases/latest), save it in Vault's `plugin_directory` as `vault-plugin-secrets-github-app`, and register it with its hash from the release's `SHA256SUMS`:
```bash
vault plugin register -sha256=<hash> -version=vX.Y.Z secret vault-plugin-secrets-github-app
vault secrets enable -path=github-app -plugin-version=vX.Y.Z vault-plugin-secrets-github-app
```
[SECURITY.md](SECURITY.md#verifying-releases) shows how to verify a download. Changes are listed in [CHANGELOG.md](CHANGELOG.md).

**New here? Start with the [tutorial](docs/TUTORIAL.md)**: create the App, install the plugin, let Actions runs log in, and get a token scoped to the run's own repo. More recipes, early revocation, tighter scoping and troubleshooting are in [docs/ADVANCED.md](docs/ADVANCED.md).

## Why
- GitHub installation tokens live a fixed hour [docs/REFERENCES.md #11, #12]. The plugin deletes each token at GitHub when its Vault lease or Vault token expires, or sooner on an explicit revoke, so a token lives only as long as the TTLs you set.
- Revocation was verified to work for the new stateless token format on REST and GraphQL, with a few seconds of lag on Git [E1, E2].
- Roles fix the repositories and permissions, so a workflow can't ask for more.

## How it works
```mermaid
sequenceDiagram
    participant Job as Actions job
    participant JWT as Vault JWT auth
    participant Plugin as github-app plugin
    participant GH as GitHub API
    participant Relay as webhook relay

    Job->>JWT: login with the job's OIDC token (auth/jwt/login)
    JWT-->>Job: Vault token, policy allows github-app/token/#lt;role#gt;
    Job->>Plugin: read github-app/token/#lt;role#gt;
    Note over Plugin: check the caller's claims against the role,<br/>and that the run isn't closed
    Plugin->>GH: POST /app/installations/{id}/access_tokens<br/>(the role's repositories and permissions)
    GH-->>Plugin: installation token
    Note over Plugin: index the token under the run_id
    Plugin-->>Job: token + Vault lease
    Job->>GH: use the token (git, gh, API)
    Job->>Plugin: revoke at job end (auth/token/revoke-self), or the lease expires
    Plugin->>GH: DELETE /installation/token
    Note over GH,Relay: backstop for jobs that die before revoking
    GH->>Relay: workflow_run completed webhook
    Note over Relay: verify X-Hub-Signature-256 (HMAC)
    Relay->>Plugin: write github-app/runs/#lt;run_id#gt;/revoke run_attempt=N
    Note over Plugin: close the run through attempt N
    Plugin->>GH: DELETE /installation/token for each indexed token
    Plugin-->>Relay: revoked: count
```

The relay runs outside Vault because a plugin never sees the raw webhook body, so it can't check the signature. Its Vault token can only call `runs/+/revoke`. [examples/terraform](examples/terraform/README.md) deploys it to AWS Lambda or ECS.

## Layout
| Path | Purpose |
|---|---|
| `cmd/vault-plugin-secrets-github-app/` | Plugin entry point |
| `cmd/github-app-webhook-relay/` | `workflow_run` webhook receiver that revokes a finished run's tokens |
| `cmd/github-app-webhook-relay-lambda/` | The same relay as two AWS Lambda functions joined by SQS |
| `internal/backend/` | The secrets engine: `path_config.go` (credentials, rotation, issuer allowlist), `path_role.go` and `role.go` (roles, caller bindings), `path_token.go` (mint, lease, revoke), `path_runs.go` (run index), `path_report.go` (role usage), `path_metrics.go` (metrics), `caller.go` (GitHub identity from the Vault entity) |
| `internal/github/` | GitHub client (JWT signing, mint, revoke, key check) behind an interface; key fingerprints; webhook signatures |
| `internal/telemetry/` | Metrics: OpenTelemetry instruments, the Prometheus text exposition and optional OTLP push |
| `internal/webhookrelay/` | The relay's HTTP handler |
| `internal/lambdarelay/` | The Lambda receiver and worker around that handler |
| `internal/fakegithub/` | Stateful fake of the GitHub API (mint, revoke, `GET /app`), used by the integration tests |
| `integration/` | Tests that run the plugin in a Vault container (build tag `integration`) |
| `examples/terraform/` | Terraform for the relay: AWS Lambda with SQS, or ECS Fargate |
| `dev/` | Local Vault in Docker against your real App |
| `scripts/revocation/` | The scripts used to verify early revocation against a real App |
| `docs/` | `TUTORIAL.md`, `ADVANCED.md`, `SUMMARY.md`, `PRIOR-ART.md`, `DESIGN.md`, `REFERENCES.md` |

## Develop
Go 1.26 or newer is needed by the Vault SDK; the Go toolchain downloads it automatically.
```bash
make test          # go test -race
make build         # bin/vault-plugin-secrets-github-app, bin/github-app-webhook-relay
make lambda        # bin/lambda/bootstrap for examples/terraform/aws-lambda
make integration   # needs Docker
```

CI runs `fmt`, `vet`, `test`, `build` and `integration` on every push and pull request, with the integration tests on Vault 1.19, 1.20 and 1.21. See [CONTRIBUTING.md](CONTRIBUTING.md) for the workflow and how releases are cut.

`make integration` cross-compiles the plugin for Linux, starts `hashicorp/vault` in dev mode with testcontainers, registers the plugin by checksum, and points it at `internal/fakegithub` running in the test process. The fake checks the App JWT the way GitHub does and records every token, so the tests can check that revoking a lease deletes the token. The Actions flow is tested through Vault's real JWT auth, which validates test-signed OIDC tokens with `jwt_validation_pubkeys`, so no OIDC issuer is needed. `VAULT_IMAGE` overrides the image (default `hashicorp/vault:1.21`), and `PLUGIN_GOARCH` overrides the plugin's architecture if it differs from your machine's.

The fake can't show what GitHub itself does. The scripts below check that against a real App.

## Local Vault against your real App
Put these in `.envrc` (gitignored) and run `direnv allow`:

| Variable | Value |
|---|---|
| `GITHUB_APP_ID` | The App ID |
| `GITHUB_APP_INSTALLATION_ID` | The installation ID |
| `GITHUB_APP_PRIVATE_KEY_BASE64` | The App's `.pem` key, base64-encoded (`base64 < app.pem`) |

```bash
make dev-up                          # Vault in Docker at http://127.0.0.1:8200 (root token: root), set up as in the tutorial
make dev-as-repo REPO=owner/name     # log in as an Actions run of that repo, mint its token, try it on the other repos
make dev-down
```

`dev-up` signs Actions-style OIDC tokens with a local key (JWT auth at `jwt-local/`), so no runner is needed. The key goes to Vault on stdin and is never printed. Optional variables and the other commands (`vault`, `token`, `check`, `logs`, `go-deps-check`) are listed at the top of `dev/vault-dev.sh`. `dev/use-cases.sh` runs the use cases in `docs/ADVANCED.md` against your real App and cleans up what it creates.

## Verify revocation against your own App
With the same three variables set:
```bash
scripts/revocation/test-revoke.sh
scripts/revocation/test-revoke-surfaces.sh
```

## Contributing and security
See [CONTRIBUTING.md](CONTRIBUTING.md), [SUPPORT.md](SUPPORT.md) and the [Code of Conduct](CODE_OF_CONDUCT.md). Please report vulnerabilities privately as described in [SECURITY.md](SECURITY.md).

## License
[Mozilla Public License 2.0](LICENSE).
