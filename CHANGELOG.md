# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html). Before 1.0.0, a minor
version may contain breaking changes.

The release workflow publishes the section whose heading matches the pushed tag,
so every release needs a `## [x.y.z] - YYYY-MM-DD` section here first.

## [Unreleased]

## [0.0.2] - 2026-12-16

### Added
- Several App private keys for zero-downtime rotation: `config/keys` adds, lists, promotes and removes keys by `key_id`. The primary signs App JWTs; if GitHub answers 401, the other keys are tried in order.
- `github-app-webhook-relay-lambda`: the webhook relay for AWS Lambda, as a receiver function that queues completed runs on SQS and a worker function that revokes them (`make lambda`).
- Terraform examples for the webhook relay in `examples/terraform`: AWS Lambda with SQS, and ECS Fargate. Each sets up the GitHub webhook and a Vault AWS auth role with a revoke-only policy.
- `installation_lookup=true` on a role finds the installation when a token is asked for, by the account's numeric ID (`installation_owner_id`, or the caller's owner for `caller_repository` roles), instead of pinning `installation_id`. It follows a reinstall.
- Metrics, recorded with OpenTelemetry: tokens issued, denied (by reason) and revoked; GitHub API latency and errors by endpoint and status; GitHub rate limit remaining per App and installation; JWT signing failures; installation lookups. Scrape them in the Prometheus text format at `<mount>/metrics` (needs a token with read on it), or push them over OTLP by setting the standard `OTEL_EXPORTER_OTLP_*` variables at plugin registration. The webhook relay serves its own at `/metrics` on `METRICS_LISTEN_ADDR`. See [docs/ADVANCED.md](docs/ADVANCED.md#metrics).
- Releases made while the repository is public sign `SHA256SUMS` with keyless cosign (`SHA256SUMS.sigstore.json`). [SECURITY.md](SECURITY.md#verifying-releases) shows how to verify it.

### Changed
- A role with no `ttl` takes the mount's default lease TTL, still capped at 1h, instead of always 1h. Roles written before this release keep the 1h they were stored with.
- `config/rotate` keeps the old key as a fallback until you delete it with `config/keys/<key_id>`. Writing `private_key` to `config` still replaces every key.

## [0.0.1] - 2026-12-12

### Added
- Secrets engine that mints GitHub App installation tokens, scoped by role to fixed repositories and permissions, with non-renewable leases capped at one hour.
- Early revocation: revoking a lease or its Vault token deletes the token at GitHub (`DELETE /installation/token`).
- Write-only App key config with fingerprint, and `config/rotate`, which checks a new key against GitHub before promoting it.
- Caller-scoped roles for GitHub Actions OIDC via Vault's JWT auth: immutable-ID and subject bindings, and a trusted-issuer allowlist with audit mode.
- Role writes check the installation's permissions with `GET /app/installations/{id}`.
- Per-role usage stats and a stale-role report.
- Run index with run-level revoke, and `github-app-webhook-relay`, which revokes a finished run's tokens on the `workflow_run` webhook after checking its HMAC signature.
- Release builds report their version to Vault and in the GitHub User-Agent.
- Integration tests in a real Vault container against a fake GitHub API.
- GitHub Actions CI (fmt, vet, tidy, govulncheck, unit and integration tests on Vault 1.19 to 1.21) and a tag-driven release workflow.

### Security
- Require Go 1.26.12 and update golang.org/x/net (v0.65.0), go-jose (v4.1.9) and OpenTelemetry (v1.48.0), clearing the vulnerabilities govulncheck reported as reachable.

[Unreleased]: https://github.com/ashleyconnor/vault-plugin-secrets-github-app/compare/v0.0.2...HEAD
[0.0.2]: https://github.com/ashleyconnor/vault-plugin-secrets-github-app/compare/v0.0.1...v0.0.2
[0.0.1]: https://github.com/ashleyconnor/vault-plugin-secrets-github-app/releases/tag/v0.0.1
