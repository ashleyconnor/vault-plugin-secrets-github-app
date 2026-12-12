# Contributing

Thanks for helping. Bug reports, fixes and docs improvements are welcome. For a
new feature, please open an issue first so we can agree on the approach.
Security issues go through [SECURITY.md](SECURITY.md), not public issues.
Everyone taking part is expected to follow the [Code of Conduct](CODE_OF_CONDUCT.md).

## Setup

You need Go (the version in `go.mod`; `GOTOOLCHAIN=auto` fetches it) and Docker
for the integration tests. No GitHub App or secrets are needed for the tests.

```bash
make fmt           # gofmt
make vet           # go vet, including the integration build tag
make test          # unit tests with the race detector
make integration   # the plugin in a real Vault container against a fake GitHub
```

CI runs the same targets, plus `go mod tidy` and `govulncheck`, and runs the
integration tests on each Vault version in the matrix in
`.github/workflows/ci.yml`. To try another Vault version locally, set
`VAULT_IMAGE`, for example `VAULT_IMAGE=hashicorp/vault:1.20 make integration`.

## Pull requests

- Keep each pull request to one change, with tests for new behaviour.
- Add a line under `## [Unreleased]` in [CHANGELOG.md](CHANGELOG.md) for anything a user would notice.
- Update `docs/TUTORIAL.md` (the short happy path) or `docs/ADVANCED.md` (everything else) when behaviour changes.

## Releasing (maintainers)

1. Move the `[Unreleased]` entries in `CHANGELOG.md` into a new `## [X.Y.Z] - YYYY-MM-DD` section and update the links at the bottom.
2. Merge that to `main`.
3. Tag and push: `git tag -a vX.Y.Z -m vX.Y.Z && git push origin vX.Y.Z`.

The release workflow runs CI, builds the plugin and relay for Linux and macOS
(amd64 and arm64) with the version stamped in, and publishes a GitHub release
with `SHA256SUMS` and that changelog section as the notes. A tag with a suffix,
such as `v0.2.0-rc.1`, becomes a pre-release.
