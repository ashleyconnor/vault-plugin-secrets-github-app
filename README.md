# vault-plugin-secrets-ghapp

A HashiCorp Vault secrets engine that mints short-lived, narrowly scoped **GitHub App installation tokens** and **revokes them early** when the Vault lease is revoked. Built for GitHub Actions workflows that authenticate with OIDC.

> **Status: scaffold.** Compiles and passes unit tests against a fake GitHub client. Not yet registered in a real Vault, and none of the v1 features in `docs/DESIGN.md` beyond the basics exist yet.

## Why
- GitHub installation tokens live a fixed hour [docs/REFERENCES.md #11, #12]. Early revocation shrinks that window.
- Revocation was verified to work for the new stateless token format on REST and GraphQL, with a few seconds of lag on Git [E1, E2].
- Roles fix the repositories and permissions, so a workflow can't ask for more.

## Layout
| File | Purpose |
|---|---|
| `main.go`, `backend.go` | Plugin entry point and backend wiring |
| `path_config.go` | App credentials, fingerprint, key rotation |
| `path_role.go` | Roles and validation |
| `path_token.go` | Minting, lease, revocation |
| `github.go` | GitHub client (JWT signing, mint, revoke, key check) behind an interface |
| `scripts/revocation/` | The scripts used to verify early revocation against a real App |
| `docs/` | `SUMMARY.md`, `PRIOR-ART.md`, `DESIGN.md`, `REFERENCES.md` |

## Develop
```bash
make test    # go test -race
make build   # bin/vault-plugin-secrets-ghapp
```
Go 1.26 or newer is needed by the Vault SDK; the Go toolchain downloads it automatically.

## Verify revocation against your own App
Set `APP_ID`, `INSTALL_ID` and `PEM` (base64-encoded key) in the environment, then:
```bash
scripts/revocation/test-revoke.sh
scripts/revocation/test-revoke-surfaces.sh
```
