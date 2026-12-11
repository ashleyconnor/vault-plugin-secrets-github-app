# References

Every claim in these docs cites one of the numbered references below. Each entry says how it was used, because several were only seen as search results and never opened. Treat "search result only" items as leads, not facts.

Access date for all web sources: 2026-12-11.

## Similar projects

| # | Source | Status in this research |
|---|---|---|
| [1] | martinbaillie/vault-plugin-secrets-github — <https://github.com/martinbaillie/vault-plugin-secrets-github> | **Read.** README via `gh api`; `github/revocation.go`, `path_config.go`, `path_permission_set.go` grepped. |
| [2] | pkg.go.dev page for [1] — <https://beta.pkg.go.dev/github.com/martinbaillie/vault-plugin-secrets-github> | Search result only. |
| [3] | Snyk Advisor for [1] — <https://snyk.io/advisor/golang/github.com/martinbaillie/vault-plugin-secrets-github> | Search result only: "inactive", latest 1.3.0, last push ~June 2024. |
| [4] | boh-dan/vault-plugin-secrets-github fork — <https://beta.pkg.go.dev/github.com/boh-dan/vault-plugin-secrets-github/v2> | Search result only. **Not reviewed.** |
| [5] | olksdr/vault-plugin-secrets-github-apps — <https://awesome.ecosyste.ms/projects/github.com%2Folksdr%2Fvault-plugin-secrets-github-apps> | Search result only. Snippet suggested it is stale. **Not reviewed.** |
| [6] | andreaso/hv4gha — <https://github.com/andreaso/hv4gha> | Search result only. Described as keeping the App key in Vault Transit and exchanging a Vault-signed JWT for a token. |
| [7] | isometry/ghait — <https://pkg.go.dev/github.com/isometry/ghait/v88> | Search result only. Described as supporting Vault Transit as a signing provider. |
| [8] | Chainguard, "What is Octo STS?" — <https://edu.chainguard.dev/open-source/octo-sts/overview/> | **Read.** |
| [9] | octo-sts/app README — <https://github.com/octo-sts/app> | **Read** (1,093-line README via `gh api`). |
| [10] | Octo STS GitHub App listing — <https://github.com/apps/octo-sts> | Search result only. |

## GitHub

| # | Source | Status |
|---|---|---|
| [11] | GitHub REST API description (OpenAPI) — <https://github.com/github/rest-api-description> | **Read** programmatically: `POST /app/installations/{id}/access_tokens` description and body (`repositories`, `repository_ids`, `permissions`); `DELETE /installation/token`; the list of `/app/*` paths. |
| [12] | docs: Generating an installation access token — <https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/generating-an-installation-access-token-for-a-github-app> | **Read** (source markdown in github/docs): "The installation access token will expire after 1 hour." |
| [13] | docs: Managing private keys for GitHub Apps — <https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/managing-private-keys-for-github-apps> | **Read.** Keys are generated and deleted in the settings UI; up to 25 keys; GitHub stores only the public half; recommends a key vault with sign-only keys. |
| [14] | Changelog 2026-05-15, installation tokens per-request override header — <https://github.blog/changelog/2026-05-15-github-app-installation-tokens-per-request-override-header> | **Read.** Stateless tokens are `ghs_`-prefixed JWTs, ~520 chars; header `X-GitHub-Stateless-S2S-Token`. |
| [15] | Changelog 2026-04-23, immutable subject claims for Actions OIDC — <https://github.blog/changelog/2026-04-23-immutable-subject-claims-for-github-actions-oidc-tokens/> | Cited by [9]; **not opened directly.** |
| [16] | github/gh-aw issue 36548 — <https://github.com/github/gh-aw/issues/36548> | **Read.** Shows a second `DELETE /installation/token` returning `401 Bad credentials` after the first succeeded. |
| [17] | DEV Community, installation tokens getting longer — <https://dev.to/flarecanary/github-app-installation-tokens-are-getting-longer-in-may-2026-your-varchar40-column-is-about-to-2886> | Search result only; secondary source. |
| [18] | docs: REST endpoints for App installations — <https://docs.github.com/en/rest/apps/installations> | Search result; its content matches [11]. |

## Vault

| # | Source | Status |
|---|---|---|
| [19] | `sdk/logical/logical.go` (`Paths.Unauthenticated`, `Paths.Binary`) — <https://github.com/hashicorp/vault/blob/main/sdk/logical/logical.go> | **Read.** |
| [20] | `sdk/logical/request.go` (`EntityID`, `DisplayName`, `Headers`, `HTTPRequest`) — <https://github.com/hashicorp/vault/blob/main/sdk/logical/request.go> | **Read.** |
| [21] | `http/logical.go` (binary-path body handling) — <https://github.com/hashicorp/vault/blob/main/http/logical.go> | **Read** excerpts. |
| [22] | `hashicorp/vault-plugin-auth-jwt` `path_login.go` — <https://github.com/hashicorp/vault-plugin-auth-jwt/blob/HEAD/path_login.go> | **Read** (grep): `claim_mappings` feed both alias metadata and token metadata. |
| [23] | Vault docs, sync secrets to GitHub — <https://developer.hashicorp.com/vault/docs/sync/github> | Search result only. Pushes Vault secrets into GitHub; not token minting. |
| [24] | Vault SDK v0.26.0 — <https://pkg.go.dev/github.com/hashicorp/vault/sdk> | **Used** to build the scaffold; requires Go >= 1.26. |

## Seen in search results, not opened

- DigitalOcean, "Fine-grained RBAC for GitHub Action workflows with HashiCorp Vault" — <https://www.digitalocean.com/blog/fine-grained-rbac-for-github-action-workflows-hashicorp-vault> **[25]**. Worth reading for the Vault-side JWT role patterns.
- GitHub blog, "Implementing least privilege for secrets in GitHub Actions" — <https://github.blog/security/application-security/implementing-least-privilege-for-secrets-in-github-actions/> **[26]**.
- HashiCorp validated pattern, "Retrieve Vault secrets from GitHub Actions" — <https://developer.hashicorp.com/validated-patterns/vault/retrieve-vault-secrets-from-github-actions> **[27]**.

## First-hand evidence

| # | Evidence |
|---|---|
| [E1] | Revocation test run by the project owner, 2026-12-11, using `scripts/revocation/test-revoke.sh`. Result: both runs returned stateless tokens (385 chars, 2 dots; the `disabled` header did not force an opaque token). `DELETE /installation/token` returned `204` and every later `GET /installation/repositories` returned `401`. |
| [E2] | Surfaces test, same date, `scripts/revocation/test-revoke-surfaces.sh`, against a public repo with a token holding only `issues:write` and `metadata:read`. REST and GraphQL: `401` straight after revoke. Git over HTTPS: still accepted immediately after revoke, rejected by the +5s check. The output the owner sent ended at +5s, so the +30s and +95s checks are unrecorded. |
