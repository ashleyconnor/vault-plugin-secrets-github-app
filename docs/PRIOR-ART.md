# Prior art: similar projects and what we take from them

Citations like [1] refer to `REFERENCES.md`.

## Vault plugins that mint GitHub App tokens

### martinbaillie/vault-plugin-secrets-github [1]
The closest existing project. A Vault secrets engine wrapping a GitHub App; it signs an App JWT and requests an installation token. Maintenance looks inactive: v1.3.0, last push ~mid-2024 [3].

**Already does (read in source/README [1]):** permission sets (`permissionset/:name`) holding installation, org, repos, repo IDs and permissions; token request by permission-set name; lease revocation, with `Revoke` calling `client.RevokeToken` (`github/revocation.go`); the App key is stored in config as `prv_key` (PEM PKCS#1), write-only (reads show `<configured>`); `base_url` for GHES; Prometheus metrics; a `skip_inaccessible_repositories` option.

| Take | Leave |
|---|---|
| Role ("permission set") model and request-by-name | Its plain `/token` path lets the caller choose repos and permissions; ours fixes them in the role |
| Revoke-on-lease-revoke | `prv_key` stored as plain config with no rotation story |
| Write-only key, `base_url` for GHES, metrics | `skip_inaccessible_repositories` for now (revisit) |

**Open:** decide fork versus rewrite. The scaffold is a rewrite; the license of [1] has not been checked.

### boh-dan fork [4] and olksdr/vault-plugin-secrets-github-apps [5]
Seen only as search results. **Not reviewed.** Action: read both before committing to the rewrite, in case the fork fixed anything useful.

### hv4gha [6] and ghait [7]
Keep the App private key in Vault Transit; Vault signs the App JWT and the library exchanges it for a token. Search results only.

| Take | Leave |
|---|---|
| The idea of a signing abstraction so the key never sits in the plugin | Treating this as v1: the key in Vault storage is a reasonable trust level (see `DESIGN.md`), so signing via Transit or KMS is a later option |

## Octo STS [8][9]
A Chainguard-run GitHub App that swaps an OIDC token for a GitHub token. Trust policies live as files in the target repo (`.github/chainguard/*.sts.yaml`); an org-level policy repo can hold org-wide ones.

**Features to take, in priority order:**

1. **Caller-scoped policies (`caller_repository: true`) [9].** One role gives each caller a token limited to its own repo, using the verified `repository_id` claim. Requires an exact issuer and a `repository_owner_id` claim pattern; cannot combine with `repositories` or `repository_ids`; exclude dot-prefixed repos like `.github`.
2. **Immutable subject claims [9][15].** Match owner and repo IDs (`repo:org@<id>/repo@<id>:...`), so a renamed or transferred repo cannot inherit access. Repos created or renamed after 2026-07-15 get these by default; older repos stay name-only until opted in, so a role for one form silently misses the other. We must give a clear error for that mismatch.
3. **Trusted-issuer allowlist with `enforce` and `audit` modes [9].** Reject unlisted issuers before reading any role; audit mode logs without blocking, for safe rollout.
4. **Stale-role reporting [9].** Octo proposes removing policies with no exchange attempts in 90 days and reports ones that only fail. Ours: record `last_used` and `last_error` per role and add a report path.
5. **SSRF protection on OIDC fetching [9].** Always refuse link-local and cloud-metadata addresses, loopback and non-https key URLs; optionally refuse private ranges. Mandatory if the plugin ever fetches issuer keys itself.
6. **KMS signing of the App key [9]** (`KMS_PROVIDER=aws`, with a throttling metric). Optional follow-up.

**Maybe later:** multi-App routing, sticky store and App pinning [9] (rate limits, check-run ownership); a policy cache; useful error messages such as the IP-allow-list 403 diagnosis [9].

**Lessons, not features:** fail closed (Octo warns that deleting the allowlist file fails open [9]); no identity may be able to edit its own policy.

**Leave:** policies stored in the target repo. Whoever can write to that repo controls who gets tokens, which Octo's own hardening notes admit [9]. Our roles are admin-managed in Vault.

**Where we beat it:** early revocation by lease (verified, [E1][E2]); Vault policies and audit devices; a stable egress IP, so orgs with IP allow lists work (the hosted Octo service does not support them [9]).

## GitHub's built-in `GITHUB_TOKEN`
Per Chainguard's comparison [8] it cannot update workflow files, cannot trigger other workflows and is limited to a fixed permission set. That is the gap both Octo STS and this project fill.

## Vault's own pieces we reuse rather than rebuild
- **JWT/OIDC auth method.** GitHub Actions authenticates through it; `claim_mappings` land in alias metadata and token metadata [22]. A plugin sees only `EntityID` and `DisplayName` (the alias name), not token metadata [20].
- **Leases and revocation:** `vault lease revoke`, including `-prefix`.
- **Audit devices:** log every request with its identity.
- **GitHub sync [23]** is the opposite direction (pushing secrets into GitHub) and is not relevant.

## Still to read
DigitalOcean's Vault/Actions RBAC post [25], GitHub's least-privilege post [26], and HashiCorp's validated pattern [27].
