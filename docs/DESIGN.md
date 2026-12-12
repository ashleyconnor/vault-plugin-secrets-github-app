# Design

Citations refer to `REFERENCES.md`. Background and decisions are in `SUMMARY.md`.

## Flow

```mermaid
sequenceDiagram
    participant Job as GitHub Actions job
    participant JWT as Vault JWT auth
    participant Plugin as github-app plugin
    participant GH as GitHub API
    participant Relay as github-app-webhook-relay

    Job->>Job: request OIDC token (id-token: write)
    Job->>JWT: login (role bound to repo / ref / workflow claims)
    JWT-->>Job: Vault token
    Job->>Plugin: read github-app/token/#lt;role#gt;
    Plugin->>GH: sign App JWT, POST /app/installations/{id}/access_tokens<br/>{repository_ids, permissions} fixed by the role
    GH-->>Plugin: installation token
    Plugin-->>Job: installation token + lease
    Note over Job: job uses the token
    Job->>Plugin: end of job: vault lease revoke (post-step)
    Plugin->>GH: DELETE /installation/token
    Note over GH,Relay: backstop if the job dies first
    GH->>Relay: workflow_run completed webhook
    Relay->>Relay: HMAC check, retries
    Relay->>Plugin: github-app/runs/#lt;run_id#gt;/revoke run_attempt=N
    Plugin->>GH: close attempts #le; N, then DELETE their tokens
```

## What is implemented

| Path | Behaviour |
|---|---|
| `config` | Write `app_id`, `private_key`, `base_url`, `allow_insecure_base_url`, `trusted_auth_mounts`, `trusted_issuers`, `issuer_mode`. The key is write-only; reads return the key fingerprint GitHub shows in the App settings. The config path is marked for seal wrap, which only takes effect on Vault Enterprise with an HSM or KMS seal; on Community Edition it is protected by the normal storage barrier. `base_url` must be https (http only with `allow_insecure_base_url`), and changing it needs `private_key` in the same write. |
| `config/rotate` | Verifies a new key with `GET /app` before promoting it; a rejected key leaves the old one in place. Warns the operator to delete the old key in the GitHub UI. |
| `roles/<name>` | `installation_id`; `repository_ids`, `caller_repository`, or an explicit `allow_all_repositories`; required `permissions`; `ttl` (clamped to 1h); optional caller bindings `bound_repository_owner_ids`, `bound_repository_ids`, `bound_subjects`, `bound_claims`. On write, `permissions` are checked against `GET /app/installations/{id}`: an unknown installation or an ungranted permission is refused; if GitHub cannot be asked (no config yet, network error) the role is saved with a warning. Reads include usage stats. |
| `token/<role>` | Reads the caller's identity from a trusted auth mount, checks the issuer allowlist, then the role's caller bindings, then that the caller's run attempt is not closed, then mints a token with the role's fixed scope. The response includes `token_sha256`, the base64 SHA-256 that GitHub's audit log shows as `hashed_token`; run `vault secrets tune -audit-non-hmac-response-keys=token_sha256 github-app` so audit logs record it in clear and a GitHub action can be traced to its lease. Lease is non-renewable, TTL no more than 1h. Lease data keeps the token, base URL, role, `DisplayName`, `EntityID` and `run_id`. The token is indexed under its run. |
| lease revoke | `DELETE /installation/token`. A `401` counts as already revoked [16]. Other errors are returned so Vault retries. Removes the run-index entry. |
| `runs/` (list), `runs/<run_id>` (read) | Runs that hold live tokens, and each token's role, attempt and times (never the token itself). A closed run also shows `closed_through_attempt`. |
| `runs/<run_id>/revoke` | Closes the run (up to `run_attempt`, or for good without it), then deletes the matching tokens at GitHub. Entries stay until GitHub confirms, so a failure can be retried. |
| `report/roles` | `last_used`, `issued_count` and `last_error` per role; flags `stale` (no successful issue within `stale_after`, default 90 days) and `failing` (last attempt failed). |
| `github-app-webhook-relay` | Separate small HTTP service: checks `X-Hub-Signature-256`, and on `workflow_run` `completed` calls `runs/<run_id>/revoke` with the event's `run_attempt` and a revoke-only Vault token. Retries failures in the background, ignores repeated delivery IDs, caps bodies at 1 MB and concurrent deliveries at 32. |

Role input note: `permissions` is a key/value field. Vault does not split it on commas, so pass JSON:

```bash
vault write github-app/roles/ci - <<'EOF'
{"installation_id": 123, "repository_ids": [456], "permissions": {"contents": "read", "issues": "write"}}
EOF
```

### Caller identity
The plugin reads the caller's GitHub identity from the Vault entity (`SystemView.EntityInfo`). JWT auth creates one alias per run (`user_claim = run_id`), and `claim_mappings` put claims in that alias's metadata. The JWT auth role must map each claim to a key of the same name:

```bash
vault write auth/jwt/role/ci - <<'EOF'
{"role_type": "jwt", "user_claim": "run_id", "bound_audiences": ["vault"],
 "bound_claims": {"repository_owner_id": "1000",
                  "event_name": ["push", "workflow_dispatch", "pull_request", "schedule"]},
 "claim_mappings": {"iss": "iss", "sub": "sub", "repository": "repository",
                    "repository_id": "repository_id", "repository_owner_id": "repository_owner_id",
                    "run_id": "run_id", "run_attempt": "run_attempt", "ref": "ref",
                    "event_name": "event_name", "environment": "environment"},
 "token_policies": ["github-app-ci"], "token_ttl": "10m"}
EOF
vault write github-app/config trusted_auth_mounts=$(vault auth list -format=json | jq -r '."jwt/".accessor')
```

Trust comes from the auth mount, not from the claims:

- **Only `trusted_auth_mounts`.** The plugin reads aliases only from JWT/OIDC mounts whose accessor is listed. Any jwt or oidc mount can copy any value (`iss` included) into alias metadata through its `claim_mappings`: a human OIDC mount mapping a profile field to `repository_id`, a GitLab mount mapping `project_id`, or a mount with `jwt_validation_pubkeys` that signs GitHub-shaped tokens with a local key (as `dev/` does). Empty means no caller has a GitHub identity; the config write warns.
- **`trusted_issuers` is a second check.** It compares the mapped `iss` claim, a copied string, so on its own it proves nothing about who signed the JWT.
- **The alias name must be a run ID** (digits), and if `run_id` is mapped it must equal the alias name. Alias metadata is rewritten on every login with that alias name and read when the token is requested. With `user_claim = run_id` every login for a run carries the same claims; with a shared claim (`repository`, `sub`) a later login would change the claims an earlier Vault token is judged on.

Callers without a trusted JWT alias (root, userpass, AppRole, untrusted mounts) are not indexed by run. Any role with caller bindings refuses them with a message naming what to fix, and so does the issuer allowlist in `enforce` mode.

### Caller-scoped and bound roles
- `caller_repository=true` mints for the caller's own `repository_id` only [9]. It needs `bound_repository_owner_ids`, cannot be combined with `repositories`, `repository_ids` or `allow_all_repositories`, and refuses dot-prefixed repositories such as `.github`.
- `bound_repository_owner_ids` and `bound_repository_ids` match immutable numeric claims, so a renamed, recreated or transferred repository does not inherit access [9][15].
- `bound_subjects` are globs on `sub`. When none match and the caller's `sub` uses the other format (`owner@id/repo@id` versus names), the error says so. `*` also matches `/` and `:`, and repository admins can customise their `sub` template, so use `sub` only to narrow a role already bound by ID.
- `bound_claims` maps any mapped claim to allowed values (`*` is a glob). Use it on roles that write, typically `event_name` (`push`, `workflow_dispatch`) and `ref` (`refs/heads/main`), so the restriction travels with the role and not with whichever login role carries the policy. It keeps `pull_request_target`, `workflow_run` and `issue_comment` runs out: they run in the base repository with `id-token: write`, even when a fork PR started them.
- A role with no repository scope is refused at mint time too, not only when written, and `allow_all_repositories` is passed to the GitHub client explicitly: the client refuses a mint with no `repository_ids` unless it is set.

### Pinning repositories by ID
A role that names fixed repositories uses `repository_ids`, which go to GitHub's `access_tokens` call as `repository_ids`. Names are unsafe identifiers. A repo can be renamed, and its old name can then be taken by a new repo. It can also be deleted and re-created under the same name, or transferred to another owner. In each case a name-pinned role silently starts covering a different repository, or none. A numeric ID belongs to one repository for its whole life.

- **Checked when written.** The plugin lists what the installation can reach (`GET /installation/repositories`, through a metadata-only token that is deleted at once) and refuses a role naming an ID outside it. If GitHub can't be asked, the role is saved with a warning, like the permission check.
- **No names at all.** Roles have no `repositories` field and no compatibility shim; names were dropped before the first release, so there were no roles to migrate. A role that sets none of `repository_ids`, `caller_repository` or `allow_all_repositories` is refused.
- `caller_repository` roles pin nothing, so they aren't listed. Their scope is the caller's `repository_id` claim, already an ID.

### Policy templating
Vault resolves ACL templates before a request reaches the plugin, so templated policies work on our paths unchanged. Use them to limit which role a run may read; `caller_repository` still limits what the token can reach. Two rules:

- Templates name the auth mount by its **accessor** (`vault auth list -format=json | jq -r '."jwt/".accessor'`), not its path.
- Template on `repository_id`, not `repository`: `owner/name` contains a slash, which role names cannot, and the numeric ID survives renames.

With roles named `repo-<repository_id>`:

```hcl
path "github-app/token/repo-{{identity.entity.aliases.auth_jwt_1a2b3c.metadata.repository_id}}" {
  capabilities = ["read"]
}
```

The integration test `TestPolicyTemplatingByRepositoryID` checks that a run reads its own repository's role and is denied another's.

### Versioned registration
The binary reports its version to Vault (`RunningVersion`), set at build time:

```bash
make build VERSION=v0.1.0
vault plugin register -sha256=<sum> -version=v0.1.0 secret vault-plugin-secrets-github-app
```

Vault 1.12+ refuses a registration whose `-version` differs from what the binary reports. A build without `VERSION` reports none and registers unversioned. GitHub requests carry `User-Agent: vault-plugin-secrets-github-app/<version>`.

### Issuer allowlist
`trusted_issuers` on `config` applies to every token request before any role is read. `issuer_mode=enforce` (the default) refuses unlisted or missing issuers. `audit` allows them, logs them and returns a warning, for rollout [9]. It only sees identities from `trusted_auth_mounts` (see Caller identity).

### Run closure
Revoking a run deletes its GitHub tokens, but the run's Vault token stays valid until its `token_ttl`, and could mint again. So `runs/<run_id>/revoke` first records a closure (`run-closed/<run_id>`, local storage like the index), and `token/<role>` refuses a caller whose `run_attempt` is at or below it. A caller without a `run_attempt` claim counts as attempt 0, so any closure covers it.

- **Per attempt.** A re-run keeps the `run_id`. The relay passes the event's `run_attempt`, so attempt 1 completing closes attempt 1 only; attempt 2 keeps working, and a late or replayed attempt-1 event does not touch attempt 2's tokens. A revoke without `run_attempt` closes every attempt for good (the kill switch). A closure is never lowered.
- **No race.** The revoke closes the run before listing the index; the mint indexes the token and then checks the closure again, deleting the token if the run closed meanwhile. One of the two always sees the other.
- **Retention.** Closures are pruned after 35 days, longer than GitHub allows re-runs.

### GitHub API client
- `base_url` must be https unless `allow_insecure_base_url` is set (tests, local fakes). Whoever controls `base_url` receives the App JWT, which can mint for every installation, so changing it needs `private_key` in the same write: write access to `config` alone is not the key's power.
- Redirects are never followed, so the App JWT or a token is never sent where a `Location` header points.
- Error messages repeat only the `message` field of a GitHub JSON error, cut to 200 bytes, never a raw body: errors reach Vault callers, and a misdirected `base_url` must not become a way to read another service.

### Webhook revocation
GitHub signs the raw body. An external plugin never receives it: the plugin gRPC `Request` carries parsed `Data` and passthrough headers, but no body or HTTP request, so `PathsSpecial.Binary` does not help. The receiver is therefore `github-app-webhook-relay`, a separate binary (the sidecar alternative from open question 2). Give it a token with only:

```hcl
path "github-app/runs/+/revoke" { capabilities = ["update"] }
```

GitHub signatures carry no timestamp, and GitHub does not redeliver a failed webhook by itself. So the relay:

- passes `run_attempt`, so replays and late deliveries cannot revoke a newer attempt (see Run closure);
- remembers delivery IDs for 24 hours and answers a repeat with `duplicate`;
- retries a failed revoke in the background (10 s, 1 m, 4 m, 15 m) and answers 202; when it gives up it forgets the delivery, so a manual redelivery tries again; past 256 queued retries it answers 502;
- reads at most 1 MB before checking the signature, handles 32 deliveries at a time (503 beyond), and sets read, write and idle timeouts. It serves plain HTTP: terminate TLS in front of it.

The integration tests run every path above in a real Vault container (`hashicorp/vault:1.21`) against `internal/fakegithub`, including JWT login with claim mappings and the relay with a revoke-only token.

## Guard rails already in code
- A role whose permissions the installation has not granted is refused when written, not at the first token request.
- A mint with no explicit permissions is refused. An empty body would inherit every permission the installation has [11].
- A role with no repositories must set `allow_all_repositories=true` or `caller_repository=true` explicitly.
- A caller-bound role refuses callers with no GitHub identity, and a missing claim gives an error naming the `claim_mappings` entry to add.
- Identity is read only from auth mounts in `trusted_auth_mounts`, and only when the alias name is a run ID.
- A revoked run is closed: its Vault token cannot mint again.
- If a token cannot be written to the run index it is deleted at GitHub and the request fails, so no token escapes run-level revocation.
- The private key is never returned, only its fingerprint. The run index never returns token values.
- Renewal is not offered, because GitHub tokens cannot be extended.

## Roadmap

v1 features from `PRIOR-ART.md`:

- [x] **Caller-scoped roles** (`caller_repository`): token limited to the repo in the verified `repository_id` claim [9].
- [x] **Immutable subject claims**: match owner and repo IDs; clear error when role and repo disagree on the claim format [9][15].
- [x] **Trusted-issuer allowlist** at mount level, with `enforce` and `audit` modes [9].
- [x] **Stale-role reporting**: `last_used` / `last_error` per role, `report/roles`.
- [x] **Run index**: `run_id -> tokens`, filled at issue time. It holds tokens rather than lease IDs, because Vault assigns the lease ID after the plugin returns.
- [x] **`workflow_run` revocation**: `github-app-webhook-relay` sidecar. An in-Vault receiver is not possible for an external plugin (see above).
- [x] **Security review fixes (2026-12)**: `trusted_auth_mounts`, run-ID alias check, role `bound_claims`, run closure by attempt, fail-closed repository scope, `base_url` hardening, relay retries, dedupe and limits.
- [ ] **SSRF guard**, only if the plugin fetches issuer keys itself (option B) [9]. Not needed while Vault's JWT auth validates tokens. `base_url` is admin-set, https-only and needs the key to change; it does not block private addresses, because GHES often lives on one.
- [ ] Later: option B (plugin-verified JWT); KMS or Transit signing behind the `Client` interface; multi-App routing; metrics.

## Auth model
Default is Vault's JWT auth, with `user_claim = run_id` so `DisplayName` reaches the plugin per run. Fallback is option B: the caller passes the GitHub JWT to the plugin, which verifies it and reads `run_id` itself. Trade-offs are in `SUMMARY.md`. Option B gives up Vault policy as the access gate and entities, and needs the SSRF guard.

## Open questions
1. **Answered: what does `DisplayName` look like for a JWT-auth token?** `<auth mount path>-<alias name>`, for example `jwt-123456` (seen in the integration test with Vault 1.21). The plugin does not parse it: it reads the run_id from the name of the entity alias that ends the `DisplayName`.
2. **Answered: can a gRPC plugin read the raw webhook body?** No. The plugin `Request` message has no body field, and Vault passes the body for `Binary` paths only through the HTTP request and its context, which do not cross the plugin boundary. In the integration test the body arrived JSON-parsed. Hence the relay.
3. **Entity growth with `user_claim = run_id`.** One entity per run. Not benchmarked at your run volume.
4. **Git revocation lag.** Under 5s observed on one public-repo run [E2]. A private-repo check needs the App to hold `contents` permission.
5. **Stateless token format.** `X-GitHub-Stateless-S2S-Token: disabled` did not return an opaque token for the test App [E1]. Revocation worked either way, but GitHub could change behaviour; keep `scripts/revocation/` as a regression check.
6. **Writing on the read path.** Token reads now write the run index and role stats. On a performance standby a write returns `ErrReadOnly` and Vault forwards the request to the active node; issuing a lease needs the active node anyway. A stats write failure never fails a request; a run-index failure does (fail closed). Not tested on Enterprise performance standbys.
7. **Prior art not reviewed.** The boh-dan fork [4] and olksdr plugin [5]. Check before settling on a rewrite.
8. **Licence and module path.** Not chosen. The module is `github.com/ashleyconnor/vault-plugin-secrets-github-app` as a placeholder.
