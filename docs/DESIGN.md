# Design

Citations refer to `REFERENCES.md`. Background and decisions are in `SUMMARY.md`.

## Flow

```
GitHub Actions job
  1. requests an OIDC token (id-token: write)
  2. logs in to Vault JWT auth (role bound to repo / ref / workflow claims)  -> Vault token
  3. reads ghapp/token/<role>                                                  -> installation token + lease
        plugin: sign App JWT -> POST /app/installations/{id}/access_tokens
                {repository_ids, permissions} fixed by the role
  4. job uses the token
  5. end of job: `vault lease revoke <id>` (post-step)  -> plugin: DELETE /installation/token
  6. backstop: workflow_run webhook -> revoke every lease for that run_id   (not built yet)
```

## What is implemented in the scaffold

| Path | Behaviour |
|---|---|
| `config` | Write `app_id`, `private_key`, `base_url`. The key is write-only; reads return the key fingerprint GitHub shows in the App settings. Stored under seal-wrap. |
| `config/rotate` | Verifies a new key with `GET /app` before promoting it; a rejected key leaves the old one in place. Warns the operator to delete the old key in the GitHub UI. |
| `roles/<name>` | `installation_id`, `repositories` / `repository_ids` or an explicit `allow_all_repositories`, required `permissions`, `ttl` (clamped to 1h). |
| `token/<role>` | Mints a token with the role's fixed scope. Lease is non-renewable, TTL no more than 1h. Lease data keeps the token, base URL, role, `DisplayName` and `EntityID`. |
| lease revoke | `DELETE /installation/token`. A `401` counts as already revoked [16]. Other errors are returned so Vault retries. |

Role input note: `permissions` is a key/value field. Vault does not split it on commas, so pass JSON:

```bash
vault write ghapp/roles/ci - <<'EOF'
{"installation_id": 123, "repository_ids": [456], "permissions": {"contents": "read", "issues": "write"}}
EOF
```

Not yet run against a real Vault: the tests use the SDK's in-memory backend and a fake GitHub client, plus an `httptest` server for the real client's request shapes.

## Guard rails already in code
- A mint with no explicit permissions is refused. An empty body would inherit every permission the installation has [11].
- A role with no repositories must set `allow_all_repositories=true` explicitly.
- The private key is never returned; only its fingerprint.
- Renewal is not offered, because GitHub tokens cannot be extended.

## Roadmap

v1 features from `PRIOR-ART.md`, in order:

- [ ] **Caller-scoped roles** (`caller_repository`): token limited to the repo in the verified `repository_id` claim [9].
- [ ] **Immutable subject claims**: match owner and repo IDs; clear error when role and repo disagree on the claim format [9][15].
- [ ] **Trusted-issuer allowlist** at mount level, with `enforce` and `audit` modes [9].
- [ ] **Stale-role reporting**: `last_used` / `last_error` per role (see open question 6).
- [ ] **Run index**: `run_id -> lease IDs`, filled at issue time (see open question 1).
- [ ] **`workflow_run` revocation**: webhook receiver, or a small external sidecar (see open question 2).
- [ ] **SSRF guard**, only if the plugin fetches issuer keys itself (option B) [9].
- [ ] Later: KMS or Transit signing behind the `Client` interface; multi-App routing; metrics.

## Auth model
Default is Vault's JWT auth, with `user_claim = run_id` so `DisplayName` reaches the plugin per run. Fallback is option B: the caller passes the GitHub JWT to the plugin, which verifies it and reads `run_id` itself. Trade-offs are in `SUMMARY.md`. Option B gives up Vault policy as the access gate and entities, and needs the SSRF guard.

## Open questions
1. **What does `DisplayName` look like for a JWT-auth token?** The scaffold stores it raw. Check whether Vault prefixes it (for example with the mount type) before building the run index on it. Not verified.
2. **Can a gRPC plugin read the raw webhook body?** Vault tees the body for `Binary` paths [19][21], but delivery to an external plugin is unconfirmed. Prototype before committing to an in-Vault receiver; the alternative is a sidecar.
3. **Entity growth with `user_claim = run_id`.** One entity per run. Not benchmarked at your run volume.
4. **Git revocation lag.** Under 5s observed on one public-repo run [E2]. A private-repo check needs the App to hold `contents` permission.
5. **Stateless token format.** `X-GitHub-Stateless-S2S-Token: disabled` did not return an opaque token for the test App [E1]. Revocation worked either way, but GitHub could change behaviour; keep `scripts/revocation/` as a regression check.
6. **Writing `last_used` on the read path.** Token reads would write storage, which fails on performance standby nodes. May need a different mechanism (for example an async counter).
7. **Prior art not reviewed.** The boh-dan fork [4] and olksdr plugin [5]. Check before settling on a rewrite.
8. **Licence and module path.** Not chosen. The module is `github.com/ashleyconnor/vault-plugin-secrets-ghapp` as a placeholder.
