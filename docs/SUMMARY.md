# Conversation summary

A record of the research and decisions behind this project. Citations refer to `REFERENCES.md`. Date: 2026-12-11.

## Goal
A Vault secrets engine that takes GitHub App credentials and serves short-lived GitHub tokens to GitHub Actions via OIDC. It should have roles like Vault's postgres plugin (which restrict what a token can do), and support killing sessions early.

## 1. Does it exist?
Partly. martinbaillie's plugin [1] is the closest: roles ("permission sets"), lease revocation and a write-only key all exist. It looks inactive [3]. hv4gha [6] and ghait [7] keep the key in Transit. Octo STS [8][9] does OIDC-to-GitHub-token exchange without Vault. None combines Vault roles, early revocation and OIDC scoping the way we want. See `PRIOR-ART.md`.

## 2. Findings that shaped the design

**OIDC needs no custom code.** Vault's JWT auth method already validates GitHub's OIDC tokens; the plugin is a secrets engine behind a Vault policy.

**Tokens are fixed at 1 hour** [11][12]. The lifetime cannot be shortened, so Vault can only shorten the lease.

**Tokens can be scoped down.** The mint endpoint accepts `repositories`, `repository_ids` and `permissions`, and a token cannot exceed the installation's grants [11]. One App is therefore enough for narrow tokens. A second App only limits the blast radius of a leaked key, because a key can mint anything up to the App's ceiling (this retracted an earlier suggestion of several Apps for scoping).

**Early revocation works, including for the new stateless tokens.** GitHub is rolling out stateless JWT-format tokens [14]. The concern was that a stateless token might not be revocable. The owner ran the test: `DELETE /installation/token` returned `204` and later REST calls returned `401` for both formats [E1]. The `disabled` header did not give an opaque token, so stateless is the case we depend on. Secondary evidence: [16].

**Revocation surfaces differ slightly [E2].** REST and GraphQL rejected the token straight away. Git over HTTPS accepted it immediately after the revoke and rejected it within 5 seconds. The test used a public repo and a token without `contents`, so it shows rejection, not that a private clone behaves the same way. Promise "revoked within seconds", not "instant".

**Key rotation cannot be fully automated.** GitHub has no API to create or delete App keys [11][13]; keys come from the settings UI. Up to 25 keys can coexist [13], which allows zero-downtime swaps. Automating the UI was rejected: it would need a human session with far more power than the key. The scaffold's `config/rotate` verifies the new key against GitHub before promoting it, then tells the operator to delete the old key in the UI.

**Key storage.** Keeping the key in Vault storage is reasonable; Vault's job is protecting secrets, and the config path is write-only. Signing through KMS or Transit only reduces the damage of a plugin or memory compromise (an attacker could use the key while present but not take it). That is an optional follow-up. GitHub's docs recommend a sign-only key vault in general [13].

**Webhook revocation (`workflow_run`)** is a good backstop for jobs that die before a post-step runs. GitHub signs webhooks with an HMAC (`X-Hub-Signature-256`), not a token. Vault's SDK has the pieces: unauthenticated paths [19] and binary paths whose raw body is passed to the plugin [19][21]; headers need the mount's passthrough setting. Whether a gRPC plugin receives the raw body in practice is unverified. Exposing Vault to the internet is the larger concern; a small Lambda or sidecar with a revoke-only Vault credential is the alternative. The webhook authenticates by HMAC alone; its Vault credential has nothing to do with GitHub.

**Run metadata.** To revoke by run, the plugin must know `run_id` at issue time. In Vault's JWT auth, `claim_mappings` go to alias metadata and per-token metadata [22], but a plugin only sees `EntityID` and `DisplayName` [20]. Alias metadata is shared per alias name, so keying on `repository` makes concurrent runs overwrite each other. Options: `user_claim = run_id` (works, but one persistent entity per run, which grows the identity store; not benchmarked), or the plugin verifies the GitHub JWT itself (option B).

## 3. Decisions
- Start with Vault's built-in JWT auth and `user_claim = run_id`; fall back to a plugin-verified JWT (option B) if entity growth hurts. Choosing one does not lock in the other, since roles and lease logic are shared.
- A role fixes repos and permissions; callers cannot widen them. A role must list permissions and repos explicitly. No inheritance of the installation's full permissions.
- v1 features from Octo STS: caller-scoped roles, immutable subject claims, issuer allowlist with audit mode, stale-role reporting; SSRF guard if the plugin fetches keys; KMS signing later (see `PRIOR-ART.md`).
- Fail closed throughout.
- The revocation test scripts live in `scripts/revocation/`.

## 4. Corrections made along the way
- The 1-hour figure was first stated from memory, then verified in [11][12].
- The earlier claim that martinbaillie's plugin lacked roles and revocation was wrong; it has both [1].
- The "several Apps per mount" scoping suggestion was retracted (see above).
- The "custody gap" for the key was overstated (see above).

## 5. What was built
A compiling, tested Go scaffold in this repo: config with write-only key and fingerprint, verified key rotation, role CRUD with validation, token minting with fixed scope, non-renewable leases capped at 1 hour, and lease revocation calling `DELETE /installation/token`.

Then (same day) the v1 features: caller-scoped roles, immutable-ID and subject bindings, the trusted-issuer allowlist with audit mode, per-role usage stats with a stale-role report, the run index with run-level revoke, and a `workflow_run` webhook relay. The integration tests settled open questions 1 and 2: Vault prefixes a JWT-auth `DisplayName` with the auth mount path, and an external plugin cannot read a raw request body, so the webhook receiver runs outside Vault. See `DESIGN.md` for what is and is not done.
