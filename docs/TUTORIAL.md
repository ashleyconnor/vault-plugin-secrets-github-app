# Tutorial: per-repository GitHub tokens from Vault

When you finish, any GitHub Actions run in your repositories can get a GitHub App token from Vault. The token:

- reaches only the repository the run belongs to,
- has only the permissions you chose,
- is deleted at GitHub when the job ends.

There is one Vault setup for all your repositories. To add a repository, install the App on it.

This is the shortest path. Everything else (more recipes, early revocation, the webhook relay, tighter scoping, troubleshooting) is in [ADVANCED.md](ADVANCED.md).

## How it fits together

If you know authentication and authorization but not Vault, these are the pieces:

| Vault piece                | Job here                                                                                      | Like                                   |
| -------------------------- | --------------------------------------------------------------------------------------------- | -------------------------------------- |
| **JWT auth method**        | Checks the OIDC token GitHub gives each job, and issues a short-lived Vault token in return.  | authentication (the identity provider) |
| **Login role** (`auth/jwt/role/...`) | Says which GitHub tokens may log in (by claim), and which policies the Vault token gets. | an OIDC client's rules             |
| **Policy**                 | Says which Vault paths a Vault token may use.                                                  | authorization (ACL)                    |
| **Secrets engine** (this plugin, at `github-app/`) | Holds the App's private key and mints GitHub tokens.                        | a token service                        |
| **Plugin role** (`github-app/roles/...`) | Says what a minted GitHub token can reach and do.                                     | a scope                                |
| **Lease**                  | Vault's handle on a minted token. When the lease ends or is revoked, the plugin deletes the token at GitHub. | a session                |

A run goes through them in order:

```mermaid
sequenceDiagram
    participant Job as GitHub Actions job
    participant JWT as JWT auth (login role)
    participant Plugin as github-app plugin (plugin role)
    participant GH as GitHub

    Job->>JWT: OIDC token
    JWT-->>Job: Vault token with policy github-app-actions
    Job->>Plugin: read github-app/token/actions
    Plugin->>GH: mint a token for the run's repo only
    Plugin-->>Job: GitHub token + lease
    Job->>Plugin: revoke at job end (or the lease expires)
    Plugin->>GH: delete the token
```

Two independent checks protect the GitHub token. The **login role** decides who gets in. The **plugin role** decides what the token can do, and checks the caller's claims again.

## Prerequisites

- Vault 1.12 or newer, with a `plugin_directory` in its server config.
- The `vault` CLI, logged in as an admin (able to manage plugins, mounts, auth methods and policies).
- Go 1.26 or newer, if you build the plugin yourself.
- `gh` and `jq`, for looking up IDs.

Examples use the owner `ashleyconnor` (ID `458214`). Replace `<APP_ID>` and other placeholders with your own values.

## 1. Create a GitHub App

1. **GitHub → Settings → Developer settings → GitHub Apps → New GitHub App.**
2. **Repository permissions:** the most any token will need. This tutorial uses **Issues: Read and write**.
3. **Webhook:** untick **Active** for now.
4. Create it. Note the **App ID**, then **Generate a private key** and save the `.pem` file.
5. **Install App** on your account, choosing **Only select repositories**. The installation ID is the number at the end of the installation's URL.

Note your account's numeric ID. Vault binds to IDs, not names, because a name can be renamed and reused by someone else:

```bash
gh api users/ashleyconnor --jq .id     # 458214
```

## 2. Install the plugin

Put the plugin in the server's `plugin_directory`: a release binary (see the [README](../README.md#install)), or build one. Then register and enable it:

```bash
make build VERSION=v0.1.0
SHA256=$(shasum -a 256 bin/vault-plugin-secrets-github-app | cut -d' ' -f1)
vault plugin register -sha256="$SHA256" -version=v0.1.0 secret vault-plugin-secrets-github-app
vault secrets enable -path=github-app -plugin-version=v0.1.0 vault-plugin-secrets-github-app
```

For a Linux server built on a Mac, and for upgrades, see [Install and upgrade](ADVANCED.md#install-and-upgrade).

## 3. Give the plugin the App's key

```bash
vault write github-app/config app_id=<APP_ID> private_key=@app.private-key.pem
```

The key can't be read back. `vault read github-app/config` shows only its fingerprint, the same one GitHub shows in the App settings. The write warns that `trusted_auth_mounts` is empty; step 4 sets it.

## 4. Let Actions runs log in

Enable JWT auth and point it at GitHub's OIDC issuer:

```bash
vault auth enable jwt
vault write auth/jwt/config \
  oidc_discovery_url=https://token.actions.githubusercontent.com \
  bound_issuer=https://token.actions.githubusercontent.com
```

Create the login role:

```bash
vault write auth/jwt/role/actions - <<'EOF'
{
  "role_type": "jwt",
  "user_claim": "run_id",
  "bound_audiences": ["vault"],
  "bound_claims": {
    "repository_owner_id": ["458214"],
    "event_name": ["push", "workflow_dispatch", "pull_request", "schedule"]
  },
  "claim_mappings": {
    "iss": "iss", "sub": "sub", "repository": "repository",
    "repository_id": "repository_id", "repository_owner_id": "repository_owner_id",
    "run_id": "run_id", "run_attempt": "run_attempt", "ref": "ref",
    "event_name": "event_name", "environment": "environment"
  },
  "token_policies": ["github-app-actions"],
  "token_ttl": "10m"
}
EOF
```

GitHub's OIDC token describes the workflow run that asked for it: its repository, owner, branch, triggering event and so on. These are its claims.

- **`bound_claims`** decides which runs may log in. Here the run's workflow must belong to a repository owned by account `458214`, and the run must have been triggered by one of the listed events. The list leaves out `pull_request_target`, `workflow_run` and `issue_comment` on purpose: a fork's pull request can trigger them, and they still run with your repository's privileges.
- **`claim_mappings`** copies those claims onto the Vault identity the login creates. The plugin reads them there when the run asks for a token.
- **`user_claim`** must be `run_id`. The plugin uses it to group each run's tokens.
- **`token_ttl`** is how long the Vault token lasts. When it expires, Vault revokes everything the token created, so the plugin deletes its GitHub tokens too.

Finally, tell the plugin to trust logins from this mount. It ignores identities from any mount you don't list:

```bash
vault write github-app/config \
  trusted_auth_mounts=$(vault auth list -format=json | jq -r '."jwt/".accessor')
```

## 5. Create the plugin role

```bash
vault write github-app/roles/actions - <<'EOF'
{
  "installation_id": <INSTALLATION_ID>,
  "caller_repository": true,
  "bound_repository_owner_ids": [458214],
  "permissions": {"metadata": "read", "issues": "write"},
  "ttl": "10m"
}
EOF
```

- **`caller_repository`** limits each token to the calling run's own repository (from its `repository_id` claim). That's why one role serves every repo.
- **`bound_repository_owner_ids`** repeats the login role's owner check: the plugin refuses runs whose repository belongs to another account. If a login role is ever misconfigured, this role still won't issue tokens to other accounts' runs.
- **`permissions`** is required. The plugin checks it against what the installation granted and refuses the write if the App lacks a permission.
- **`ttl`** is the Vault lease on each GitHub token, not GitHub's expiry. GitHub issues every installation token for one hour. When the lease ends, Vault revokes it and the plugin deletes the token at GitHub, so with `10m` the token stops working after at most 10 minutes, even if nobody revokes it.

## 6. Allow the login to read the role

```bash
vault policy write github-app-actions - <<'EOF'
path "github-app/token/actions" {
  capabilities = ["read"]
}
EOF
```

The login role from step 4 attaches this policy to every Vault token it issues.

## 7. Use it in a workflow

The same workflow works in every repo:

```yaml
name: ci
on: push

permissions:
  id-token: write   # lets the job request an OIDC token
  contents: read

jobs:
  build:
    runs-on: ubuntu-latest
    env:
      VAULT_ADDR: https://vault.example.com
    steps:
      - uses: hashicorp/vault-action@v4
        with:
          url: ${{ env.VAULT_ADDR }}
          method: jwt
          path: jwt
          role: actions
          jwtGithubAudience: vault
          exportToken: true          # VAULT_TOKEN, for the revoke step
          secrets: github-app/token/actions token | GH_TOKEN

      - run: gh issue list --repo "$GITHUB_REPOSITORY"

      # Revoking the Vault token ends its leases, and the plugin deletes
      # the GitHub token. Runs even if earlier steps failed.
      - if: always()
        run: curl -sf -X POST -H "X-Vault-Token: $VAULT_TOKEN" "$VAULT_ADDR/v1/auth/token/revoke-self"
```

`vault-action` masks the token in logs. `exportToken: true` makes the Vault token visible to every later step in the job, so keep `token_ttl` short and pin third-party actions to a commit SHA.

To add a repository, install the App on it. Nothing changes in Vault.

## 8. Try it locally

The dev setup runs Vault in Docker with your real App, and signs Actions-style OIDC tokens with a local key, so you don't need a runner. Put `GITHUB_APP_ID`, `GITHUB_APP_INSTALLATION_ID` and `GITHUB_APP_PRIVATE_KEY_BASE64` in `.envrc` and run `direnv allow`, then:

```bash
make dev-up                                    # steps 2 to 6, against a local Vault
make dev-as-repo REPO=ashleyconnor/instaboxd   # log in as an instaboxd run and mint a token
```

```
==> read github-app/token/actions: OK, token scoped to repository_ids 1166020596

REPO                                 IN SCOPE   POST empty label
ashleyconnor/greasemonkey-scripts    no         403
ashleyconnor/instaboxd               yes        422
ashleyconnor/streamterm              no         403

==> lease revoked; GitHub now answers HTTP 401 for ashleyconnor/instaboxd
```

The token can write only to instaboxd. The write probe sends an empty body, so 422 means "allowed, but invalid input" and nothing is created. After the lease is revoked, GitHub rejects the token. `make dev-down` stops Vault.

## Next steps

In [ADVANCED.md](ADVANCED.md):

- [Use cases](ADVANCED.md#use-cases): private Go modules, a release bot, cross-repo pull requests, PR comments, deploys from `main`, one token per step, a kill switch.
- [Revoke tokens early](ADVANCED.md#revoke-tokens-early) and [the webhook relay](ADVANCED.md#run-the-webhook-relay-backstop) for jobs that die before their revoke step.
- [One login role per trust level](ADVANCED.md#tighter-scoping-one-login-role-per-trust-level) for roles that write.
- [Plugin configuration](ADVANCED.md#plugin-configuration): issuer allowlist, GitHub Enterprise Server, all role fields. [Install and upgrade](ADVANCED.md#install-and-upgrade) covers plugin upgrades.
- [Troubleshooting](ADVANCED.md#troubleshooting).
