# Advanced guide

This picks up where the [tutorial](TUTORIAL.md) ends. Each section stands alone.

- [Use cases](#use-cases): recipes on top of the tutorial setup
- [Revoke tokens early](#revoke-tokens-early)
- [Run the webhook relay (backstop)](#run-the-webhook-relay-backstop)
- [Tighter scoping: one login role per trust level](#tighter-scoping-one-login-role-per-trust-level)
- [Different permissions per repo](#different-permissions-per-repo)
- [Plugin configuration](#plugin-configuration): issuer allowlist, GitHub Enterprise Server, login role details, all role fields
- [Install and upgrade](#install-and-upgrade)
- [The local dev setup](#the-local-dev-setup)
- [Operate it](#operate-it)
- [Metrics](#metrics)
- [Troubleshooting](#troubleshooting)

## Use cases

Each recipe below is one more role and policy on the same setup, and each one stands alone. The pattern is always the same:

1. **A role** that says what the token can reach and do.
2. **A plain policy** that grants `read` on `github-app/token/<role>`.
3. **The policy attached** to a login role. Usually that's the everyday `actions` login role from [tutorial step 4](TUTORIAL.md#4-let-actions-runs-log-in):
   ```bash
   vault write auth/jwt/role/actions role_type=jwt \
     token_policies=github-app-actions,github-app-go-deps,github-app-release,github-app-cross-repo-pr,github-app-commenter
   ```
   This updates only `token_policies` and keeps the rest of the role. Pass `role_type=jwt` again, or Vault treats the write as an OIDC role and refuses it.
4. **A workflow step** that reads `github-app/token/<role>` with `vault-action`, plus the `revoke-self` step from [tutorial step 7](TUTORIAL.md#7-use-it-in-a-workflow).

| Recipe                                                                   | Token reaches       | Permissions                             | Who may ask           |
| ------------------------------------------------------------------------ | ------------------- | --------------------------------------- | --------------------- |
| [Private Go dependency](#use-case-pull-a-private-go-dependency)          | the dependency repo | `contents=read`                         | any of your repos     |
| [Release bot](#use-case-release-bot)                                     | the caller's repo   | `contents=write`                        | any of your repos     |
| [Cross-repo pull request](#use-case-open-a-pull-request-in-another-repo) | one target repo     | `contents=write`, `pull_requests=write` | one named source repo |
| [Post results on a PR](#use-case-post-results-on-a-pull-request)         | the caller's repo   | `issues=write`, `pull_requests=write`   | any of your repos     |
| [Branch-gated deploy](#use-case-deploy-from-main-only)                   | the caller's repo   | `contents=read`                         | pushes to `main` only |
| [One narrow token per step](#use-case-one-narrow-token-per-step)        | the dependency; one target repo | `contents=read`; `contents=write` | any of your repos; write from `main` only |
| [Kill switch](#use-case-kill-switch)                                     | n/a                 | n/a                                     | an operator           |

Every recipe was run against a real App with `dev/use-cases.sh`, and anything it created was deleted straight after.

### Use case: pull a private Go dependency

A common need: your Go service in `instaboxd` imports `github.com/ashleyconnor/plexy`, which is private. `go mod download` in CI fails, because the job's own `GITHUB_TOKEN` can only read the repo the workflow runs in. The usual fix is a personal access token or a deploy key stored as a secret. Vault can mint a short-lived, read-only token for exactly that dependency instead.

This needs a second role, shaped differently from `actions`. Its token always reaches the **dependency**, whichever repo asks, so it pins the repo with `repository_ids` instead of using `caller_repository`.

#### Install the App on the dependency

Add `plexy` to the App installation's repository access, and make sure the App has **Contents: Read-only** (or more). The role below checks this when you write it.

#### Create the role

```bash
vault write github-app/roles/go-deps - <<'EOF'
{
  "installation_id": <INSTALLATION_ID>,
  "repository_ids": [943714310],
  "bound_repository_owner_ids": [458214],
  "permissions": {"contents": "read"},
  "ttl": "10m"
}
EOF
```

- `repository_ids` pins the token to the dependency (`943714310` is plexy, from `gh api repos/ashleyconnor/plexy --jq .id`). List more IDs to cover several private modules with one token.
- When you write the role, the plugin checks each ID against the repos the installation can reach, and refuses any it can't.
- `contents=read` is all `go` needs to clone. The token can't push, and it can't touch the calling repo.
- `bound_repository_owner_ids` means only runs from your own repos can use the role. To limit it to specific consumers, add `bound_repository_ids` with their IDs.

**Every repository in the organization.** To skip listing dependencies, replace `repository_ids` with `"allow_all_repositories": true`. The token then reaches every repository the installation can see. Choose **All repositories** when you install the App, and new repositories are covered without any change in Vault. The token stays read-only, but it can read all of the organization's private code, so use `bound_repository_owner_ids` (or `bound_repository_ids`) to control which runs may ask for it. An installation belongs to one account or organization, so for several organizations create one role per installation.

#### Create the policy and attach it

```bash
vault policy write github-app-go-deps - <<'EOF'
path "github-app/token/go-deps" {
  capabilities = ["read"]
}
EOF
```

Add `github-app-go-deps` to the login role's `token_policies` ([tutorial step 4](TUTORIAL.md#4-let-actions-runs-log-in)), next to `github-app-actions`, as shown at the top of this section:

```bash
vault write auth/jwt/role/actions role_type=jwt token_policies=github-app-actions,github-app-go-deps
```

This updates only the fields you pass and keeps the rest of the role. `role_type=jwt` must be repeated, or Vault treats the write as an OIDC role and refuses it.

#### The workflow

```yaml
name: build
on: push

permissions:
  id-token: write
  contents: read

jobs:
  build:
    runs-on: ubuntu-latest
    env:
      VAULT_ADDR: https://vault.example.com
      GOPRIVATE: github.com/ashleyconnor/*   # fetch these directly, not via proxy.golang.org / sum.golang.org
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-go@v5
        with:
          go-version-file: go.mod

      - uses: hashicorp/vault-action@v4
        with:
          url: ${{ env.VAULT_ADDR }}
          method: jwt
          path: jwt
          role: actions
          jwtGithubAudience: vault
          exportToken: true
          secrets: |
            github-app/token/go-deps token | GO_DEPS_TOKEN

      - name: Download modules
        env:
          # git reads these three variables as one extra config setting:
          #   url."https://x-access-token:<token>@github.com/".insteadOf = "https://github.com/"
          # so every https://github.com/ URL git fetches in this step carries the token.
          GIT_CONFIG_COUNT: 1
          GIT_CONFIG_KEY_0: url.https://x-access-token:${{ env.GO_DEPS_TOKEN }}@github.com/.insteadOf
          GIT_CONFIG_VALUE_0: https://github.com/
        run: go mod download

      - run: go build ./...

      - if: always()
        run: curl -sf -X POST -H "X-Vault-Token: $VAULT_TOKEN" "$VAULT_ADDR/v1/auth/token/revoke-self"
```

- `x-access-token` is the username GitHub expects with an App installation token.
- The `insteadOf` rule applies to all of `github.com`, so the same step works for any number of private modules. The role decides which repositories the token can actually read.
- Setting it through `GIT_CONFIG_*` variables keeps the token out of `~/.gitconfig`, and the setting ends with the step.
- `GOPRIVATE` makes `go` fetch matching modules straight from GitHub and skip the public checksum database, which can't see private code.
- A job that also needs its own repo's token can list both lines under `secrets:` (`github-app/token/actions token | GH_TOKEN`).

#### Result

Run against a real App as an instaboxd run, with `GITHUB_APP_GO_DEPS=plexy make dev-up` and `dev/vault-dev.sh go-deps-check ashleyconnor/instaboxd github.com/ashleyconnor/plexy`:

```
==> read github-app/token/go-deps: OK, permissions {'contents': 'read', 'metadata': 'read'}, repository_ids 943714310

REPO                                 VISIB.   git ls-remote with the go-deps token
ashleyconnor/plexy                   private  ok
ashleyconnor/<another-private-repo>  hidden   refused

==> GOPRIVATE=github.com/ashleyconnor/* go get github.com/ashleyconnor/plexy
    go: added github.com/ashleyconnor/plexy v0.0.0-20261014015519-aa046edf7201
==> lease revoked; 5s later git gets: remote: Invalid username or token.
```

The token reads plexy and no other private repository. Public repositories aren't a useful test, because git can clone them without any token. After the lease is revoked, git refuses the token within seconds; the REST API refuses it immediately.

The two roles don't overlap. The `actions` token from [tutorial step 5](TUTORIAL.md#5-create-the-plugin-role) can't read plexy:

```
$ git ls-remote https://github.com/ashleyconnor/plexy HEAD     # with an instaboxd `actions` token
remote: Repository not found.
fatal: repository 'https://github.com/ashleyconnor/plexy/' not found
```

### Use case: release bot

**Problem:** a workflow should tag and publish a release. With the job's `GITHUB_TOKEN`, the release it creates doesn't trigger other workflows (GitHub suppresses events from `GITHUB_TOKEN`), so a `on: release` publish job never runs. A token from your App does trigger them.

```bash
vault write github-app/roles/release - <<'EOF'
{
  "installation_id": <INSTALLATION_ID>,
  "caller_repository": true,
  "bound_repository_owner_ids": [458214],
  "bound_claims": {"event_name": ["push", "workflow_dispatch"], "ref": "refs/heads/main"},
  "permissions": {"contents": "write"},
  "ttl": "10m"
}
EOF
vault policy write github-app-release - <<'EOF'
path "github-app/token/release" { capabilities = ["read"] }
EOF
```

`caller_repository` means any of your repos can release itself, and only itself. `bound_claims` means only from `main`, on a push or a manual dispatch: an App token, unlike `GITHUB_TOKEN`, starts other workflows, so a release token from a feature branch or a PR run would start your `on: release` publish job. The role checks this itself, so it holds whichever login role carries the policy.

```yaml
name: release
on:
  workflow_dispatch:
    inputs:
      version: { description: "Tag, e.g. v1.2.0", required: true }

permissions:
  id-token: write

jobs:
  release:
    runs-on: ubuntu-latest
    steps:
      - uses: hashicorp/vault-action@v4
        with:
          url: https://vault.example.com
          method: jwt
          path: jwt
          role: actions
          jwtGithubAudience: vault
          exportToken: true
          secrets: github-app/token/release token | RELEASE_TOKEN
      - run: gh release create "${{ inputs.version }}" --repo "$GITHUB_REPOSITORY" --target main --generate-notes
        env:
          GH_TOKEN: ${{ env.RELEASE_TOKEN }}
      - if: always()
        run: curl -sf -X POST -H "X-Vault-Token: $VAULT_TOKEN" "https://vault.example.com/v1/auth/token/revoke-self"
```

Run against a real App, as an instaboxd run:

```
==> minted release: repository_ids=[1166020596] permissions={'contents': 'write', 'metadata': 'read'}
==> POST /repos/ashleyconnor/instaboxd/git/refs (tag vault-tutorial-1797032600 at 0a7b591): HTTP 201
==> POST /repos/ashleyconnor/instaboxd/releases: HTTP 201 https://github.com/ashleyconnor/instaboxd/releases/tag/vault-tutorial-1797032600
==> same token, POST /repos/ashleyconnor/streamterm/releases: HTTP 403 Resource not accessible by integration
==> cleanup: DELETE release HTTP 204, DELETE tag HTTP 204
```

The token tagged and released its own repo, and was refused on another.

### Use case: open a pull request in another repo

**Problem:** a run in one repo needs to change another, e.g. instaboxd bumps a version pin in streamterm and opens a PR for review. `GITHUB_TOKEN` can't reach another repo, and a PAT can reach all of them.

This role is the opposite of `caller_repository`. The token always reaches the **target** (`repository_ids`, streamterm's ID), and only a named **source** repo may ask for it (`bound_repository_ids`):

```bash
vault write github-app/roles/cross-repo-pr - <<'EOF'
{
  "installation_id": <INSTALLATION_ID>,
  "repository_ids": [1437839292],
  "bound_repository_ids": [1166020596],
  "bound_claims": {"event_name": ["push", "workflow_dispatch"], "ref": "refs/heads/main"},
  "permissions": {"contents": "write", "pull_requests": "write"},
  "ttl": "10m"
}
EOF
vault policy write github-app-cross-repo-pr - <<'EOF'
path "github-app/token/cross-repo-pr" { capabilities = ["read"] }
EOF
```

Don't leave out `bound_claims` here. Without it, anyone who can push a branch to instaboxd could write to streamterm from that branch, even with no access to streamterm. With it, only code that has landed on instaboxd's `main` gets the token.

Steps in instaboxd's workflow (after the same `vault-action` step, with `secrets: github-app/token/cross-repo-pr token | PR_TOKEN`):

```yaml
- uses: actions/checkout@v4
  with:
    repository: ashleyconnor/streamterm
    token: ${{ env.PR_TOKEN }}
    path: streamterm
- working-directory: streamterm
  env:
    GH_TOKEN: ${{ env.PR_TOKEN }}
  run: |
    git switch -c "bump-instaboxd-${GITHUB_SHA::7}"
    echo "$GITHUB_SHA" > INSTABOXD_VERSION
    git -c user.name="instaboxd-bot" -c user.email="bot@example.com" commit -am "Bump instaboxd to ${GITHUB_SHA::7}"
    git push -u origin HEAD
    gh pr create --fill --base main
```

What the token reaches:

```
==> as a run of ashleyconnor/instaboxd
==> minted cross-repo-pr: repository_ids=[1437839292] permissions={'contents': 'write', 'metadata': 'read', 'pull_requests': 'write'}
==> GitHub lists for this token: ashleyconnor/streamterm
```

Run against a real App:

```
==> as a run of ashleyconnor/instaboxd
==> POST /repos/ashleyconnor/streamterm/git/refs (branch vault-tutorial-1797032614): HTTP 201
==> PUT /repos/ashleyconnor/streamterm/contents/.vault-tutorial on vault-tutorial-1797032614: HTTP 201
==> POST /repos/ashleyconnor/streamterm/pulls: HTTP 201 https://github.com/ashleyconnor/streamterm/pull/1
==> same token, POST /repos/ashleyconnor/instaboxd/git/refs: HTTP 403 Resource not accessible by integration
...
==> as a run of ashleyconnor/greasemonkey-scripts, read cross-repo-pr:
    refused: caller's repository_id 1061369158 is not bound to this role
==> cleanup: close PR HTTP 200, DELETE branch HTTP 204
```

The token could write to streamterm but not to the repo it was minted from, and any other repo asking for the role is refused.

### Use case: post results on a pull request

**Problem:** a check should comment its results on the PR (coverage, a plan diff, a preview URL) under your bot's name. Within a single repo `GITHUB_TOKEN` can comment too. Use this when you want the App as the author, or the same role across all your repos without granting `pull-requests: write` to every workflow.

```bash
vault write github-app/roles/commenter - <<'EOF'
{
  "installation_id": <INSTALLATION_ID>,
  "caller_repository": true,
  "bound_repository_owner_ids": [458214],
  "permissions": {"issues": "write", "pull_requests": "write"},
  "ttl": "10m"
}
EOF
vault policy write github-app-commenter - <<'EOF'
path "github-app/token/commenter" { capabilities = ["read"] }
EOF
```

```yaml
on: pull_request
# ...vault-action with: secrets: github-app/token/commenter token | COMMENT_TOKEN
      - run: gh pr comment "${{ github.event.pull_request.number }}" --body-file results.md
        env:
          GH_TOKEN: ${{ env.COMMENT_TOKEN }}
```

A `pull_request` run from a fork doesn't get `id-token: write`, so it can't log in to Vault at all. Only branches in your own repos can use this. Don't switch to `pull_request_target` to comment on fork PRs: those runs do get `id-token: write`, with your default branch as `ref`, and the everyday login role from [tutorial step 4](TUTORIAL.md#4-let-actions-runs-log-in) refuses them for that reason.

Run against a real App, as a streamterm run commenting on the PR the previous recipe opened:

```
==> as a run of ashleyconnor/streamterm (the commenter)
==> minted commenter: repository_ids=[1437839292] permissions={'issues': 'write', 'metadata': 'read', 'pull_requests': 'write'}
==> POST /repos/ashleyconnor/streamterm/issues/1/comments: HTTP 201 https://github.com/ashleyconnor/streamterm/pull/1#issuecomment-7639047612
==> same token, POST /repos/ashleyconnor/instaboxd/labels (write probe, creates nothing): HTTP 403 Resource not accessible by integration
==> cleanup: DELETE comment HTTP 204
```

### Use case: deploy from main only

**Problem:** the deploy token should only ever reach a run of `main`, never a PR or a feature branch, even if someone edits a workflow on their branch to ask for it.

Gate it at **login**, with a second JWT login role. The deploy policy is attached only there:

```bash
vault write github-app/roles/deploy - <<'EOF'
{
  "installation_id": <INSTALLATION_ID>,
  "caller_repository": true,
  "bound_repository_owner_ids": [458214],
  "permissions": {"contents": "read"},
  "ttl": "10m"
}
EOF
vault policy write github-app-deploy - <<'EOF'
path "github-app/token/deploy" { capabilities = ["read"] }
EOF
vault write auth/jwt/role/deploy - <<'EOF'
{
  "role_type": "jwt",
  "user_claim": "run_id",
  "bound_audiences": ["vault"],
  "bound_claims": {
    "repository_owner_id": ["458214"],
    "ref": "refs/heads/main",
    "event_name": ["push", "workflow_dispatch"]
  },
  "claim_mappings": {"iss": "iss", "sub": "sub", "repository": "repository",
                     "repository_id": "repository_id", "repository_owner_id": "repository_owner_id"},
  "token_policies": ["github-app-deploy"],
  "token_ttl": "10m"
}
EOF
```

The workflow uses `role: deploy` in `vault-action`. Use the permissions the deploy actually needs (`deployments`, `contents`, …), and pair it with a GitHub environment (bind the `environment` claim) if you also want required reviewers.

Run against a real App:

```
==> as a push to main of ashleyconnor/instaboxd, login role deploy:
==> minted deploy: repository_ids=[1166020596] permissions={'contents': 'read', 'metadata': 'read'}
==> as a pull_request run (ref refs/pull/7/merge):
    refused: error validating claims: claim "event_name" does not match any associated bound claim values
==> as a push to a feature branch:
    refused: error validating claims: claim "ref" does not match any associated bound claim values
==> as a push to main, everyday login role 'actions', read deploy:
    refused: permission denied
```

PR and branch runs can't even log in with the `deploy` role, and the everyday `actions` login doesn't carry the deploy policy.

### Use case: one narrow token per step

**Problem:** one workflow needs two different kinds of access. It builds `instaboxd`, which needs to read the private Go module `plexy`, and then commits a generated file to an infrastructure repo. One role with `contents=write` on both repos would work, but then the build step, with its third-party modules and tools, holds a token that can push.

Use two narrow roles instead, and give each token only to the step that needs it:

- `go-deps` (from [Pull a private Go dependency](#use-case-pull-a-private-go-dependency)): `contents=read` on plexy only.
- `infra-commit`: `contents=write` on the infrastructure repo only, and only for runs on `main`.

```bash
vault write github-app/roles/infra-commit - <<'EOF'
{
  "installation_id": <INSTALLATION_ID>,
  "repository_ids": [<INFRA_REPO_ID>],
  "bound_repository_owner_ids": [458214],
  "bound_claims": {"event_name": ["push", "workflow_dispatch"], "ref": ["refs/heads/main"]},
  "permissions": {"contents": "write"},
  "ttl": "10m"
}
EOF
vault policy write github-app-infra-commit - <<'EOF'
path "github-app/token/infra-commit" { capabilities = ["read"] }
EOF
vault write auth/jwt/role/actions role_type=jwt token_policies=github-app-actions,github-app-go-deps,github-app-infra-commit
```

`bound_claims` keeps the write token on `main` even though the everyday login role carries its policy: a run on a feature branch can still read `go-deps`, but not `infra-commit`.

#### Separate jobs (recommended)

Steps in one job share a runner, so code from one step can leave something behind (a wrapped `git`, a changed `PATH`, a git hook) that catches a later step's token. Separate jobs run on separate runners. Each job logs in on its own, and both logins carry the same `run_id`, so the run index still groups their tokens:

```yaml
name: build-and-publish
on:
  push:
    branches: [main]

permissions:
  id-token: write
  contents: read

env:
  VAULT_ADDR: https://vault.example.com

jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: hashicorp/vault-action@v4
        with:
          url: ${{ env.VAULT_ADDR }}
          method: jwt
          path: jwt
          role: actions
          jwtGithubAudience: vault
          exportToken: true
          secrets: github-app/token/go-deps token | DEPS_TOKEN
      - run: |
          git config --global url."https://x-access-token:${DEPS_TOKEN}@github.com/".insteadOf "https://github.com/"
          GOPRIVATE=github.com/ashleyconnor/* go build ./... && go run ./cmd/gen > infra.yaml
      - uses: actions/upload-artifact@v4
        with: { name: infra, path: infra.yaml }
      - if: always()
        run: curl -sf -X POST -H "X-Vault-Token: $VAULT_TOKEN" "$VAULT_ADDR/v1/auth/token/revoke-self"

  publish:
    needs: build
    runs-on: ubuntu-latest
    steps:
      - uses: actions/download-artifact@v4
        with: { name: infra }
      - uses: hashicorp/vault-action@v4
        with:
          url: ${{ env.VAULT_ADDR }}
          method: jwt
          path: jwt
          role: actions
          jwtGithubAudience: vault
          exportToken: true
          secrets: github-app/token/infra-commit token | COMMIT_TOKEN
      - run: |
          git clone "https://x-access-token:${COMMIT_TOKEN}@github.com/ashleyconnor/infra" infra
          cp infra.yaml infra/ && cd infra
          git -c user.name=github-app-bot -c user.email=github-app-bot@users.noreply.github.com commit -am "Update from ${GITHUB_REPOSITORY}@${GITHUB_SHA}"
          git push
      - if: always()
        run: curl -sf -X POST -H "X-Vault-Token: $VAULT_TOKEN" "$VAULT_ADDR/v1/auth/token/revoke-self"
```

The build job never logs in with a token that has read `infra-commit`, and the publish job runs no build code. Its only input is the artifact.

#### One job, one login

If it must be one job, fetch both tokens in one `vault-action` step, but keep them out of the environment. By default `vault-action` exports every secret as an environment variable for **all later steps**, so the build step would see `COMMIT_TOKEN` after all. With `exportEnv: false`, each token is only a step output, and you pass it to the one step that needs it:

```yaml
    steps:
      - uses: actions/checkout@v4
      - id: vault
        uses: hashicorp/vault-action@v4
        with:
          url: ${{ env.VAULT_ADDR }}
          method: jwt
          path: jwt
          role: actions
          jwtGithubAudience: vault
          exportEnv: false           # tokens only as step outputs, not env for every step
          outputToken: true          # the Vault token as an output too, for the revoke step only
          secrets: |
            github-app/token/go-deps token | DEPS_TOKEN ;
            github-app/token/infra-commit token | COMMIT_TOKEN
      - name: build
        env:
          DEPS_TOKEN: ${{ steps.vault.outputs.DEPS_TOKEN }}
        run: |
          git config --global url."https://x-access-token:${DEPS_TOKEN}@github.com/".insteadOf "https://github.com/"
          go build ./... && go run ./cmd/gen > infra.yaml
          git config --global --unset-all url."https://x-access-token:${DEPS_TOKEN}@github.com/".insteadOf
      - name: publish
        env:
          COMMIT_TOKEN: ${{ steps.vault.outputs.COMMIT_TOKEN }}
        run: |
          git clone "https://x-access-token:${COMMIT_TOKEN}@github.com/ashleyconnor/infra" infra
          cp infra.yaml infra/ && cd infra
          git -c user.name=github-app-bot -c user.email=github-app-bot@users.noreply.github.com commit -am "Update from ${GITHUB_REPOSITORY}@${GITHUB_SHA}"
          git push
      - if: always()
        env:
          VAULT_TOKEN: ${{ steps.vault.outputs.vault_token }}
        run: curl -sf -X POST -H "X-Vault-Token: $VAULT_TOKEN" "$VAULT_ADDR/v1/auth/token/revoke-self"
```

Don't use `exportToken: true` here. The Vault token can read both roles, so a build step that saw `VAULT_TOKEN` could mint its own `infra-commit` token. And keep in mind that this layout keeps the write token out of the build step's environment, but it isn't a sandbox: build code that tampers with the runner can still reach the publish step. Prefer separate jobs when the build runs code you don't control.

#### Revoking both

Both tokens are indexed under the run, whichever layout you use, so one revoke deletes both at GitHub and closes the run:

```
$ vault write -f github-app/runs/<run_id>/revoke
Key        Value
---        -----
revoked    2
run_id     <run_id>
```

The [webhook relay](#run-the-webhook-relay-backstop) does the same when the run completes.

Checked in a real Vault by `integration/pertoken_test.go`:

```
go-deps: repository_ids [12] permissions map[contents:read]
infra-commit: repository_ids [13] permissions map[contents:write]
runs/883001/revoke: revoked 2, both tokens now refused by GitHub
feature-branch run, token/infra-commit: refused (caller's ref "refs/heads/feature" is not allowed by this role's bound_claims)
```

It also checks that two jobs of the same run, each with its own login, are revoked together.

### Use case: kill switch

**Problem:** a token may have leaked (through a compromised dependency, or a log that printed it), or a run is misbehaving. You need GitHub to reject every token the run holds immediately, rather than when they expire.

No role is needed. An operator token with `update` on `github-app/runs/+/revoke` (or `sudo` on `sys/leases/revoke-prefix` for the big switch) is enough.

One run, every token it was issued, across roles:

```
$ vault list github-app/runs
Keys
----
91797032569

$ vault write -f github-app/runs/91797032569/revoke
Key        Value
---        -----
revoked    2
run_id     91797032569
```

Both tokens (one `actions`, one `release`) answered HTTP 401 at GitHub straight after. Find the run ID in the Actions URL (`.../actions/runs/<run_id>`) or in `vault list github-app/runs`.

The revoke also **closes** the run. Its Vault token may still be valid, but it can't mint any more GitHub tokens. Without `run_attempt` the whole run is closed for good. With `run_attempt=N`, only attempts up to N are revoked and closed, so a re-run (attempt N+1) still works.

Everything the mount has issued:

```
$ vault lease revoke -prefix github-app/token/
All revocation operations queued successfully!
```

Three tokens from three runs all answered 401 within three seconds. To stop new tokens too, delete the role (`vault delete github-app/roles/<role>`) or the policy, or uninstall the App from the repo.

## Revoke tokens early

A GitHub token minted by the plugin stops working at the first of these:

| Limit | Set by | In the tutorial |
| --- | --- | --- |
| GitHub's expiry | GitHub, fixed | 1 hour |
| The lease on the token | the plugin role's `ttl` | 10 minutes |
| The Vault token that minted it | the login role's `token_ttl` | 10 minutes |

The last two need no action from the workflow. When a lease or a Vault token expires, Vault revokes it, and the plugin deletes the GitHub token through GitHub's API. So a job that ends without revoking anything leaves its token usable for at most 10 minutes, not an hour. (If GitHub can't be reached, Vault keeps the lease and retries the delete.) Lower both TTLs to shorten that window, keeping them longer than your longest job.

To end a token sooner, revoke it explicitly. All three of these delete the token at GitHub:

```bash
vault lease revoke github-app/token/actions/WgtpbvDrSzuKiz66jCSEhd49  # one lease
vault token revoke -self                                         # as the run: its token and all its leases
vault write -f github-app/runs/<run_id>/revoke                        # every token a run was issued
```

The plugin indexes tokens by run (from `user_claim=run_id`), without storing token values:

```
$ vault list github-app/runs
Keys
----
179703054621669

$ vault read github-app/runs/179703054621669
Key       Value
---       -----
run_id    179703054621669
tokens    [map[expires_at:2026-12-12T00:09:07Z id:4b3ce435bc3b6ff96305c0ad1b36cf8c issued_at:2026-12-11T23:09:07Z role:actions]]

$ vault write -f github-app/runs/179703054621669/revoke
Key        Value
---        -----
revoked    1
run_id     179703054621669
```

After each of these, GitHub answers 401 for the token. On REST and GraphQL that is immediate; Git operations may take a few seconds (see `docs/REFERENCES.md`).

A run revoke also closes the run, so its Vault token can't mint again (see the kill switch above). `vault read github-app/runs/<run_id>` shows `closed_through_attempt` once it has been closed. Closures are kept for 35 days, longer than GitHub lets you re-run.

## Run the webhook relay (backstop)

If a job is cancelled or its runner dies, the revoke step never runs. `github-app-webhook-relay` closes that gap. It receives GitHub's `workflow_run` webhook, checks its signature, and on `completed` revokes and closes the attempt that completed (the event's `run_attempt`). A re-run of the same run keeps working, and a late or replayed event for an older attempt leaves it alone.

GitHub doesn't redeliver a failed webhook by itself, so the relay retries a failed revoke in the background (after 10 s, 1 m, 4 m and 15 m) and answers GitHub 202. It remembers delivery IDs for a day, so a redelivery isn't acted on twice. It reads at most 1 MB before checking the signature and handles 32 deliveries at a time.

Give it a token that can do nothing else:

```bash
vault policy write github-app-relay - <<'EOF'
path "github-app/runs/+/revoke" { capabilities = ["update"] }
EOF
vault token create -policy=github-app-relay -period=24h -orphan
```

Run it with:

| Variable                    | Meaning                                            |
| --------------------------- | -------------------------------------------------- |
| `GITHUB_WEBHOOK_SECRET`     | The App's webhook secret (required).               |
| `VAULT_ADDR`, `VAULT_TOKEN` | Vault and the relay's revoke-only token.           |
| `GITHUB_APP_MOUNT`          | Mount path, default `github-app`.                  |
| `LISTEN_ADDR`               | Default `:8080`. Serves `/webhook` and `/healthz`. |
| `METRICS_LISTEN_ADDR`       | Off by default. Serves [metrics](#relay-metrics) at `/metrics` on this separate address, such as `:9090`. |

```bash
make build
GITHUB_WEBHOOK_SECRET=... VAULT_ADDR=https://vault.example.com VAULT_TOKEN=... bin/github-app-webhook-relay
```

Then point the App's webhook URL at `https://<relay-host>/webhook` and subscribe it to **Workflow run** events (in the App settings from [tutorial step 1](TUTORIAL.md#1-create-a-github-app); set a webhook secret and tick **Active**). The relay itself speaks plain HTTP: put TLS in front of it (a load balancer or reverse proxy).

To deploy it with Terraform, with the GitHub webhook and a Vault auth role instead of a static token, see [`examples/terraform`](../examples/terraform/README.md). It has two versions: AWS Lambda, where a receiver function queues runs on SQS for a worker function to revoke (`cmd/github-app-webhook-relay-lambda`), and ECS Fargate, which runs this server.

## Tighter scoping: one login role per trust level

The [tutorial](TUTORIAL.md) setup has one login role, and every run that gets in can read the same roles. That's fine for read-mostly roles. When some roles can write (release, deploy), split the login by **how much you trust the run**, and give each level only the policy it needs:

| Trust level | Login role       | Who gets in                                    | Plugin role | Token can              |
| ----------- | ---------------- | ---------------------------------------------- | ----------- | ---------------------- |
| PR          | `actions-pr`     | `pull_request` runs from your own branches     | `pr`        | read code and PRs      |
| main        | `actions-main`   | pushes and manual runs on `main`               | `release`   | push tags and releases |
| deploy      | `actions-deploy` | jobs on `main` in the `production` environment | `deploy`    | create deployments     |

Each login role binds the claims that define its level, and attaches one plain policy for one plugin role. Each plugin role binds the same claims again with `bound_claims`, so a policy attached to the wrong login role by mistake still can't hand out its token.

### The plugin roles

```bash
vault write github-app/roles/pr - <<'EOF'
{
  "installation_id": <INSTALLATION_ID>,
  "caller_repository": true,
  "bound_repository_owner_ids": [458214],
  "bound_claims": {"event_name": ["pull_request"]},
  "permissions": {"contents": "read", "pull_requests": "read"},
  "ttl": "10m"
}
EOF
vault write github-app/roles/release - <<'EOF'
{
  "installation_id": <INSTALLATION_ID>,
  "caller_repository": true,
  "bound_repository_owner_ids": [458214],
  "bound_claims": {"event_name": ["push", "workflow_dispatch"], "ref": ["refs/heads/main"]},
  "permissions": {"contents": "write"},
  "ttl": "10m"
}
EOF
vault write github-app/roles/deploy - <<'EOF'
{
  "installation_id": <INSTALLATION_ID>,
  "caller_repository": true,
  "bound_repository_owner_ids": [458214],
  "bound_claims": {"environment": ["production"], "ref": ["refs/heads/main"]},
  "permissions": {"contents": "read", "deployments": "write"},
  "ttl": "10m"
}
EOF
```

### One plain policy per plugin role

```bash
vault policy write github-app-pr - <<'EOF'
path "github-app/token/pr" { capabilities = ["read"] }
EOF
vault policy write github-app-release - <<'EOF'
path "github-app/token/release" { capabilities = ["read"] }
EOF
vault policy write github-app-deploy - <<'EOF'
path "github-app/token/deploy" { capabilities = ["read"] }
EOF
```

### One login role per trust level

These are the tutorial's login role with a different `bound_claims` and `token_policies` in each:

```bash
vault write auth/jwt/role/actions-pr - <<'EOF'
{
  "role_type": "jwt",
  "user_claim": "run_id",
  "bound_audiences": ["vault"],
  "bound_claims": {"repository_owner_id": ["458214"], "event_name": ["pull_request"]},
  "claim_mappings": {
    "iss": "iss", "sub": "sub", "repository": "repository",
    "repository_id": "repository_id", "repository_owner_id": "repository_owner_id",
    "run_id": "run_id", "run_attempt": "run_attempt", "ref": "ref",
    "event_name": "event_name", "environment": "environment"
  },
  "token_policies": ["github-app-pr"],
  "token_ttl": "10m"
}
EOF
vault write auth/jwt/role/actions-main - <<'EOF'
{
  "role_type": "jwt",
  "user_claim": "run_id",
  "bound_audiences": ["vault"],
  "bound_claims": {"repository_owner_id": ["458214"], "ref": ["refs/heads/main"], "event_name": ["push", "workflow_dispatch"]},
  "claim_mappings": {
    "iss": "iss", "sub": "sub", "repository": "repository",
    "repository_id": "repository_id", "repository_owner_id": "repository_owner_id",
    "run_id": "run_id", "run_attempt": "run_attempt", "ref": "ref",
    "event_name": "event_name", "environment": "environment"
  },
  "token_policies": ["github-app-release"],
  "token_ttl": "10m"
}
EOF
vault write auth/jwt/role/actions-deploy - <<'EOF'
{
  "role_type": "jwt",
  "user_claim": "run_id",
  "bound_audiences": ["vault"],
  "bound_claims": {"repository_owner_id": ["458214"], "ref": ["refs/heads/main"], "environment": ["production"]},
  "claim_mappings": {
    "iss": "iss", "sub": "sub", "repository": "repository",
    "repository_id": "repository_id", "repository_owner_id": "repository_owner_id",
    "run_id": "run_id", "run_attempt": "run_attempt", "ref": "ref",
    "event_name": "event_name", "environment": "environment"
  },
  "token_policies": ["github-app-deploy"],
  "token_ttl": "10m"
}
EOF
```

A few things to know about the claims:

- `actions-pr` only sees `pull_request` runs from branches in your own repos. Fork PRs get no OIDC token, and `pull_request_target` is a different `event_name`, so neither gets in.
- `environment` is only in the token when the job names one (`environment: production`). Add required reviewers or a branch rule to the environment in the repo's settings, and the deploy token waits for them: the job doesn't start, so it can't log in, until someone approves.
- `ref` for a `pull_request` run is `refs/pull/<n>/merge`, which is why `actions-pr` doesn't bind it.

### In the workflow

Each job picks the login role for its level, and reads the one plugin role that login carries:

```yaml
jobs:
  test: # on: pull_request
    steps:
      - uses: hashicorp/vault-action@v4
        with:
          url: https://vault.example.com
          method: jwt
          path: jwt
          role: actions-pr
          jwtGithubAudience: vault
          secrets: github-app/token/pr token | GH_TOKEN
  release: # on: push to main
    steps:
      - uses: hashicorp/vault-action@v4
        with:
          url: https://vault.example.com
          method: jwt
          path: jwt
          role: actions-main
          jwtGithubAudience: vault
          secrets: github-app/token/release token | GH_TOKEN
  deploy:
    environment: production
    steps:
      - uses: hashicorp/vault-action@v4
        with:
          url: https://vault.example.com
          method: jwt
          path: jwt
          role: actions-deploy
          jwtGithubAudience: vault
          secrets: github-app/token/deploy token | GH_TOKEN
```

### What each run gets

From the integration tests (`integration/trustlevels_test.go`), which build exactly this setup in a real Vault:

| Run                                | `actions-pr` | `actions-main` | `actions-deploy` |
| ---------------------------------- | ------------ | -------------- | ---------------- |
| `pull_request` from a branch       | logs in      | refused        | refused          |
| `pull_request_target`              | refused      | refused        | refused          |
| push to a feature branch           | refused      | refused        | refused          |
| push to `main`                     | refused      | logs in        | refused          |
| `main` in `production` environment | refused      | refused        | logs in          |

Once logged in, each run reads only its own plugin role, and its token reaches only its own repo:

```
PR run, token/pr: permissions map[contents:read pull_requests:read], repository_ids [2000]
PR run, token/release: refused (permission denied)
main run, token/release: permissions map[contents:write], repository_ids [2000]
main run, token/deploy: refused (permission denied)
deploy run, token/deploy: permissions map[contents:read deployments:write], repository_ids [2000]
```

And the second check, with the release policy attached to `actions-pr` by mistake:

```
PR run with the release policy by mistake: refused (caller's event_name "pull_request" is not allowed by this role's bound_claims)
```

### Other tools

You can combine these with the login roles above. A run only gets what every layer allows.

- **Templated policies.** Any claim in `claim_mappings` becomes alias metadata, and a policy can put it in a path. [Different permissions per repo](#different-permissions-per-repo) does this per repository (`github-app/token/repo-{{identity.entity.aliases.<accessor>.metadata.repository_id}}`), and the same works for `environment` or `repository_owner_id` if you name roles after them.
- **Identity groups.** Set `groups_claim` on a login role to a claim, and Vault makes the run a member of the external group whose alias matches that claim's value. With `"groups_claim": "repository_id"`, a group `release-repos` with one group alias per repository ID, and the `github-app-release` policy on the group, you add or remove repos from release by editing the group's aliases, not the policies or roles. Groups have to match on a claim: each run is a new entity (`user_claim=run_id`), so adding entities to a group by hand doesn't work.

  ```bash
  ACCESSOR=$(vault auth list -format=json | jq -r '."jwt/".accessor')
  vault write auth/jwt/role/actions-main role_type=jwt groups_claim=repository_id
  GID=$(vault write -field=id identity/group name=release-repos type=external policies=github-app-release)
  vault write identity/group-alias name=1166020596 mount_accessor=$ACCESSOR canonical_id=$GID   # instaboxd
  ```

  `integration/trustlevels_test.go` checks that a repo with a group alias reads `token/release` and a repo without one is denied.

- **Sentinel** (Vault Enterprise only). Endpoint-governing policies (EGPs) on `github-app/token/*` can check any request or identity attribute, such as a claim in alias metadata or the time of day, for example to refuse deploy tokens outside working hours. Community Edition has no equivalent: use the plugin role's `bound_claims` for claim checks.

## Different permissions per repo

The shared role gives every repo the same permissions. If some repos need more (say, one deploy repo needs `contents=write`), give each repo its own role and let a templated policy pick it. This costs one role per repo, so use it only for the repos that need it. Most setups keep the shared role for everything else.

Name each role after the repo's ID:

```bash
vault write github-app/roles/repo-1166020596 - <<'EOF'
{
  "installation_id": <INSTALLATION_ID>,
  "caller_repository": true,
  "bound_repository_owner_ids": [458214],
  "permissions": {"metadata": "read", "contents": "write"},
  "ttl": "10m"
}
EOF
```

Vault fills in policy templates before the request reaches the plugin. This policy lets each run read only the role named after its own repository ID. Templates name the auth mount by its **accessor**, not its path:

```bash
ACCESSOR=$(vault auth list -format=json | jq -r '."jwt/".accessor')
vault policy write github-app-per-repo - <<EOF
path "github-app/token/repo-{{identity.entity.aliases.${ACCESSOR}.metadata.repository_id}}" {
  capabilities = ["read"]
}
EOF
```

Which gives, for example:

```
path "github-app/token/repo-{{identity.entity.aliases.auth_jwt_2e1ccc09.metadata.repository_id}}" {
  capabilities = ["read"]
}
```

Use `repository_id`, not `repository`: `owner/name` contains a slash, which a role name can't, and the ID stays the same if the repo is renamed. Add `github-app-per-repo` to the login role's `token_policies` next to `github-app-actions`, and those repos' workflows read `github-app/token/repo-${{ github.repository_id }}`.

Here Vault itself refuses a run's request for another repo's role. A streamterm run asking for instaboxd's:

```
$ vault read github-app/token/repo-1166020596
Error reading github-app/token/repo-1166020596: Error making API request.

URL: GET http://127.0.0.1:8200/v1/github-app/token/repo-1166020596
Code: 403. Errors:

* 1 error occurred:
	* permission denied
```

To try it locally, run `GITHUB_APP_DEV_MODE=per-repo make dev-up`. It creates a `repo-<id>` role for every repo in the installation and the templated policy, and `dev-as-repo` adds a Vault column:

```
REPO                                 VAULT repo-<id>    IN SCOPE   POST empty label
ashleyconnor/greasemonkey-scripts    denied             no         403
ashleyconnor/instaboxd               allowed (own)      yes        422
ashleyconnor/streamterm              denied             no         403
```

Run `make dev-up` without the variable to go back to the shared role.

## Plugin configuration

### The config

```
$ vault read github-app/config
Key                        Value
---                        -----
app_id                     <APP_ID>
base_url                   n/a
issuer_mode                enforce
key_ids                    [fc3e81c5a41fd93e]
private_key_fingerprint    /D6BxpB/TZ4hNQ+Lros9FfRV42ebKkwxRnMfcS8EKxM=
trusted_auth_mounts        [auth_jwt_5c9e01d2]
trusted_issuers            []
```

The private keys are write-only. `private_key_fingerprint` is the primary key's, as GitHub shows it in the App settings. Writing `private_key` to `config` replaces every key; [key rotation](#key-rotation) adds and removes keys one at a time.

### Trusted auth mounts

Any JWT or OIDC auth mount can copy any value onto a Vault identity through its `claim_mappings`. So the plugin reads a GitHub identity only from the mounts listed in `trusted_auth_mounts`, by accessor. Until a mount is listed, roles that check the caller refuse everyone with `auth mount ... is not in trusted_auth_mounts` (or `trusted_auth_mounts is empty`), and the error names the accessor to add.

### Issuer allowlist

Optionally, refuse any caller whose token wasn't issued by GitHub Actions. Turn it on once logins work: with it on, callers with no JWT identity, including the root token, can no longer mint.

```bash
vault write github-app/config trusted_issuers=https://token.actions.githubusercontent.com
```

```
$ vault read github-app/token/dev          # as root, with the allowlist on
* caller has no JWT identity, so its issuer cannot be checked
```

Set `issuer_mode=audit` to log and warn instead of refusing while you roll it out. This is a second check, not the main one: the `iss` it compares is just another claim copied onto the identity, so `trusted_auth_mounts` is what decides whose logins count.

### GitHub Enterprise Server

Set `base_url` to your server's API URL (https only). Whoever controls `base_url` receives the App's signing JWT, so changing it later needs `private_key` in the same write.

### Why the login role looks like this

- **Bind IDs, not names.** `repository_owner_id` and `repository_id` can't be renamed or re-registered by someone else; names can.
- **Leave out `pull_request_target`, `workflow_run` and `issue_comment`.** They run in your repo's trusted context on behalf of someone else. They get `id-token: write` even when a fork's pull request started them, their `ref` is your default branch, and a workflow that checks out the PR's code hands that code a Vault login. If you need one, give it its own login role with only the policy it needs.
- **`user_claim` must be `run_id`.** The plugin groups a run's tokens by it, so it can revoke them together. It refuses an identity whose alias name isn't a run ID: with a shared claim (such as `repository`), every login would overwrite the claims an older Vault token is judged on.
- **`claim_mappings` must include the claims your roles check**, plus `run_id` and `run_attempt`.

A run from another owner can't log in:

```
$ vault write auth/jwt/login role=actions jwt=<token from someone-else/their-repo>
* error validating claims: claim "repository_owner_id" does not match any associated bound claim values
```

### Role checks at write time

The plugin checks a role against the installation when you write it, so a mistake fails straight away, not at the first token request:

```
$ vault write github-app/roles/bad installation_id=<INSTALLATION_ID> allow_all_repositories=true permissions=administration=write
* installation <INSTALLATION_ID> does not grant the App: administration=write (not granted to the installation)

$ vault write github-app/roles/deps installation_id=<INSTALLATION_ID> repository_ids=943714310,1 permissions=contents=read
* installation <INSTALLATION_ID> can't reach repository_ids 1: install the App on them, or check they weren't deleted or transferred

$ vault write github-app/roles/deps installation_id=<INSTALLATION_ID> permissions=contents=read
* set repository_ids, set caller_repository=true, or explicitly set allow_all_repositories=true
```

### Role fields

Roles take repository IDs only, never names.

| Field                         | Effect                                                                                                                         |
| ----------------------------- | ------------------------------------------------------------------------------------------------------------------------------ |
| `installation_id`             | The App installation that mints the token. Set this or `installation_lookup`.                                                  |
| `installation_lookup=true`    | Find the installation when a token is asked for, instead of pinning it. See [Installation lookup](#installation-lookup).        |
| `installation_owner_id`       | With `installation_lookup`: the numeric ID of the user or organization whose installation to use. Not for `caller_repository`. |
| `permissions`                 | The token's permissions, e.g. `{"contents": "read"}`. Required, and checked against what the installation granted.             |
| `caller_repository=true`      | The token reaches only the calling run's repository. Needs `bound_repository_owner_ids`.                                       |
| `repository_ids`              | A fixed list of repos for the token, whoever asks. Checked against the installation.                                           |
| `allow_all_repositories=true` | Every repo in the installation. Must be set explicitly.                                                                        |
| `bound_repository_owner_ids`  | Only callers from these owners may use the role.                                                                               |
| `bound_repository_ids`        | Only callers from these repos may use the role.                                                                                |
| `bound_subjects`              | Glob patterns for the caller's `sub`, e.g. `repo:ashleyconnor/*:ref:refs/heads/main`.                                          |
| `bound_claims`                | Allowed values for any mapped claim, e.g. `{"event_name": ["push"], "ref": "refs/heads/main"}`. `*` is a glob. Use it on roles that write. |
| `ttl`                         | Lease TTL, at most 1h (GitHub's limit). Unset or `0` uses the mount's default lease TTL (`vault secrets tune -default-lease-ttl`), still capped at 1h. |

### Installation lookup

A role names its installation in one of two ways:

- **`installation_id`** pins it. If the App is uninstalled and installed again, the account gets a new installation ID, and the role fails until you update it. Nothing changes without you.
- **`installation_lookup=true`** finds it when a token is asked for. The plugin lists the App's installations (`GET /app/installations`) and takes the one on the account, matched by numeric account ID, never by name. A reinstall is picked up without changing the role.

```bash
# The organization's installation, for fixed repositories:
vault write github-app/roles/release installation_lookup=true installation_owner_id=<ORG_ID> \
  repository_ids=<REPO_ID> permissions=contents=write

# Each run's own owner, so one role serves every account in bound_repository_owner_ids:
vault write github-app/roles/actions installation_lookup=true caller_repository=true \
  bound_repository_owner_ids=<OWNER_ID>,<OTHER_OWNER_ID> permissions=issues=write
```

For a `caller_repository` role, the account is the caller's `repository_owner_id` claim, after `bound_repository_owner_ids` has accepted it. The installation is looked up per owner and kept for 5 minutes. If GitHub then says that installation is gone, the plugin looks it up again once.

The trade-off: with a lookup, the plugin trusts whatever installation of the App is on that account now. Whoever administers the account (an organization owner) can uninstall and reinstall it with other repositories, and the role follows. A pinned `installation_id` trusts only the installation you checked. Use lookup for accounts whose owners you trust, and pin roles that write to sensitive repositories.

When a role with `installation_owner_id` is written, its permissions and `repository_ids` are checked against the installation found then. A `caller_repository` lookup role can't be checked until a run calls, so the write warns instead.

### A successful token response

A streamterm run reading the role (token values redacted here):

```json
{
  "lease_id": "github-app/token/actions/WgtpbvDrSzuKiz66jCSEhd49",
  "lease_duration": 600,
  "renewable": false,
  "data": {
    "expires_at": "2026-12-12T00:08:56Z",
    "permissions": { "issues": "write", "metadata": "read" },
    "repository_ids": [1437839292],
    "run_id": "179703053519174",
    "token": "ghs_REDACTED",
    "token_sha256": "REDACTED"
  }
}
```

`token_sha256` is the base64 SHA-256 of the token, the same form GitHub's audit log records as `hashed_token`. It lets you trace a GitHub action back to a Vault lease ([Operate it](#operate-it)).

## Install and upgrade

Release binaries carry their version, and Vault requires it to match the version you register. To build your own for a Linux server from a Mac, stamp the version in the same way:

```bash
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build \
  -ldflags "-X github.com/ashleyconnor/vault-plugin-secrets-github-app/internal/version.Version=v0.1.0" \
  -o bin/vault-plugin-secrets-github-app ./cmd/vault-plugin-secrets-github-app
```

Check the running version with `vault secrets list -detailed | grep github-app`.

To upgrade, register the new build under its new version, pin the mount to it, and reload:

```bash
vault plugin register -sha256="$NEW_SHA256" -version=v0.2.0 secret vault-plugin-secrets-github-app
vault secrets tune -plugin-version=v0.2.0 github-app
vault plugin reload -plugin=vault-plugin-secrets-github-app
```

`vault plugin reload -mounts=github-app` returns 404 on Vault 1.21. Reload by plugin name instead.

## The local dev setup

`make dev-up` runs tutorial steps 2 to 6 against a Vault in Docker, using your real App. It needs `GITHUB_APP_ID`, `GITHUB_APP_INSTALLATION_ID` and `GITHUB_APP_PRIVATE_KEY_BASE64`, and enables JWT auth at `jwt-local/` with a local signing key in place of GitHub's. `make dev-as-repo REPO=owner/name` logs in as an Actions run of that repo, with no root token.

`dev/vault-dev.sh` lists its other commands and optional variables at the top. `dev/use-cases.sh` runs the use cases above against your App.

## Operate it

- **Role usage**: `vault read github-app/report/roles` shows each role's issue count, last use and last error, and lists stale and failing roles. Change the stale threshold with `stale_after`.
- **Key rotation**: see [below](#key-rotation).
- **Audit tracing**: to make `token_sha256` searchable in Vault's audit log, exempt it from HMAC:
  ```bash
  vault secrets tune -audit-non-hmac-response-keys=token_sha256 github-app
  ```
  Match it against `hashed_token` in GitHub's audit log.
- **GitHub traffic**: requests carry `User-Agent: vault-plugin-secrets-github-app/<version>`.

### Key rotation

The plugin holds up to 25 App keys, as GitHub does. The first is the primary and signs every App JWT. If GitHub answers 401 to it, the plugin tries the others in order and logs a warning naming the key that worked. So a key deleted at GitHub before it is removed from Vault costs one extra request, not an outage.

```bash
# 1. Generate a new key in the App settings, then make it primary. GitHub must accept it.
vault write github-app/config/rotate private_key=@new.pem
# 2. Delete the old key in the App settings, then here.
vault list github-app/config/keys
vault delete github-app/config/keys/<old key_id>
```

Other operations:

| Command | Does |
| --- | --- |
| `vault read github-app/config/keys` | Each key's `key_id`, `fingerprint` (as GitHub shows it) and whether it is primary. |
| `vault write github-app/config/keys private_key=@k.pem` | Adds a key GitHub accepts, last. `primary=true` adds it first. |
| `vault write -f github-app/config/keys/<key_id>/promote` | Makes a key the primary. |
| `vault delete github-app/config/keys/<key_id>` | Removes a key. The last key can't be removed. |

Reads never return key material. A build older than this one reads only the primary key, so a downgrade keeps working without the fallback.

## Metrics

The plugin records its metrics with OpenTelemetry. Read them in either of two ways:

- **Scrape** `github-app/metrics`. It serves the mount's metrics in the Prometheus text format (OpenMetrics), which Prometheus, the OpenTelemetry Collector's `prometheus` receiver, Datadog, Grafana Alloy and other scrapers read.
- **Push** over OTLP, by setting the standard `OTEL_EXPORTER_OTLP_*` variables when you register the plugin.

Vault's own `telemetry` stanza and `sys/metrics` can't carry these metrics. The plugin runs as a separate process, and Vault only reports metrics from its own process. Vault does still report each mount's request timings (`vault.route.*`) and lease counts (`vault.expire.*`, `vault.secret.lease.creation`), so the plugin doesn't repeat them.

### Scrape

The path needs a token that can read it, as `sys/metrics` does:

```bash
vault policy write github-app-metrics - <<'EOF'
path "github-app/metrics" { capabilities = ["read"] }
EOF
vault token create -policy=github-app-metrics -period=24h -orphan
```

```yaml
# prometheus.yml
scrape_configs:
  - job_name: vault-github-app
    metrics_path: /v1/github-app/metrics
    scheme: https
    authorization:
      credentials_file: /etc/prometheus/vault-github-app-token
    static_configs:
      - targets: ["vault.example.com:8200"] # reaches the active node
```

Vault standbys forward requests to the active node, so the active node's plugin process issues the tokens and also answers a scrape sent to any node. Scrape one address that reaches the active node, such as the cluster's load balancer, not every node: scraping each node would count the same series once per node. With Vault Enterprise performance standbys, which serve reads themselves, scrape every node, since each counts what it served. After a failover or a plugin reload the counters start again from zero, which `rate()` and `increase()` handle.

A mount's path returns only that mount's series. With several mounts, scrape each one.

### Push over OTLP

Nothing is pushed unless an OTLP endpoint is set. Pass the variables at registration:

```bash
vault plugin register -sha256=<sha> -version=<version> \
  -env=OTEL_EXPORTER_OTLP_ENDPOINT=https://otel-collector.example.com:4318 \
  -env=OTEL_EXPORTER_OTLP_HEADERS=authorization=Bearer%20<token> \
  secret vault-plugin-secrets-github-app
vault plugin reload -plugin=vault-plugin-secrets-github-app
```

| Variable | Meaning |
| --- | --- |
| `OTEL_EXPORTER_OTLP_ENDPOINT` or `OTEL_EXPORTER_OTLP_METRICS_ENDPOINT` | Turns pushing on. |
| `OTEL_EXPORTER_OTLP_PROTOCOL` | `http/protobuf` (default) or `grpc`. |
| `OTEL_METRICS_EXPORTER` | `none` turns pushing off again. `otlp` is the only other value accepted. |
| `OTEL_METRIC_EXPORT_INTERVAL` | Milliseconds between pushes, default 60000. |
| `OTEL_SERVICE_NAME`, `OTEL_RESOURCE_ATTRIBUTES` | Default `service.name` is `vault-plugin-secrets-github-app`. Add `host.name` or a node name here to tell Vault nodes apart. |

The exporter also reads the other standard variables, such as `OTEL_EXPORTER_OTLP_HEADERS`, `_CERTIFICATE` and `_TIMEOUT`. If the settings are invalid, the plugin logs an error and runs without metrics. It still issues tokens. The scrape path keeps working while pushing is on.

### What is recorded

The names below are the OpenTelemetry ones. Prometheus names use `_` for `.`, and add `_total` to counters and the unit to the others, as in `github_app_tokens_issued_total` and `github_app_api_request_duration_seconds`. Every series has a `mount` attribute. On Vault Enterprise, `mount` is the full path including the namespace, such as `team-a/github-app`, because that is the mount point Vault gives the plugin. So mounts with the same name in different namespaces get separate series. No attribute holds a repository, run ID or token, so the number of series stays small.

| Metric | Type | Attributes | Counts |
| --- | --- | --- | --- |
| `github_app.tokens.issued` | counter | `role` | Tokens handed out. |
| `github_app.tokens.denied` | counter | `role`, `reason` | Refused token requests. `reason` is `issuer`, `unknown_role`, `caller_not_allowed`, `run_closed`, `installation_not_found`, `github_error` or `internal_error`. `role` is empty for `issuer` and `unknown_role`, so a caller can't make up role names to add series. |
| `github_app.tokens.revoked` | counter | `trigger`, `result` | Token deletions at GitHub. `trigger` is `lease` (Vault revoked the lease), `run` (`runs/<run_id>/revoke`) or `cleanup` (a token minted but not handed out). `result` is `success` or `failure`. |
| `github_app.api.request.duration` | histogram, s | `endpoint`, `http.response.status_code`, `error.type` | Every GitHub API call. `error.type` is the status for 4xx and 5xx, or `timeout`, `canceled` or `transport` when there was no response. |
| `github_app.ratelimit.remaining`, `.limit` | gauge | `bucket`, `installation_id`, `resource` | GitHub's `X-RateLimit-*` headers from the last response. `bucket` is `app` for calls signed with the App JWT, or `installation` for calls made with an installation token, which also set `installation_id`. |
| `github_app.ratelimit.reset` | gauge, s | as above | When the window resets, as Unix time. |
| `github_app.jwt.sign_failures` | counter | | App JWTs that couldn't be signed, such as from an unreadable key. A key GitHub rejects shows as `http.response.status_code=401` instead. |
| `github_app.installation.lookups` | counter | `result` | Installation lookups for `installation_lookup` roles: `cache_hit`, `found`, `not_found`, `stale` (a cached installation GitHub no longer knows, such as after a reinstall) or `error`. |

The endpoints are `create_installation_token`, `delete_installation_token`, `get_app`, `get_installation`, `list_installations` and `list_installation_repositories`.

### Relay metrics

The relay (`github-app-webhook-relay`) serves its metrics at `/metrics` on `METRICS_LISTEN_ADDR`. That is a separate address from the webhook, which faces GitHub. It pushes over OTLP when the same `OTEL_*` variables are set. Its default `service.name` is `github-app-webhook-relay`.

| Metric | Type | Attributes | Counts |
| --- | --- | --- | --- |
| `github_app_relay.deliveries` | counter | `event`, `result` | Deliveries answered. `event` is `workflow_run`, `ping`, `other` or `none`. `result` is `revoked`, `retrying`, `retry_queue_full`, `queued`, `queue_failed`, `duplicate`, `ignored`, `bad_signature`, `bad_request`, `too_large` or `busy`. |
| `github_app_relay.revokes` | counter | `attempt`, `result` | Calls to `runs/<run_id>/revoke`. `attempt` is `first` or `retry`. |
| `github_app_relay.retry_queue` | gauge | | Failed revokes waiting for a background retry. |

The Lambda relay doesn't record these metrics. Use CloudWatch instead: errors on the receiver function, and the depth of the dead-letter queue for the worker.

### Alerts worth having

| Alert | PromQL |
| --- | --- |
| Rate limit under 10% | `github_app_ratelimit_remaining / github_app_ratelimit_limit < 0.1` |
| GitHub rejects the App key | `increase(github_app_api_request_duration_seconds_count{http_response_status_code="401",endpoint!="delete_installation_token"}[10m]) > 0` |
| Key can't be used at all | `increase(github_app_jwt_sign_failures_total[10m]) > 0` |
| GitHub errors | `sum by (mount) (rate(github_app_api_request_duration_seconds_count{error_type=~"5..\|timeout\|transport"}[5m])) > 0` |
| Tokens not deleted | `increase(github_app_tokens_revoked_total{result="failure"}[15m]) > 0` |
| Missing installation | `increase(github_app_tokens_denied_total{reason="installation_not_found"}[15m]) > 0` |
| Runaway workflow | `sum by (mount, role) (rate(github_app_tokens_issued_total[5m])) > <your normal rate>` |
| Relay can't revoke | `increase(github_app_relay_deliveries_total{result=~"retry_queue_full\|queue_failed"}[15m]) > 0`, or `github_app_relay_retry_queue > 0` for 30m |

A 401 from `delete_installation_token` is normal: it means the token was already gone.

## Troubleshooting

| Error                                                                                                                                              | Cause                                                                                                                                                             |
| -------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `permission denied` (403) on `github-app/token/actions`                                                                                                 | The run's Vault token lacks the `github-app-actions` policy. Check the login role's `token_policies` and `vault token lookup`.                                         |
| `permission denied` (403) on `github-app/token/repo-<id>` ([per repo](#different-permissions-per-repo))                                                                                     | The templated policy doesn't match: wrong accessor, `repository_id` missing from `claim_mappings`, or a role named after a different repo.                        |
| `claim "repository_owner_id" does not match` at login                                                                                              | The run's repo is owned by someone not in the login role's `bound_claims`.                                                                                        |
| `caller has no JWT identity, so its issuer cannot be checked`                                                                                      | `trusted_issuers` is set and the caller didn't log in through JWT auth (e.g. root).                                                                               |
| `auth mount auth_jwt_… is not in trusted_auth_mounts` / `trusted_auth_mounts is empty`                                                             | The run logged in through a JWT mount the plugin doesn't trust. Add its accessor: `vault write github-app/config trusted_auth_mounts=<accessor>` ([tutorial step 4](TUTORIAL.md#4-let-actions-runs-log-in)).             |
| `the JWT auth role's user_claim must be run_id`                                                                                                    | Set `user_claim=run_id` on the JWT login role.                                                                                                                    |
| `caller's event_name "…" is not allowed by this role's bound_claims`                                                                               | The role only serves the listed triggers or branches. Run it from one of them, or change the role's `bound_claims`.                                               |
| `run … has been revoked and is closed`                                                                                                             | The run (or this attempt) was revoked, by an operator or by the relay when it completed. Re-run the workflow to get a new attempt.                                |
| `changing base_url requires private_key in the same write`                                                                                         | Pass `private_key=@app.pem` with the new `base_url`.                                                                                                              |
| `caller has no "iss" claim`                                                                                                                        | Add `iss` to the JWT role's `claim_mappings`.                                                                                                                     |
| `installation … does not grant the App: <perm>`                                                                                                    | The role asks for a permission the installation lacks. Add it to the App, then accept the new permissions on the installation.                                    |
| `the GitHub App has no such installation`                                                                                                          | Wrong `installation_id`, or the App was uninstalled.                                                                                                              |
| `this role is bound to GitHub Actions callers; log in through a JWT auth mount listed in the config's trusted_auth_mounts, with user_claim=run_id` | You read a role with `bound_*` fields using a non-JWT token, such as root. Test it as a run ([tutorial step 8](TUTORIAL.md#8-try-it-locally)).                                                             |
| `installation … can't reach repository_ids …`                                                                                                      | The App isn't installed on that repo, or it was deleted or transferred to another owner. Check with `gh api repositories/<id>`.                                   |
| `caller_repository requires bound_repository_owner_ids`                                                                                            | Add the owner ID from [tutorial step 1](TUTORIAL.md#1-create-a-github-app).                                                                                                                                     |
| `remote: Repository not found` from `go mod download`                                                                                              | The token can't reach that repo: it isn't in the role's `repository_ids`, the App isn't installed on it, or the `insteadOf` prefix doesn't match the module path. |
| `github mint failed: HTTP 404 … Integration not found`                                                                                             | Wrong `app_id`, or the key belongs to another App.                                                                                                                |
| `Error reloading plugin/mounts … 404`                                                                                                              | Use `vault plugin reload -plugin=vault-plugin-secrets-github-app`.                                                                                                     |
