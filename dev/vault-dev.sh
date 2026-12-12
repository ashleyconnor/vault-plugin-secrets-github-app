#!/usr/bin/env bash
# Local dev Vault with the github-app plugin, configured with a real GitHub App.
#
#   dev/vault-dev.sh up       build the Linux plugin, start Vault, register, enable, configure
#   dev/vault-dev.sh token    mint an installation token from the "dev" role (prints JSON)
#   dev/vault-dev.sh check    mint a token, call GitHub with it, revoke it (never prints it)
#   dev/vault-dev.sh vault …  run the vault CLI inside the container (root token)
#   dev/vault-dev.sh actions-setup         local JWT auth + one shared role "actions" and policy for all repos
#                                          (GITHUB_APP_DEV_MODE=per-repo: a repo-<id> role per repo + templated policy)
#   dev/vault-dev.sh as-repo owner/name    log in as that repo's Actions run, mint, try the other repos
#   dev/vault-dev.sh go-deps-check owner/caller github.com/owner/dep
#                                          as that repo's run, mint a go-deps token and `go get` the private dep
#                                          (needs GITHUB_APP_GO_DEPS=dep-repo-name when running up/actions-setup)
#   dev/vault-dev.sh logs | down
#
# Credentials come from the environment (e.g. .envrc via direnv), by name only:
#   GITHUB_APP_ID                  GitHub App ID
#   GITHUB_APP_INSTALLATION_ID     installation ID the roles mint from
#   GITHUB_APP_PRIVATE_KEY_BASE64  App private key (.pem file), base64-encoded
# Optional:
#   GITHUB_APP_DEV_REPO_IDS     comma-separated repository IDs for the dev role (default: all repos)
#   GITHUB_APP_DEV_PERMISSIONS  e.g. "contents=read,metadata=read" (default: metadata=read)
#   GITHUB_APP_ACTIONS_REPO     owner/name: also set up JWT auth for GitHub Actions bound to it
#   GITHUB_APP_DEV_MODE=per-repo  a repo-<id> role per repo + templated policy, instead of the shared role
#   GITHUB_APP_GO_DEPS          repo name: also create the go-deps role for that private Go module
#   GITHUB_APP_PROBE_REPOS      extra owner/name repos for go-deps-check to try
#   VAULT_PORT (8200), VAULT_IMAGE (hashicorp/vault:1.21), PLUGIN_GOARCH (from the daemon)
#
# Secrets are passed to Vault on stdin, never on a command line, and never echoed.
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
COMPOSE=(docker compose -f "$ROOT/dev/docker-compose.yml")
PLUGIN=vault-plugin-secrets-github-app
MOUNT=github-app
ACTIONS_ISSUER=https://token.actions.githubusercontent.com

log() { printf '==> %s\n' "$*" >&2; }
die() { printf 'error: %s\n' "$*" >&2; exit 1; }

# DOCKER_HOST may point at a runtime that is not running (e.g. a stopped podman
# machine). Fall back to Docker Desktop's socket if that one answers.
pick_docker() {
  docker info >/dev/null 2>&1 && return
  local desk="unix://$HOME/.docker/run/docker.sock"
  if DOCKER_HOST=$desk docker info >/dev/null 2>&1; then
    log "DOCKER_HOST is unreachable; using Docker Desktop ($desk)"
    export DOCKER_HOST=$desk
    return
  fi
  die "no reachable Docker daemon (start Docker Desktop, colima or podman)"
}

need_creds() {
  local missing=()
  for v in GITHUB_APP_ID GITHUB_APP_INSTALLATION_ID GITHUB_APP_PRIVATE_KEY_BASE64; do [ -n "${!v:-}" ] || missing+=("$v"); done
  [ ${#missing[@]} -eq 0 ] || die "missing env vars: ${missing[*]} (put them in .envrc and run: direnv allow)"
}

# Writes the PEM private key to stdout.
private_key() {
  if [[ $GITHUB_APP_PRIVATE_KEY_BASE64 == -----BEGIN* ]]; then
    printf '%s\n' "$GITHUB_APP_PRIVATE_KEY_BASE64"
  else
    printf '%s' "$GITHUB_APP_PRIVATE_KEY_BASE64" | base64 -d 2>/dev/null || printf '%s' "$GITHUB_APP_PRIVATE_KEY_BASE64" | base64 -D
  fi
}

v() { "${COMPOSE[@]}" exec -T vault vault "$@"; }

plugin_arch() {
  if [ -n "${PLUGIN_GOARCH:-}" ]; then echo "$PLUGIN_GOARCH"; return; fi
  case "$(docker info --format '{{.Architecture}}')" in
    aarch64|arm64) echo arm64 ;;
    x86_64|amd64) echo amd64 ;;
    *) go env GOARCH ;;
  esac
}

build() {
  local arch; arch=$(plugin_arch)
  log "building $PLUGIN for linux/$arch"
  mkdir -p "$ROOT/bin/linux"
  # Each build gets its own semver so Vault registers it as a new version and the
  # mount can be pinned to it (the plugin reports the same value as RunningVersion).
  VERSION=${GITHUB_APP_VERSION:-v0.0.0-dev.$(date +%s)}
  log "plugin version $VERSION"
  (cd "$ROOT" && GOOS=linux GOARCH=$arch CGO_ENABLED=0 go build \
    -ldflags "-X github.com/ashleyconnor/vault-plugin-secrets-github-app/internal/version.Version=$VERSION" \
    -o "bin/linux/$PLUGIN" "./cmd/$PLUGIN")
}

up() {
  need_creds
  private_key | head -1 | grep -q 'BEGIN .*PRIVATE KEY' || die "GITHUB_APP_PRIVATE_KEY_BASE64 does not decode to a PEM private key"
  pick_docker
  build
  log "starting Vault"
  "${COMPOSE[@]}" up -d --wait

  local sum
  sum=$(shasum -a 256 "$ROOT/bin/linux/$PLUGIN" | cut -d' ' -f1)
  log "registering plugin (sha256 ${sum:0:12}…)"
  v plugin register -sha256="$sum" -version="$VERSION" secret "$PLUGIN" >/dev/null

  if v secrets list -format=json | grep -q "\"$MOUNT/\""; then
    log "pinning $MOUNT/ to $VERSION and reloading"
    v secrets tune -plugin-version="$VERSION" "$MOUNT" >/dev/null
    v plugin reload -plugin="$PLUGIN" >/dev/null
  else
    log "enabling plugin at $MOUNT/"
    v secrets enable -path="$MOUNT" -plugin-version="$VERSION" "$PLUGIN" >/dev/null
  fi

  log "writing $MOUNT/config (app_id from GITHUB_APP_ID, private_key via stdin)"
  private_key | v write "$MOUNT/config" app_id="$GITHUB_APP_ID" private_key=- >/dev/null

  log "writing role $MOUNT/roles/dev"
  role_json | v write "$MOUNT/roles/dev" - >/dev/null

  if [ -n "${GITHUB_APP_ACTIONS_REPO:-}" ]; then actions_auth; fi
  actions_setup

  cat >&2 <<EOF

Vault is up at http://127.0.0.1:${VAULT_PORT:-8200} (root token: root).
  make dev-as-repo REPO=owner/name   log in as that repo's Actions run and mint its token
  make dev-down                      stop Vault
  export VAULT_ADDR=http://127.0.0.1:${VAULT_PORT:-8200} VAULT_TOKEN=root   # for a local vault CLI
EOF
}

role_json() {
  local perms=${GITHUB_APP_DEV_PERMISSIONS:-metadata=read} repos=${GITHUB_APP_DEV_REPO_IDS:-} p first=1
  printf '{"installation_id":%s,"ttl":"10m","permissions":{' "$GITHUB_APP_INSTALLATION_ID"
  IFS=, read -ra p <<<"$perms"
  for kv in "${p[@]}"; do
    [ $first -eq 1 ] || printf ','; first=0
    printf '"%s":"%s"' "${kv%%=*}" "${kv#*=}"
  done
  printf '}'
  if [ -n "$repos" ]; then
    printf ',"repository_ids":[%s]' "$repos"
  else
    printf ',"allow_all_repositories":true'
  fi
  printf '}\n'
}

# JWT auth for GitHub Actions, as docs/DESIGN.md describes. Runners can only
# log in if they can reach this Vault (e.g. through a tunnel); locally this
# mainly shows the auth config the plugin expects.
actions_auth() {
  log "configuring JWT auth for GitHub Actions (repository $GITHUB_APP_ACTIONS_REPO)"
  v auth list -format=json | grep -q '"jwt/"' || v auth enable jwt >/dev/null
  v write auth/jwt/config oidc_discovery_url="$ACTIONS_ISSUER" bound_issuer="$ACTIONS_ISSUER" >/dev/null
  shared_role_and_policy "$(installation_repos | awk '{print $3}' | sort -u | paste -sd, -)"
  cat <<EOF | v write auth/jwt/role/actions - >/dev/null
{
  "role_type": "jwt",
  "user_claim": "run_id",
  "bound_audiences": ["vault"],
  "bound_claims": {"repository": "$GITHUB_APP_ACTIONS_REPO"},
  "claim_mappings": {"iss": "iss", "sub": "sub", "repository": "repository",
                     "repository_id": "repository_id", "repository_owner_id": "repository_owner_id",
                     "run_id": "run_id", "run_attempt": "run_attempt", "ref": "ref",
                     "event_name": "event_name", "environment": "environment"},
  "token_policies": ["$SHARED_POLICY"],
  "token_ttl": "10m"
}
EOF
  trust_auth_mounts
}

# The plugin only reads a GitHub identity from JWT auth mounts listed in its
# config's trusted_auth_mounts (by accessor). Trust the dev mounts that exist.
trust_auth_mounts() {
  local accessors
  accessors=$(v auth list -format=json | python3 -c '
import json,sys
m=json.load(sys.stdin)
print(",".join(m[p]["accessor"] for p in ("jwt/","jwt-local/") if p in m))')
  log "trusting JWT auth mounts in $MOUNT/config: $accessors"
  v write "$MOUNT/config" trusted_auth_mounts="$accessors" >/dev/null
}

# The scalable setup: ONE role and ONE plain policy for every repo. The role's
# caller_repository=true limits each token to the calling run's own repository,
# so adding a repo only means installing the App on it.
SHARED_ROLE=actions
SHARED_POLICY=github-app-actions
shared_role_and_policy() {
  local owners=$1 perms pj
  perms=${GITHUB_APP_REPO_PERMISSIONS:-metadata=read,issues=write}
  pj=$(printf '%s' "$perms" | python3 -c 'import json,sys; print(json.dumps(dict(kv.split("=",1) for kv in sys.stdin.read().split(","))))')
  log "role $MOUNT/roles/$SHARED_ROLE  (caller_repository, owners $owners, $perms)"
  printf '{"installation_id":%s,"caller_repository":true,"bound_repository_owner_ids":[%s],"permissions":%s,"ttl":"10m"}\n' \
    "$GITHUB_APP_INSTALLATION_ID" "$owners" "$pj" | v write "$MOUNT/roles/$SHARED_ROLE" - >/dev/null
  log "policy $SHARED_POLICY: $MOUNT/token/$SHARED_ROLE"
  printf 'path "%s/token/%s" {\n  capabilities = ["read"]\n}\n' "$MOUNT" "$SHARED_ROLE" | v policy write "$SHARED_POLICY" - >/dev/null
}

token() { pick_docker; v read -format=json "$MOUNT/token/dev"; }

# Mints a token, uses it against GitHub, revokes the lease, and checks GitHub
# rejects it afterwards. The token itself is never printed.
check() {
  pick_docker
  local out tok lease code
  out=$(v read -format=json "$MOUNT/token/dev")
  tok=$(printf '%s' "$out" | python3 -c 'import json,sys; print(json.load(sys.stdin)["data"]["token"])')
  lease=$(printf '%s' "$out" | python3 -c 'import json,sys; print(json.load(sys.stdin)["lease_id"])')
  log "minted token (${#tok} chars, prefix ${tok:0:4}…), lease $lease"
  code=$(curl -sS -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $tok" \
    -H "Accept: application/vnd.github+json" https://api.github.com/installation/repositories)
  log "GET /installation/repositories with token: HTTP $code"
  [ "$code" = 200 ] || die "GitHub did not accept the token"
  v lease revoke "$lease" >/dev/null
  log "lease revoked"
  sleep 2
  code=$(curl -sS -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $tok" \
    -H "Accept: application/vnd.github+json" https://api.github.com/installation/repositories)
  log "same call after revoke: HTTP $code (401 expected)"
}

# ---------------------------------------------------------------------------
# Simulated GitHub Actions callers, to test per-repo policies without the root
# token. A local RSA key stands in for GitHub's OIDC signer: JWT auth at
# jwt-local/ trusts only its public key (jwt_validation_pubkeys), so the tokens
# below are accepted here and nowhere else.
JWT_MOUNT=jwt-local
JWT_DIR="$ROOT/bin/dev-jwt"   # gitignored with the rest of bin/
PER_REPO_POLICY=github-app-per-repo

b64url() { openssl base64 -A | tr '+/' '-_' | tr -d '='; }
gh_get() { curl -sS -H "Authorization: Bearer $1" -H "Accept: application/vnd.github+json" "https://api.github.com$2"; }
# POST an empty label (needs issues=write): 422 means the token may write there
# and the empty body was rejected, 403 means it may not. Nothing is created.
# (POST /issues is no good here: on a public repo it validates before authorising.)
gh_write_probe() { curl -sS -o /dev/null -w '%{http_code}' -X POST -d '{}' -H "Authorization: Bearer $1" -H "Accept: application/vnd.github+json" "https://api.github.com/repos/$2/labels"; }
gh_code() { curl -sS -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $1" -H "Accept: application/vnd.github+json" "https://api.github.com$2"; }
jget() { python3 -c 'import json,sys
d=json.load(sys.stdin)
for k in sys.argv[1].split("|"): d=d[k]
print(",".join(map(str,d)) if isinstance(d,list) else d)' "$1"; }

# Prints "full_name id owner_id" for every repo the installation can see,
# using a short-lived root-minted token that is revoked straight after.
installation_repos() {
  local out tok
  out=$(v read -format=json "$MOUNT/token/dev")
  tok=$(printf '%s' "$out" | jget 'data|token')
  gh_get "$tok" "/installation/repositories?per_page=100" | python3 -c '
import json,sys
for r in json.load(sys.stdin)["repositories"]: print(r["full_name"], r["id"], r["owner"]["id"])'
  v lease revoke "$(printf '%s' "$out" | jget lease_id)" >/dev/null
}

actions_setup() {
  pick_docker
  mkdir -p "$JWT_DIR"
  if [ ! -f "$JWT_DIR/signer.pem" ]; then
    log "generating local OIDC signing key in bin/dev-jwt/"
    (umask 077; openssl genrsa -out "$JWT_DIR/signer.pem" 2048 2>/dev/null)
    openssl rsa -in "$JWT_DIR/signer.pem" -pubout -out "$JWT_DIR/signer.pub" 2>/dev/null
  fi
  v auth list -format=json | grep -q "\"$JWT_MOUNT/\"" || v auth enable -path="$JWT_MOUNT" jwt >/dev/null
  python3 -c 'import json,sys; print(json.dumps({"jwt_validation_pubkeys":[open(sys.argv[1]).read()],"bound_issuer":sys.argv[2]}))' \
    "$JWT_DIR/signer.pub" "$ACTIONS_ISSUER" | v write "auth/$JWT_MOUNT/config" - >/dev/null

  local accessor repos owners perms pj policy
  repos=$(installation_repos)
  owners=$(printf '%s\n' "$repos" | awk '{print $3}' | sort -u | paste -sd, -)

  # Default: one shared role + plain policy. GITHUB_APP_DEV_MODE=per-repo instead
  # sets up the advanced layout: a repo-<id> role per repo and a templated policy.
  if [ "${GITHUB_APP_DEV_MODE:-shared}" = per-repo ]; then
    policy=$PER_REPO_POLICY
    accessor=$(v auth list -format=json | jget "$JWT_MOUNT/|accessor")
    log "policy $PER_REPO_POLICY: $MOUNT/token/repo-{{identity.entity.aliases.$accessor.metadata.repository_id}}"
    printf 'path "%s/token/repo-{{identity.entity.aliases.%s.metadata.repository_id}}" {\n  capabilities = ["read"]\n}\n' \
      "$MOUNT" "$accessor" | v policy write "$PER_REPO_POLICY" - >/dev/null
    perms=${GITHUB_APP_REPO_PERMISSIONS:-metadata=read,issues=write}
    pj=$(printf '%s' "$perms" | python3 -c 'import json,sys; print(json.dumps(dict(kv.split("=",1) for kv in sys.stdin.read().split(","))))')
    while read -r full id owner; do
      [ -n "$full" ] || continue
      log "role $MOUNT/roles/repo-$id  ($full: caller_repository, $perms)"
      printf '{"installation_id":%s,"caller_repository":true,"bound_repository_owner_ids":[%s],"permissions":%s,"ttl":"10m"}\n' \
        "$GITHUB_APP_INSTALLATION_ID" "$owner" "$pj" | v write "$MOUNT/roles/repo-$id" - >/dev/null
    done <<<"$repos"
  else
    policy=$SHARED_POLICY
    shared_role_and_policy "$owners"
    if [ -n "${GITHUB_APP_GO_DEPS:-}" ]; then go_deps_setup "$owners"; policy="$policy,$GO_DEPS_POLICY"; fi
    # Clear anything left from a per-repo run, so the demo shows only this layout.
    for r in $(v list -format=json "$MOUNT/roles" 2>/dev/null | python3 -c 'import json,sys; print(" ".join(k for k in json.load(sys.stdin) if k.startswith("repo-")))'); do
      v delete "$MOUNT/roles/$r" >/dev/null
    done
    v policy delete "$PER_REPO_POLICY" >/dev/null 2>&1 || true
  fi

  python3 -c '
import json,sys
print(json.dumps({
  "role_type": "jwt", "user_claim": "run_id", "bound_audiences": ["vault"],
  "bound_claims": {"repository_owner_id": sys.argv[1].split(","),
                   "event_name": ["push", "workflow_dispatch", "pull_request", "schedule"]},
  "claim_mappings": {k: k for k in ["iss","sub","repository","repository_id","repository_owner_id",
                                    "run_id","run_attempt","ref","event_name","environment"]},
  "token_policies": sys.argv[2].split(","), "token_ttl": "10m"}))' "$owners" "$policy" \
    | v write "auth/$JWT_MOUNT/role/actions" - >/dev/null
  log "JWT auth role $JWT_MOUNT/role/actions (bound to repository_owner_id $owners and trusted events, policy $policy)"
  trust_auth_mounts
}

# Signs a JWT shaped like a GitHub Actions OIDC token for owner/name.
actions_jwt() {
  local full=$1 id=$2 owner=$3 now hdr pld sig
  now=$(date +%s)
  hdr=$(printf '{"alg":"RS256","typ":"JWT"}' | b64url)
  # JWT_REF / JWT_EVENT / JWT_RUN_ID / JWT_RUN_ATTEMPT override the defaults (a push to main, new run, attempt 1).
  local ref=${JWT_REF:-refs/heads/main} event=${JWT_EVENT:-push} run=${JWT_RUN_ID:-$now$RANDOM} sub
  case "$ref" in refs/pull/*) sub="repo:$full:pull_request" ;; *) sub="repo:$full:ref:$ref" ;; esac
  local attempt=${JWT_RUN_ATTEMPT:-1}
  pld=$(printf '{"iss":"%s","aud":"vault","sub":"%s","repository":"%s","repository_id":"%s","repository_owner_id":"%s","ref":"%s","event_name":"%s","run_id":"%s","run_attempt":"%s","iat":%d,"nbf":%d,"exp":%d}' \
    "$ACTIONS_ISSUER" "$sub" "$full" "$id" "$owner" "$ref" "$event" "$run" "$attempt" "$now" "$((now - 5))" "$((now + 300))" | b64url)
  sig=$(printf '%s.%s' "$hdr" "$pld" | openssl dgst -sha256 -sign "$JWT_DIR/signer.pem" -binary | b64url)
  printf '%s.%s.%s' "$hdr" "$pld" "$sig"
}

# A role for pulling private Go modules: contents=read, pinned to the dependency
# repos named in GITHUB_APP_GO_DEPS (comma-separated repo names), whoever asks. Any run
# from the owner may read it, through its own plain policy.
GO_DEPS_ROLE=go-deps
GO_DEPS_POLICY=github-app-go-deps
go_deps_setup() {
  local owners=$1 ids
  # Roles pin repositories by ID: names can be renamed, or deleted and re-created.
  ids=$(installation_repos | awk -v want=",$GITHUB_APP_GO_DEPS," 'index(want, "," substr($1, index($1, "/") + 1) ",") {print $2}' | paste -sd, -)
  [ -n "$ids" ] || die "GITHUB_APP_GO_DEPS=$GITHUB_APP_GO_DEPS: none of these repos is in the installation"
  log "role $MOUNT/roles/$GO_DEPS_ROLE  (repository_ids $ids = $GITHUB_APP_GO_DEPS, contents=read)"
  python3 -c 'import json,sys; print(json.dumps({"installation_id": int(sys.argv[1]), "repository_ids": [int(i) for i in sys.argv[2].split(",")],
    "bound_repository_owner_ids": [int(o) for o in sys.argv[3].split(",")], "permissions": {"contents": "read"}, "ttl": "10m"}))' \
    "$GITHUB_APP_INSTALLATION_ID" "$ids" "$owners" | v write "$MOUNT/roles/$GO_DEPS_ROLE" - >/dev/null
  log "policy $GO_DEPS_POLICY: $MOUNT/token/$GO_DEPS_ROLE"
  printf 'path "%s/token/%s" {\n  capabilities = ["read"]\n}\n' "$MOUNT" "$GO_DEPS_ROLE" | v policy write "$GO_DEPS_POLICY" - >/dev/null
}

# go-deps-check owner/caller module-path: log in as a run of the caller repo,
# mint a go-deps token, try git against every repo in the installation, then run
# a real `go mod download` of the module. The token reaches git only through
# GIT_CONFIG_* environment variables and is never printed.
go_deps_check() {
  local want=${1:-} mod=${2:-} repos line full id owner out tok lease work
  [ -n "$want" ] && [ -n "$mod" ] || die "usage: go-deps-check owner/caller-repo github.com/owner/dep[@version]"
  pick_docker
  repos=$(installation_repos)
  line=$(printf '%s\n' "$repos" | awk -v r="$want" '$1==r')
  [ -n "$line" ] || die "$want is not in the installation"
  read -r full id owner <<<"$line"
  VTOK=$(actions_jwt "$full" "$id" "$owner" | v write -field=token "auth/$JWT_MOUNT/login" role=actions jwt=-)
  log "logged in as an Actions run of $full, policies: $(VAULT_TOKEN=$VTOK "${COMPOSE[@]}" exec -T -e VAULT_TOKEN vault vault token lookup -format=json | jget 'data|policies')"
  out=$(VAULT_TOKEN=$VTOK "${COMPOSE[@]}" exec -T -e VAULT_TOKEN vault vault read -format=json "$MOUNT/token/$GO_DEPS_ROLE")
  tok=$(printf '%s' "$out" | jget 'data|token'); lease=$(printf '%s' "$out" | jget lease_id)
  log "read $MOUNT/token/$GO_DEPS_ROLE: OK, permissions $(printf '%s' "$out" | python3 -c 'import json,sys; print(json.load(sys.stdin)["data"]["permissions"])'), repository_ids $(printf '%s' "$out" | jget 'data|repository_ids')"

  # Same git setup as the workflow: rewrite github.com URLs to carry the token.
  export GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0="url.https://x-access-token:${tok}@github.com/.insteadOf" GIT_CONFIG_VALUE_0="https://github.com/"
  export GIT_TERMINAL_PROMPT=0
  echo
  printf '%-36s %-8s %s\n' "REPO" "VISIB." "git ls-remote with the go-deps token"
  while read -r f _ _; do
    local vis res
    vis=$(gh_get "$tok" "/repos/$f" | jget visibility 2>/dev/null || echo 'hidden')
    if git ls-remote "https://github.com/$f" HEAD </dev/null >/dev/null 2>&1; then res=ok; else res="refused"; fi
    printf '%-36s %-8s %s\n' "$f" "$vis" "$res"
  done < <(printf '%s\n' "$repos"; for x in ${GITHUB_APP_PROBE_REPOS:-}; do echo "$x - -"; done)
  echo "(Public repos always show ok: git can clone them without a token. Only private repos test the token.)"
  echo
  work=$(mktemp -d)
  (
    cd "$work"
    export GOPRIVATE="github.com/${full%%/*}/*" GOFLAGS=-mod=mod GOPATH="$work/gopath" GOMODCACHE="$work/gopath/pkg/mod"
    go mod init example.com/consumer >/dev/null 2>&1
    log "GOPRIVATE=$GOPRIVATE go get $mod"
    go get "$mod" 2>&1 | sed 's/^/    /'
    grep -E "^require|^\s+${mod%@*} " go.mod | sed 's/^/    go.mod: /' || true
  )
  chmod -R u+w "$work" 2>/dev/null; rm -rf "${work:?}"
  unset GIT_CONFIG_COUNT GIT_CONFIG_KEY_0 GIT_CONFIG_VALUE_0
  v lease revoke "$lease" >/dev/null
  # Git over HTTPS can keep accepting a revoked token for a short while.
  local i msg
  for i in 1 2 3 4 5 6 7 8 9 10 11 12; do
    sleep 5
    msg=$(GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0="url.https://x-access-token:${tok}@github.com/.insteadOf" GIT_CONFIG_VALUE_0="https://github.com/" \
      git ls-remote "https://${mod%@*}" HEAD </dev/null 2>&1 | sed 's/x-access-token:[^@]*@/x-access-token:***@/g' | head -1 | sed 's#.*fatal: ##' || true)
    case "$msg" in *Invalid*|*Authentication*|*denied*|*not\ found*|*403*|*401*) break ;; esac
  done
  log "lease revoked; $((i * 5))s later git gets: $msg"
}

# as-repo owner/name: log in as an Actions run of that repo, mint its token,
# then try every other repo two ways: its Vault role (the policy should deny)
# and the GitHub API with our token (GitHub should 404). Prints statuses only.
as_repo() {
  local want=${1:-} repos line full id owner out tok lease vault_res in_scope
  [ -n "$want" ] || die "usage: as-repo owner/name   (make dev-as-repo REPO=owner/name)"
  pick_docker
  [ -f "$JWT_DIR/signer.pem" ] || die "run: make dev-up"
  repos=$(installation_repos)
  line=$(printf '%s\n' "$repos" | awk -v r="$want" '$1==r')
  [ -n "$line" ] || die "$want is not in the installation (have: $(printf '%s\n' "$repos" | awk '{print $1}' | paste -sd' ' -))"
  read -r full id owner <<<"$line"

  VTOK=$(actions_jwt "$full" "$id" "$owner" | v write -field=token "auth/$JWT_MOUNT/login" role=actions jwt=-)
  vas() { VAULT_TOKEN=$VTOK "${COMPOSE[@]}" exec -T -e VAULT_TOKEN vault vault "$@"; }
  local policies role per_repo=0
  policies=$(vas token lookup -format=json | jget 'data|policies')
  case ",$policies," in *",$PER_REPO_POLICY,"*) per_repo=1; role="repo-$id" ;; *) role=$SHARED_ROLE ;; esac
  log "logged in as an Actions run of $full (repository_id $id), policies: $policies"

  out=$(vas read -format=json "$MOUNT/token/$role")
  tok=$(printf '%s' "$out" | jget 'data|token'); lease=$(printf '%s' "$out" | jget lease_id)
  log "read $MOUNT/token/$role: OK, token scoped to repository_ids $(printf '%s' "$out" | jget 'data|repository_ids')"
  # What GitHub itself says this token can reach.
  local scoped
  scoped=$(gh_get "$tok" "/installation/repositories?per_page=100" | python3 -c '
import json,sys; print(" ".join(r["full_name"] for r in json.load(sys.stdin)["repositories"]))')
  echo
  if [ $per_repo = 1 ]; then
    printf '%-36s %-18s %-10s %s\n' "REPO" "VAULT repo-<id>" "IN SCOPE" "POST empty label"
  else
    printf '%-36s %-10s %s\n' "REPO" "IN SCOPE" "POST empty label"
  fi
  while read -r f i _; do
    case " $scoped " in *" $f "*) in_scope=yes ;; *) in_scope=no ;; esac
    local post
    post=$(gh_write_probe "$tok" "$f")
    if [ $per_repo = 1 ]; then
      if [ "$i" = "$id" ]; then vault_res="allowed (own)"
      elif vas read "$MOUNT/token/repo-$i" </dev/null >/dev/null 2>&1; then vault_res="ALLOWED (bad!)"
      else vault_res="denied"; fi
      printf '%-36s %-18s %-10s %s\n' "$f" "$vault_res" "$in_scope" "$post"
    else
      printf '%-36s %-10s %s\n' "$f" "$in_scope" "$post"
    fi
  done <<<"$repos"
  echo "POST empty label: 422 = the token may write here (the empty body is rejected, nothing is created); 403 = it may not."
  echo
  v lease revoke "$lease" >/dev/null
  sleep 2
  log "lease revoked; GitHub now answers HTTP $(gh_code "$tok" "/repos/$full") for $full"
}

# Sourced by dev/use-cases.sh for its helpers: stop before dispatching.
if [[ "${BASH_SOURCE[0]}" != "$0" ]]; then return 0; fi

case "${1:-}" in
  actions-setup) actions_setup ;;
  as-repo) shift; as_repo "$@" ;;
  go-deps-check) shift; go_deps_check "$@" ;;
  up) up ;;
  token) token ;;
  check) check ;;
  vault) shift; pick_docker; v "$@" ;;
  logs) pick_docker; "${COMPOSE[@]}" logs -f vault ;;
  down) pick_docker; "${COMPOSE[@]}" down ;;
  build) pick_docker; build ;;
  *) sed -n '2,/^set -euo/p' "$0" | sed '$d' | sed 's/^# \{0,1\}//'; exit 2 ;;
esac
