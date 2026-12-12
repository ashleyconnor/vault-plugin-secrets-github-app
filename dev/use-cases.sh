#!/usr/bin/env bash
# Live checks for the use cases in docs/ADVANCED.md, against the dev Vault
# (make dev-up) and your real App. Each one logs in as a simulated Actions run,
# mints a token from that use case's role, does the real thing on GitHub with
# it, shows what is refused, and cleans up what it created. Token values are
# never printed.
#
#   dev/use-cases.sh setup                           roles, policies and login roles for every use case
#   dev/use-cases.sh release   owner/repo            tag + release with a release-bot token, then delete both
#   dev/use-cases.sh cross-pr  owner/from owner/to   open a PR on <to> from a run of <from>, comment on it
#                                                    from a run of <to>, then close it and delete the branch
#   dev/use-cases.sh deploy    owner/repo            log in as main (allowed), a PR and a feature branch (refused)
#   dev/use-cases.sh scope     owner/repo role       what a <role> token minted by a run of <repo> reaches
#   dev/use-cases.sh kill      owner/repo            two tokens in one run, revoke the run, then revoke everything
set -euo pipefail
# shellcheck source=dev/vault-dev.sh
source "$(dirname "$0")/vault-dev.sh"
set +e
pick_docker

UC_LOGIN=jwt-local
gh_api() { # method path [json-body] -> prints "<code> <body>"
  local out code
  out=$(curl -sS -w '\n%{http_code}' -X "$1" -H "Authorization: Bearer $TOK" -H "Accept: application/vnd.github+json" \
    ${3:+-d "$3"} "https://api.github.com$2")
  code=${out##*$'\n'}; printf '%s %s' "$code" "${out%$'\n'*}"
}
code_of() { printf '%s' "${1%% *}"; }
body_of() { printf '%s' "${1#* }"; }
field() { body_of "$1" | python3 -c 'import json,sys
try: d=json.load(sys.stdin)
except Exception: print(""); sys.exit()
for k in sys.argv[1].split("|"): d=d.get(k,"") if isinstance(d,dict) else ""
print(d)' "$2"; }

repo_line() { installation_repos | awk -v r="$1" '$1==r'; }

# login owner/repo [login-role] -> sets VTOK, or prints Vault's refusal and returns 1
login() {
  local line full id owner out
  line=$(repo_line "$1"); [ -n "$line" ] || die "$1 is not in the installation"
  read -r full id owner <<<"$line"
  out=$(actions_jwt "$full" "$id" "$owner" | v write -field=token "auth/$UC_LOGIN/login" role="${2:-actions}" jwt=- 2>&1)
  if [[ $out == *Error* ]]; then printf '%s\n' "$out" | grep -E '^[[:space:]]*\*' | sed -E 's/^[[:space:]]*\* /    refused: /'; return 1; fi
  VTOK=$out
}
vas() { VAULT_TOKEN=$VTOK "${COMPOSE[@]}" exec -T -e VAULT_TOKEN vault vault "$@"; }
# mint role -> sets TOK and LEASE, or prints the refusal and returns 1
mint() {
  local out
  out=$(vas read -format=json "$MOUNT/token/$1" 2>&1)
  if [[ $out != \{* ]]; then printf '%s\n' "$out" | grep -E '^[[:space:]]*\*' | tail -1 | sed -E 's/^[[:space:]]*\* /    refused: /'; return 1; fi
  TOK=$(printf '%s' "$out" | jget 'data|token'); LEASE=$(printf '%s' "$out" | jget lease_id)
  log "minted $1: repository_ids=[$(printf '%s' "$out" | jget 'data|repository_ids')] permissions=$(printf '%s' "$out" | python3 -c 'import json,sys; print(json.load(sys.stdin)["data"]["permissions"])')"
}
done_with() { v lease revoke "$LEASE" >/dev/null; }

policy() { printf 'path "%s/token/%s" {\n  capabilities = ["read"]\n}\n' "$MOUNT" "$2" | v policy write "$1" - >/dev/null; }
role() { v write "$MOUNT/roles/$1" - >/dev/null; }

setup() {
  local repos owners from_id to_id
  repos=$(installation_repos); owners=$(printf '%s\n' "$repos" | awk '{print $3}' | sort -u | paste -sd, -)
  from_id=$(printf '%s\n' "$repos" | awk -v r="${UC_PR_FROM:-ashleyconnor/instaboxd}" '$1==r{print $2}')

  # Write roles pin trusted triggers on the role itself (bound_claims), so no
  # login role can hand them to a PR branch or a pull_request_target run.
  local trusted='"bound_claims":{"event_name":["push","workflow_dispatch"],"ref":["refs/heads/main"]}'
  log "role release: caller_repository, contents=write, push/dispatch on main only"
  printf '{"installation_id":%s,"caller_repository":true,"bound_repository_owner_ids":[%s],"permissions":{"contents":"write"},%s,"ttl":"10m"}' \
    "$GITHUB_APP_INSTALLATION_ID" "$owners" "$trusted" | role release
  policy github-app-release release

  to_id=$(printf '%s\n' "$repos" | awk -v r="${UC_PR_TO:-ashleyconnor/streamterm}" '$1==r{print $2}')
  log "role cross-repo-pr: repository_ids=[$to_id] (${UC_PR_TO:-ashleyconnor/streamterm}), callers bound to repository_id $from_id"
  printf '{"installation_id":%s,"repository_ids":[%s],"bound_repository_ids":[%s],"permissions":{"contents":"write","pull_requests":"write"},%s,"ttl":"10m"}' \
    "$GITHUB_APP_INSTALLATION_ID" "$to_id" "$from_id" "$trusted" | role cross-repo-pr
  policy github-app-cross-repo-pr cross-repo-pr

  log "role commenter: caller_repository, issues=write, pull_requests=write"
  printf '{"installation_id":%s,"caller_repository":true,"bound_repository_owner_ids":[%s],"permissions":{"issues":"write","pull_requests":"write"},"ttl":"10m"}' \
    "$GITHUB_APP_INSTALLATION_ID" "$owners" | role commenter
  policy github-app-commenter commenter

  log "role deploy: caller_repository, contents=read; login role 'deploy' bound to ref refs/heads/main"
  printf '{"installation_id":%s,"caller_repository":true,"bound_repository_owner_ids":[%s],"permissions":{"contents":"read"},"ttl":"10m"}' \
    "$GITHUB_APP_INSTALLATION_ID" "$owners" | role deploy
  policy github-app-deploy deploy

  # Everyday login role: the shared policies. The deploy policy is only on the
  # 'deploy' login role, which only main-branch push runs can use.
  python3 -c '
import json,sys
cm={k:k for k in ["iss","sub","repository","repository_id","repository_owner_id","run_id","run_attempt","ref","event_name","environment"]}
print(json.dumps({"role_type":"jwt","user_claim":"run_id","bound_audiences":["vault"],
  "bound_claims":{"repository_owner_id":sys.argv[1].split(","),"event_name":["push","workflow_dispatch","pull_request","schedule"]},"claim_mappings":cm,
  "token_policies":sys.argv[2].split(","),"token_ttl":"10m"}))' "$owners" \
    "github-app-actions,github-app-go-deps,github-app-release,github-app-cross-repo-pr,github-app-commenter" | v write "auth/$UC_LOGIN/role/actions" - >/dev/null
  python3 -c '
import json,sys
cm={k:k for k in ["iss","sub","repository","repository_id","repository_owner_id","run_id","run_attempt","ref","event_name","environment"]}
print(json.dumps({"role_type":"jwt","user_claim":"run_id","bound_audiences":["vault"],
  "bound_claims":{"repository_owner_id":sys.argv[1].split(","),"ref":"refs/heads/main","event_name":["push","workflow_dispatch"]},
  "claim_mappings":cm,"token_policies":["github-app-deploy"],"token_ttl":"10m"}))' "$owners" | v write "auth/$UC_LOGIN/role/deploy" - >/dev/null
  log "login roles: $UC_LOGIN/role/actions (everyday), $UC_LOGIN/role/deploy (main only)"
}

release() {
  local repo=$1 other=${2:-} sha tag r rel id
  log "as a run of $repo"; login "$repo" || return 1; mint release || return 1
  tag="vault-tutorial-$(date +%s)"
  sha=$(field "$(gh_api GET "/repos/$repo/git/ref/heads/main")" 'object|sha')
  r=$(gh_api POST "/repos/$repo/git/refs" "{\"ref\":\"refs/tags/$tag\",\"sha\":\"$sha\"}")
  log "POST /repos/$repo/git/refs (tag $tag at ${sha:0:7}): HTTP $(code_of "$r")"
  rel=$(gh_api POST "/repos/$repo/releases" "{\"tag_name\":\"$tag\",\"name\":\"$tag\",\"body\":\"Throwaway release from the vault-plugin-secrets-github-app tutorial; deleted straight away.\",\"draft\":false}")
  id=$(field "$rel" id)
  log "POST /repos/$repo/releases: HTTP $(code_of "$rel") $(field "$rel" html_url)"
  if [ -n "$other" ]; then
    r=$(gh_api POST "/repos/$other/releases" "{\"tag_name\":\"$tag\",\"name\":\"$tag\"}")
    log "same token, POST /repos/$other/releases: HTTP $(code_of "$r") $(field "$r" message)"
  fi
  log "cleanup: DELETE release HTTP $(code_of "$(gh_api DELETE "/repos/$repo/releases/$id")"), DELETE tag HTTP $(code_of "$(gh_api DELETE "/repos/$repo/git/refs/tags/$tag")")"
  done_with
}

cross_pr() {
  local from=$1 to=$2 branch sha r pr num cid
  branch="vault-tutorial-$(date +%s)"
  log "as a run of $from"; login "$from" || return 1; mint cross-repo-pr || return 1
  sha=$(field "$(gh_api GET "/repos/$to/git/ref/heads/main")" 'object|sha')
  log "POST /repos/$to/git/refs (branch $branch): HTTP $(code_of "$(gh_api POST "/repos/$to/git/refs" "{\"ref\":\"refs/heads/$branch\",\"sha\":\"$sha\"}")")"
  r=$(gh_api PUT "/repos/$to/contents/.vault-tutorial" "{\"message\":\"Throwaway commit from the Vault tutorial\",\"content\":\"$(printf 'Opened by a Vault-minted token for %s.\n' "$from" | base64)\",\"branch\":\"$branch\"}")
  log "PUT /repos/$to/contents/.vault-tutorial on $branch: HTTP $(code_of "$r")"
  pr=$(gh_api POST "/repos/$to/pulls" "{\"title\":\"[Vault tutorial] throwaway PR from $from\",\"head\":\"$branch\",\"base\":\"main\",\"body\":\"Opened by the cross-repo-PR use case in the vault-plugin-secrets-github-app tutorial. Closed and deleted straight away.\",\"draft\":true}")
  num=$(field "$pr" number)
  log "POST /repos/$to/pulls: HTTP $(code_of "$pr") $(field "$pr" html_url)"
  r=$(gh_api POST "/repos/$from/git/refs" "{\"ref\":\"refs/heads/$branch\",\"sha\":\"$sha\"}")
  log "same token, POST /repos/$from/git/refs: HTTP $(code_of "$r") $(field "$r" message)"
  local pr_tok=$TOK pr_lease=$LEASE

  log "as a run of $to (the commenter)"
  if login "$to" && mint commenter; then
    r=$(gh_api POST "/repos/$to/issues/$num/comments" '{"body":"Tests passed (posted by a Vault-minted token, deleted straight away)."}')
    cid=$(field "$r" id)
    log "POST /repos/$to/issues/$num/comments: HTTP $(code_of "$r") $(field "$r" html_url)"
    r=$(gh_api POST "/repos/$from/labels" '{}')
    log "same token, POST /repos/$from/labels (write probe, creates nothing): HTTP $(code_of "$r") $(field "$r" message)"
    log "cleanup: DELETE comment HTTP $(code_of "$(gh_api DELETE "/repos/$to/issues/comments/$cid")")"
    done_with
  fi
  log "as a run of ashleyconnor/greasemonkey-scripts, read cross-repo-pr:"
  login ashleyconnor/greasemonkey-scripts && mint cross-repo-pr && done_with

  TOK=$pr_tok LEASE=$pr_lease
  log "cleanup: close PR HTTP $(code_of "$(gh_api PATCH "/repos/$to/pulls/$num" '{"state":"closed"}')"), DELETE branch HTTP $(code_of "$(gh_api DELETE "/repos/$to/git/refs/heads/$branch")")"
  done_with
}

deploy() {
  local repo=$1
  log "as a push to main of $repo, login role deploy:"
  if login "$repo" deploy && mint deploy; then done_with; fi
  log "as a pull_request run (ref refs/pull/7/merge):"
  JWT_REF=refs/pull/7/merge JWT_EVENT=pull_request login "$repo" deploy
  log "as a push to a feature branch:"
  JWT_REF=refs/heads/feature/x login "$repo" deploy
  log "as a push to main, everyday login role 'actions', read deploy:"
  login "$repo" actions && { mint deploy && done_with; }
}

kill_switch() {
  local repo=$1 run t1 t2 r
  run="9$(date +%s)"
  log "a run of $repo (run_id $run) mints two tokens"
  JWT_RUN_ID=$run login "$repo" || return 1
  mint actions || return 1; t1=$TOK
  mint release || return 1; t2=$TOK
  log "vault list $MOUNT/runs:"; v list "$MOUNT/runs" | sed 's/^/    /'
  log "vault write -f $MOUNT/runs/$run/revoke:"; v write -f "$MOUNT/runs/$run/revoke" | sed 's/^/    /'
  sleep 2
  TOK=$t1; r=$(gh_api GET /installation/repositories); log "token 1 now: HTTP $(code_of "$r")"
  TOK=$t2; r=$(gh_api GET /installation/repositories); log "token 2 now: HTTP $(code_of "$r")"

  log "everything at once: three runs mint, then one prefix revoke"
  local toks=()
  for i in 1 2 3; do login "$repo" && mint actions && toks+=("$TOK"); done
  log "vault lease revoke -prefix $MOUNT/token/:"; v lease revoke -prefix "$MOUNT/token/" | sed 's/^/    /'
  sleep 3
  for i in "${!toks[@]}"; do TOK=${toks[$i]}; log "token $((i + 1)) now: HTTP $(code_of "$(gh_api GET /installation/repositories)")"; done
}

# scope owner/repo role [login-role]: what a token from <role> reaches, minted by a run of <repo>.
scope() {
  log "as a run of $1"; login "$1" "${3:-actions}" || return 1; mint "$2" || return 1
  log "GitHub lists for this token: $(gh_api GET /installation/repositories | sed 's/^[0-9]* //' | python3 -c 'import json,sys; print(", ".join(r["full_name"] for r in json.load(sys.stdin)["repositories"]))')"
  done_with
}

case "${1:-}" in
  setup) setup ;;
  scope) shift; scope "$@" ;;
  release) shift; release "$@" ;;
  cross-pr) shift; cross_pr "$@" ;;
  deploy) shift; deploy "$@" ;;
  kill) shift; kill_switch "$@" ;;
  *) sed -n '2,/^set -euo/p' "$0" | sed '$d' | sed 's/^# \{0,1\}//'; exit 2 ;;
esac
