#!/usr/bin/env bash
# Checks that a revoked GitHub App installation token is rejected on REST, GraphQL and Git-over-HTTPS.
# Usage: ./test-revoke-surfaces.sh   (needs GITHUB_APP_ID, GITHUB_APP_INSTALLATION_ID, GITHUB_APP_PRIVATE_KEY_BASE64 in the environment)
# The token is never printed. The key is decoded to a mode-600 temp file that is removed on exit.
set -euo pipefail
: "${GITHUB_APP_ID:?GITHUB_APP_ID not set}"; : "${GITHUB_APP_INSTALLATION_ID:?GITHUB_APP_INSTALLATION_ID not set}"; : "${GITHUB_APP_PRIVATE_KEY_BASE64:?GITHUB_APP_PRIVATE_KEY_BASE64 not set}"
KEY=$(mktemp); chmod 600 "$KEY"; trap 'rm -f "$KEY"' EXIT
printf '%s' "$GITHUB_APP_PRIVATE_KEY_BASE64" | base64 -d > "$KEY" 2>/dev/null || printf '%s' "$GITHUB_APP_PRIVATE_KEY_BASE64" | base64 -D > "$KEY"
head -1 "$KEY" | grep -q 'BEGIN .*PRIVATE KEY' || { echo "GITHUB_APP_PRIVATE_KEY_BASE64 did not decode to a PEM private key"; exit 1; }

b64() { openssl base64 -A | tr '+/' '-_' | tr -d '='; }
now=$(date +%s)
hdr=$(printf '{"alg":"RS256","typ":"JWT"}' | b64)
pld=$(printf '{"iat":%d,"exp":%d,"iss":"%s"}' $((now-30)) $((now+300)) "$GITHUB_APP_ID" | b64)
sig=$(printf '%s.%s' "$hdr" "$pld" | openssl dgst -sha256 -sign "$KEY" -binary | b64)
JWT="$hdr.$pld.$sig"
API=https://api.github.com
H=(-H "Accept: application/vnd.github+json" -H "X-GitHub-Api-Version: 2022-11-28")

# Mint with the installation's full granted permissions (no narrowing)
resp=""; for try in 1 2 3; do
  resp=$(curl -sS --max-time 20 -X POST "${H[@]}" -H "Authorization: Bearer $JWT" \
        "$API/app/installations/$GITHUB_APP_INSTALLATION_ID/access_tokens" \
        -d '{}' 2>&1) && break
  echo "mint attempt $try failed: $resp"; sleep 2
done
tok=$(printf '%s' "$resp" | python3 -c 'import sys,json
try: print(json.load(sys.stdin).get("token",""))
except Exception: print("")')
[ -n "$tok" ] || { echo "mint failed: $resp"; exit 1; }
echo "granted permissions: $(printf '%s' "$resp" | python3 -c 'import sys,json;print(json.load(sys.stdin).get("permissions"))')"
echo "token length=${#tok} dots=$(printf '%s' "$tok" | tr -cd '.' | wc -c | tr -d ' ')"

# Pick a repo the installation can see
info=$(curl -sS --max-time 20 "${H[@]}" -H "Authorization: Bearer $tok" "$API/installation/repositories?per_page=1" \
       | python3 -c 'import sys,json;r=json.load(sys.stdin)["repositories"];print((r[0]["full_name"]+" private="+str(r[0]["private"])) if r else "")')
[ -n "$info" ] || { echo "installation has no accessible repositories"; exit 1; }
repo=${info%% *}
owner=${repo%%/*}; name=${repo##*/}
echo "using repo: $info"
echo "(if contents is not granted or the repo is public, the Git check only shows that a revoked token is rejected, not that it ever authorised a clone)"

basic=$(printf 'x-access-token:%s' "$tok" | openssl base64 -A)

rest() { curl -sS --max-time 20 -o /dev/null -w '%{http_code}' "${H[@]}" -H "Authorization: Bearer $tok" "$API/repos/$repo" 2>&1 || echo "CURL-FAIL"; }
gql() {
  local q out; q=$(printf '{"query":"{ repository(owner:\\"%s\\", name:\\"%s\\") { id } }"}' "$owner" "$name")
  out=$(curl -sS --max-time 20 -w ' HTTP %{http_code}' -X POST -H "Authorization: Bearer $tok" -d "$q" "$API/graphql" 2>&1) || out="CURL-FAIL $out"
  printf '%s' "$out" | tr -d '\n' | cut -c1-160
}
gitc() {
  local out rc=0
  out=$(GIT_TERMINAL_PROMPT=0 git -c credential.helper= -c http.extraheader="Authorization: Basic $basic" \
        ls-remote "https://github.com/$repo.git" HEAD 2>&1) || rc=$?
  if [ "$rc" = 0 ]; then echo "OK (ls-remote succeeded)"; else echo "REJECTED exit=$rc: $(printf '%s' "$out" | head -1)"; fi
}
report() { echo "  REST    : $(rest)"; echo "  GraphQL : $(gql)"; echo "  Git     : $(gitc)"; }

echo "--- BEFORE revoke (all three should succeed)"; report
echo "--- DELETE /installation/token -> $(curl -sS --max-time 20 -o /dev/null -w '%{http_code}' -X DELETE "${H[@]}" -H "Authorization: Bearer $tok" "$API/installation/token" 2>&1)  (expect 204)"
for wait in 0 5 30 60; do
  sleep "$wait"
  echo "--- AFTER revoke, +${wait}s since previous check (all three should be rejected)"; report
done
