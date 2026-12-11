#!/usr/bin/env bash
# Tests whether GitHub App installation tokens (stateful AND stateless) are actually
# invalidated by DELETE /installation/token.
# Usage: ./test-revoke-env.sh   (needs APP_ID, INSTALL_ID, PEM in the environment; PEM = base64-encoded key)
# The private key never leaves your machine; it is only used by openssl to sign a JWT.
set -euo pipefail
: "${APP_ID:?APP_ID not set}"; : "${INSTALL_ID:?INSTALL_ID not set}"; : "${PEM:?PEM not set}"
INST=$INSTALL_ID
# PEM is a base64-encoded key; decode to a private temp file, removed on exit
KEY=$(mktemp); chmod 600 "$KEY"; trap 'rm -f "$KEY"' EXIT
printf '%s' "$PEM" | base64 -d > "$KEY" 2>/dev/null || printf '%s' "$PEM" | base64 -D > "$KEY"
head -1 "$KEY" | grep -q 'BEGIN .*PRIVATE KEY' || { echo "PEM did not decode to a PEM private key"; exit 1; }
b64() { openssl base64 -A | tr '+/' '-_' | tr -d '='; }
now=$(date +%s)
hdr=$(printf '{"alg":"RS256","typ":"JWT"}' | b64)
pld=$(printf '{"iat":%d,"exp":%d,"iss":"%s"}' $((now-30)) $((now+300)) "$APP_ID" | b64)
sig=$(printf '%s.%s' "$hdr" "$pld" | openssl dgst -sha256 -sign "$KEY" -binary | b64)
JWT="$hdr.$pld.$sig"
API=https://api.github.com
H=(-H "Accept: application/vnd.github+json" -H "X-GitHub-Api-Version: 2022-11-28")

for mode in disabled enabled; do
  echo "=== stateless header = $mode"
  resp=""; for try in 1 2 3; do
    resp=$(curl -sS --max-time 20 -X POST "${H[@]}" -H "Authorization: Bearer $JWT" \
          -H "X-GitHub-Stateless-S2S-Token: $mode" \
          "$API/app/installations/$INST/access_tokens" -d '{"permissions":{"metadata":"read"}}' 2>&1) && break
    echo "mint attempt $try failed: $resp"; sleep 2
  done
  tok=$(printf '%s' "$resp" | python3 -c 'import sys,json
try: print(json.load(sys.stdin).get("token",""))
except Exception: print("")')
  [ -n "$tok" ] || echo "mint response: $resp"
  [ -n "$tok" ] || { echo "mint failed"; continue; }
  dots=$(printf '%s' "$tok" | tr -cd '.' | wc -c | tr -d ' ')
  echo "token length=${#tok} dots=$dots (dots>0 => stateless JWT)"
  # http METHOD PATH -> prints status, or the curl failure reason; retries transient curl failures
  http() {
    local out rc
    for try in 1 2 3; do
      out=$(curl -sS --max-time 20 -o /dev/null -w '%{http_code}' -X "$1" "${H[@]}" -H "Authorization: Bearer $tok" "$API$2" 2>&1) && rc=0 || rc=$?
      [ "$rc" = 0 ] && { echo "$out"; return; }
      sleep 2
    done
    echo "CURL-FAIL(exit $rc): $out"
  }
  echo "before revoke:    GET /installation/repositories -> $(http GET '/installation/repositories?per_page=1')  (expect 200)"
  echo "DELETE /installation/token -> $(http DELETE /installation/token)  (expect 204)"
  for i in 1 2 3; do
    echo "after revoke #$i: GET /installation/repositories -> $(http GET '/installation/repositories?per_page=1')  (expect 401 if revocation works)"; sleep 5
  done
done
