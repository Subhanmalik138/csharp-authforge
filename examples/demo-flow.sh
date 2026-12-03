#!/usr/bin/env bash
# AuthForge demo flow: seed -> serve -> authorize -> exchange -> introspect
# -> revoke, all against a live server on http://127.0.0.1:5299.
# Uses the RFC 7636 Appendix B PKCE test vector so no extra tooling is needed.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
DATA="$(mktemp -d)/authforge-demo-data"
CLI="dotnet $ROOT/src/AuthForge.Cli/bin/Release/net8.0/AuthForge.Cli.dll"
SERVER="dotnet $ROOT/src/AuthForge.Server/bin/Release/net8.0/AuthForge.Server.dll"
BASE="http://127.0.0.1:5299"

VERIFIER="dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
CHALLENGE="E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"

echo "== seed =="
$CLI seed --data "$DATA" > /dev/null

echo "== serve (background) =="
$SERVER serve --port 5299 --data "$DATA" > /tmp/authforge-demo.log 2>&1 &
SERVER_PID=$!
trap 'kill $SERVER_PID 2>/dev/null || true' EXIT
sleep 3

echo "== authorize (login as alice / wonderland) =="
LOCATION=$(curl -s -i -X POST "$BASE/authorize" \
  --data-urlencode "client_id=demo-app" \
  --data-urlencode "redirect_uri=http://localhost:8080/callback" \
  --data-urlencode "scope=openid read" \
  --data-urlencode "state=xyz" \
  --data-urlencode "code_challenge=$CHALLENGE" \
  --data-urlencode "code_challenge_method=S256" \
  --data-urlencode "username=alice" \
  --data-urlencode "password=wonderland" \
  | grep -i '^location:' | tr -d '\r' | cut -d' ' -f2-)
echo "redirected to: $LOCATION"
CODE=$(echo "$LOCATION" | sed -n 's/.*code=\([^&]*\).*/\1/p')

echo "== exchange code for tokens =="
TOKENS=$(curl -s -X POST "$BASE/token" \
  --data-urlencode "grant_type=authorization_code" \
  --data-urlencode "code=$CODE" \
  --data-urlencode "redirect_uri=http://localhost:8080/callback" \
  --data-urlencode "code_verifier=$VERIFIER" \
  --data-urlencode "client_id=demo-app")
echo "$TOKENS" | python3 -m json.tool | head -20
ACCESS_TOKEN=$(echo "$TOKENS" | python3 -c "import sys,json; print(json.load(sys.stdin)['access_token'])")
REFRESH_TOKEN=$(echo "$TOKENS" | python3 -c "import sys,json; print(json.load(sys.stdin)['refresh_token'])")

echo "== introspect access token =="
curl -s -X POST "$BASE/introspect" \
  --data-urlencode "token=$ACCESS_TOKEN" \
  --data-urlencode "client_id=demo-service" \
  --data-urlencode "client_secret=demo-service-secret" | python3 -m json.tool

echo "== refresh grant =="
curl -s -X POST "$BASE/token" \
  --data-urlencode "grant_type=refresh_token" \
  --data-urlencode "refresh_token=$REFRESH_TOKEN" \
  --data-urlencode "client_id=demo-app" | python3 -m json.tool | head -12

echo "== revoke access token, then introspect again =="
curl -s -o /dev/null -w "revoke: %{http_code}\n" -X POST "$BASE/revoke" \
  --data-urlencode "token=$ACCESS_TOKEN" \
  --data-urlencode "token_type_hint=access_token" \
  --data-urlencode "client_id=demo-service" \
  --data-urlencode "client_secret=demo-service-secret"
curl -s -X POST "$BASE/introspect" \
  --data-urlencode "token=$ACCESS_TOKEN" \
  --data-urlencode "client_id=demo-service" \
  --data-urlencode "client_secret=demo-service-secret"
echo
echo "demo complete."
