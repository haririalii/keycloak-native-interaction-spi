#!/usr/bin/env bash

set -euo pipefail

require_command() {
  if ! command -v "$1" >/dev/null 2>&1; then
    echo "Missing required command: $1" >&2
    exit 1
  fi
}

require_command curl
require_command jq
require_command openssl

BASE_URL="${BASE_URL:-http://localhost:8088}"
TOKEN_PATH="${TOKEN_PATH:-/api/v1/auth/token}"
KEYCLOAK_BASE_URL="${KEYCLOAK_BASE_URL:-http://localhost:8080}"
REALM="${REALM:-demo}"
GRANT_TYPE="${GRANT_TYPE:-urn:bank:params:oauth:grant-type:interaction-code}"
CLIENT_ID="${CLIENT_ID:-native-app}"
CLIENT_SECRET="${CLIENT_SECRET:-}"
USERNAME="${USERNAME:-alice}"
PASSWORD="${PASSWORD:-secret123}"
SCOPE="${SCOPE:-openid}"
DEVICE_PUBLIC_KEY="${DEVICE_PUBLIC_KEY:-}"
ATTESTATION="${ATTESTATION:-}"
COOKIE_JAR="${COOKIE_JAR:-./scripts/browser-session-cookies.txt}"

usage() {
  cat <<'EOF'
Runs the native interaction flow, then exchanges the interaction code at the
browser-session token API.

Defaults to:
  Native flow against http://localhost:8080/realms/demo/native-auth
  POST http://localhost:8087/token

Environment variables:
  KEYCLOAK_BASE_URL  Default: http://localhost:8080
  REALM              Default: demo
  BASE_URL           Default: http://localhost:8088
  TOKEN_PATH         Default: /token
  GRANT_TYPE         Default: urn:bank:params:oauth:grant-type:interaction-code
  CLIENT_ID          Default: native-app
  USERNAME           Default: alice
  PASSWORD           Default: secret123
  SCOPE              Default: openid
  CLIENT_SECRET      Optional. Used for confidential clients.
  DEVICE_PUBLIC_KEY  Optional. Sent on interaction start.
  ATTESTATION        Optional. Sent on interaction start.
  COOKIE_JAR         Default: ./scripts/browser-session-cookies.txt

Examples:
  KEYCLOAK_BASE_URL=http://localhost:8080 \
  BASE_URL=http://localhost:8087 \
  REALM=demo \
  CLIENT_ID=native-app \
  USERNAME=alice \
  PASSWORD=secret123 \
  ./scripts/get-browser-session-token.sh

On success the API sets session cookies. This script stores them in COOKIE_JAR
and prints the JSON response body, which contains token metadata only.
EOF
}

if [[ "${1:-}" == "-h" || "${1:-}" == "--help" ]]; then
  usage
  exit 0
fi

if [[ "$TOKEN_PATH" != /* ]]; then
  TOKEN_PATH="/${TOKEN_PATH}"
fi

token_url="${BASE_URL%/}${TOKEN_PATH}"
start_url="${KEYCLOAK_BASE_URL%/}/realms/${REALM}/native-auth/interactions"

tmp_dir="$(mktemp -d)"
trap 'rm -rf "$tmp_dir"' EXIT

start_body="$tmp_dir/start.json"
identify_body="$tmp_dir/identify.json"
password_body="$tmp_dir/password.json"
token_body="$tmp_dir/token.json"

base64url_sha256() {
  printf '%s' "$1" | openssl dgst -binary -sha256 | openssl base64 -A | tr '+/' '-_' | tr -d '='
}

random_verifier() {
  openssl rand -base64 64 | tr '+/' '-_' | tr -d '=\n' | cut -c1-64
}

post_json() {
  local url="$1"
  local data="$2"
  local output="$3"
  local http_code

  http_code="$(curl -sS -o "$output" -w '%{http_code}' \
    -H 'Content-Type: application/json' \
    -X POST "$url" \
    -d "$data")"

  if [[ "$http_code" -lt 200 || "$http_code" -ge 300 ]]; then
    echo "Request failed: POST $url (HTTP $http_code)" >&2
    cat "$output" >&2
    echo >&2
    exit 1
  fi
}

post_form() {
  local url="$1"
  local output="$2"
  shift 2
  local http_code

  http_code="$(curl -sS -o "$output" -w '%{http_code}' -X POST "$url" "$@")"

  if [[ "$http_code" -lt 200 || "$http_code" -ge 300 ]]; then
    echo "Request failed: POST $url (HTTP $http_code)" >&2
    cat "$output" >&2
    echo >&2
    exit 1
  fi
}

code_verifier="$(random_verifier)"
code_challenge="$(base64url_sha256 "$code_verifier")"

start_payload="$(jq -n \
  --arg clientId "$CLIENT_ID" \
  --arg codeChallenge "$code_challenge" \
  --arg codeChallengeMethod "S256" \
  --arg devicePublicKey "$DEVICE_PUBLIC_KEY" \
  --arg attestation "$ATTESTATION" \
  '{
    clientId: $clientId,
    codeChallenge: $codeChallenge,
    codeChallengeMethod: $codeChallengeMethod
  }
  + (if $devicePublicKey == "" then {} else {devicePublicKey: $devicePublicKey} end)
  + (if $attestation == "" then {} else {attestation: $attestation} end)')"

echo "Starting interaction against ${start_url} ${start_payload}"
post_json "$start_url" "$start_payload" "$start_body"

interaction_handle="$(jq -r '.interactionHandle' "$start_body")"
next_step="$(jq -r '.next.type // empty' "$start_body")"

if [[ -z "$interaction_handle" || "$interaction_handle" == "null" ]]; then
  echo "Keycloak response did not include interactionHandle" >&2
  cat "$start_body" >&2
  exit 1
fi

echo "Interaction handle: $interaction_handle"
echo "Next step: ${next_step:-unknown}"

identify_url="${KEYCLOAK_BASE_URL%/}/realms/${REALM}/native-auth/interactions/${interaction_handle}/steps/user_identifier"
identify_payload="$(jq -n --arg username "$USERNAME" '{username: $username}')"

echo "Identifying user ${USERNAME}"
post_json "$identify_url" "$identify_payload" "$identify_body"
echo "Identify response: $(cat "$identify_body")"

password_url="${KEYCLOAK_BASE_URL%/}/realms/${REALM}/native-auth/interactions/${interaction_handle}/steps/password"
password_payload="$(jq -n --arg password "$PASSWORD" '{password: $password}')"

echo "Submitting password"
post_json "$password_url" "$password_payload" "$password_body"

interaction_code="$(jq -r '.interactionCode' "$password_body")"
code_expires_in="$(jq -r '.expiresIn // empty' "$password_body")"

if [[ -z "$interaction_code" || "$interaction_code" == "null" ]]; then
  echo "Keycloak response did not include interactionCode" >&2
  cat "$password_body" >&2
  exit 1
fi

echo "Interaction code received (expires in ${code_expires_in:-unknown}s)"

form_args=(
  -H "Content-Type: application/x-www-form-urlencoded"
  -b "$COOKIE_JAR"
  -c "$COOKIE_JAR"
  --data-urlencode "grant_type=${GRANT_TYPE}"
  --data-urlencode "client_id=${CLIENT_ID}"
  --data-urlencode "interaction_code=${interaction_code}"
  --data-urlencode "code_verifier=${code_verifier}"
)

if [[ -n "$SCOPE" ]]; then
  form_args+=(--data-urlencode "scope=${SCOPE}")
fi

if [[ -n "$CLIENT_SECRET" ]]; then
  form_args+=(--data-urlencode "client_secret=${CLIENT_SECRET}")
fi

echo "Redeeming interaction code for browser session"
post_form "$token_url" "$token_body" "${form_args[@]}"

echo "Session cookies saved to ${COOKIE_JAR}" >&2
jq . "$token_body"
