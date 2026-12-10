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
require_command python3

KEYCLOAK_BASE_URL="${KEYCLOAK_BASE_URL:-http://localhost:8080}"
REALM="${REALM:-demo}"
CLIENT_ID="${CLIENT_ID:-native-app}"
USERNAME="${USERNAME:-alice}"
PASSWORD="${PASSWORD:-secret123}"
SCOPE="${SCOPE:-openid}"
CLIENT_SECRET="${CLIENT_SECRET:-}"
DEVICE_PUBLIC_KEY="${DEVICE_PUBLIC_KEY:-}"
ATTESTATION="${ATTESTATION:-}"
DPOP_ENABLED="${DPOP_ENABLED:-true}"
DPOP_PRIVATE_KEY_PATH="${DPOP_PRIVATE_KEY_PATH:-}"

usage() {
  cat <<'EOF'
Runs the end-to-end native interaction flow against Keycloak.

Environment variables:
  KEYCLOAK_BASE_URL  Default: http://localhost:8080
  REALM              Default: demo
  CLIENT_ID          Default: native-app
  USERNAME           Default: alice
  PASSWORD           Default: secret123
  SCOPE              Default: openid
  CLIENT_SECRET      Optional. Used for confidential clients.
  DEVICE_PUBLIC_KEY  Optional. Sent on interaction start.
  ATTESTATION        Optional. Sent on interaction start.
  DPOP_ENABLED       Default: true. Adds a DPoP proof on token exchange.
  DPOP_PRIVATE_KEY_PATH
                     Optional. PEM EC private key for DPoP proof signing.
                     If omitted and DPOP is enabled, an ephemeral P-256 key is generated.

Example:
  KEYCLOAK_BASE_URL=http://localhost:8080 \
  REALM=demo \
  CLIENT_ID=native-app \
  USERNAME=alice \
  PASSWORD=secret123 \
  ./scripts/run-native-flow.sh
EOF
}

if [[ "${1:-}" == "-h" || "${1:-}" == "--help" ]]; then
  usage
  exit 0
fi

tmp_dir="$(mktemp -d)"
trap 'rm -rf "$tmp_dir"' EXIT

start_body="$tmp_dir/start.json"
identify_body="$tmp_dir/identify.json"
password_body="$tmp_dir/password.json"
token_body="$tmp_dir/token.json"

base64url_sha256() {
  printf '%s' "$1" | openssl dgst -binary -sha256 | openssl base64 -A | tr '+/' '-_' | tr -d '='
}

base64url_file() {
  openssl base64 -A < "$1" | tr '+/' '-_' | tr -d '='
}

random_verifier() {
  openssl rand -base64 64 | tr '+/' '-_' | tr -d '=\n' | cut -c1-64
}

random_uuid() {
  python3 - <<'PY'
import uuid
print(uuid.uuid4())
PY
}

extract_ec_coordinate() {
  local public_key_path="$1"
  local coordinate="$2"
  python3 - "$public_key_path" "$coordinate" <<'PY'
import re
import subprocess
import sys

public_key_path = sys.argv[1]
coordinate = sys.argv[2]
text = subprocess.check_output(
    ["openssl", "ec", "-pubin", "-in", public_key_path, "-text", "-noout"],
    text=True,
    stderr=subprocess.DEVNULL,
)
match = re.search(r"pub:\s*\n((?:\s+[0-9a-f]{2}(?::[0-9a-f]{2})*:?\n)+)", text, re.IGNORECASE)
if not match:
    raise SystemExit("Could not parse EC public key coordinates")

hex_bytes = "".join(ch for ch in match.group(1) if ch.lower() in "0123456789abcdef")
if len(hex_bytes) != 130 or not hex_bytes.startswith("04"):
    raise SystemExit(f"Unexpected uncompressed EC point length: {len(hex_bytes)}")

coords = {
    "x": hex_bytes[2:66],
    "y": hex_bytes[66:130],
}
print(coords[coordinate])
PY
}

hex_to_base64url() {
  python3 - "$1" <<'PY'
import base64
import binascii
import sys

raw = binascii.unhexlify(sys.argv[1])
print(base64.urlsafe_b64encode(raw).decode().rstrip("="))
PY
}

ecdsa_der_to_jose_base64url() {
  python3 - "$1" <<'PY'
import base64
import pathlib
import sys

data = pathlib.Path(sys.argv[1]).read_bytes()

if len(data) < 8 or data[0] != 0x30:
    raise SystemExit("Unexpected DER signature format")

pos = 1
seq_len = data[pos]
pos += 1
if seq_len & 0x80:
    len_len = seq_len & 0x7F
    seq_len = int.from_bytes(data[pos:pos + len_len], "big")
    pos += len_len

if data[pos] != 0x02:
    raise SystemExit("Missing ECDSA r component")
pos += 1
r_len = data[pos]
pos += 1
r = data[pos:pos + r_len]
pos += r_len

if data[pos] != 0x02:
    raise SystemExit("Missing ECDSA s component")
pos += 1
s_len = data[pos]
pos += 1
s = data[pos:pos + s_len]

r = int.from_bytes(r, "big").to_bytes(32, "big")
s = int.from_bytes(s, "big").to_bytes(32, "big")
jose = r + s

print(base64.urlsafe_b64encode(jose).decode().rstrip("="))
PY
}

print_request() {
  local method="$1"
  local url="$2"
  shift 2

  echo "Request: ${method} ${url}"
  echo "Headers:"

  while [[ "$#" -gt 0 ]]; do
    case "$1" in
      -H)
        echo "  $2"
        shift 2
        ;;
      *)
        shift
        ;;
    esac
  done

  echo
}

build_dpop_proof() {
  local htu="$1"
  local htm="$2"
  local private_key_path="$3"
  local public_key_path="$4"
  local public_key_json
  local x_hex
  local y_hex
  local x_b64url
  local y_b64url
  local header payload header_b64 payload_b64 signing_input signature_file signature_b64

  x_hex="$(extract_ec_coordinate "$public_key_path" x)"
  y_hex="$(extract_ec_coordinate "$public_key_path" y)"
  x_b64url="$(hex_to_base64url "$x_hex")"
  y_b64url="$(hex_to_base64url "$y_hex")"

  public_key_json="$(jq -n \
    --arg kty "EC" \
    --arg crv "P-256" \
    --arg x "$x_b64url" \
    --arg y "$y_b64url" \
    '{kty: $kty, crv: $crv, x: $x, y: $y}')"

  header="$(jq -nc --argjson jwk "$public_key_json" '{typ: "dpop+jwt", alg: "ES256", jwk: $jwk}')"
  payload="$(jq -nc \
    --arg htm "$htm" \
    --arg htu "$htu" \
    --arg jti "$(random_uuid)" \
    --argjson iat "$(date +%s)" \
    '{htm: $htm, htu: $htu, iat: $iat, jti: $jti}')"

  header_b64="$(printf '%s' "$header" | openssl base64 -A | tr '+/' '-_' | tr -d '=')"
  payload_b64="$(printf '%s' "$payload" | openssl base64 -A | tr '+/' '-_' | tr -d '=')"
  signing_input="${header_b64}.${payload_b64}"

  signature_file="$tmp_dir/dpop-signature.bin"
  printf '%s' "$signing_input" | openssl dgst -sha256 -sign "$private_key_path" -binary > "$signature_file"
  signature_b64="$(ecdsa_der_to_jose_base64url "$signature_file")"

  printf '%s.%s' "$signing_input" "$signature_b64"
}

post_json() {
  local url="$1"
  local data="$2"
  local output="$3"
  local http_code
  local curl_args=(
    -H 'Content-Type: application/json'
    -X POST "$url"
    -d "$data"
  )

  print_request "POST" "$url" "${curl_args[@]}"

  http_code="$(curl -sS -o "$output" -w '%{http_code}' \
    "${curl_args[@]}")"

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
  local curl_args=("$@")

  print_request "POST" "$url" "${curl_args[@]}"

  http_code="$(curl -sS -o "$output" -w '%{http_code}' -X POST "$url" "${curl_args[@]}")"

  if [[ "$http_code" -lt 200 || "$http_code" -ge 300 ]]; then
    echo "Request failed: POST $url (HTTP $http_code)" >&2
    cat "$output" >&2
    echo >&2
    exit 1
  fi
}

start_url="${KEYCLOAK_BASE_URL%/}/realms/${REALM}/native-auth/interactions"
token_url="${KEYCLOAK_BASE_URL%/}/realms/${REALM}/protocol/openid-connect/token"

dpop_private_key_path=""
dpop_public_key_path=""

if [[ "$DPOP_ENABLED" == "true" ]]; then
  if [[ -n "$DPOP_PRIVATE_KEY_PATH" ]]; then
    dpop_private_key_path="$DPOP_PRIVATE_KEY_PATH"
  else
    dpop_private_key_path="$tmp_dir/dpop-private.pem"
    openssl ecparam -name prime256v1 -genkey -noout -out "$dpop_private_key_path" >/dev/null 2>&1
  fi

  dpop_public_key_path="$tmp_dir/dpop-public.pem"
  openssl ec -in "$dpop_private_key_path" -pubout -out "$dpop_public_key_path" >/dev/null 2>&1
fi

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
  --data-urlencode "grant_type=urn:bank:params:oauth:grant-type:interaction-code"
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

if [[ "$DPOP_ENABLED" == "true" ]]; then
  dpop_proof="$(build_dpop_proof "$token_url" "POST" "$dpop_private_key_path" "$dpop_public_key_path")"
  form_args+=(-H "DPoP: ${dpop_proof}")
fi

echo "Redeeming interaction code for tokens"
post_form "$token_url" "$token_body" "${form_args[@]}"

echo
echo "Flow completed successfully."
echo
echo "Start response:"
jq . "$start_body"
echo
echo "Identify response:"
jq . "$identify_body"
echo
echo "Password response:"
jq . "$password_body"
echo
echo "Token response:"
jq . "$token_body"
