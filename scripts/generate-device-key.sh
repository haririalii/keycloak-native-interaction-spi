#!/usr/bin/env bash

set -euo pipefail

require_command() {
  if ! command -v "$1" >/dev/null 2>&1; then
    echo "Missing required command: $1" >&2
    exit 1
  fi
}

require_command openssl
require_command python3

usage() {
  cat <<'EOF'
Generates a device key pair for the native interaction flow.

Usage:
  ./scripts/generate-device-key.sh [output-dir]

Arguments:
  output-dir   Optional. Directory where keys will be written.
               Default: ./tmp/device-key

Outputs:
  - device-private.pem
  - device-public.pem

Also prints:
  - a JSON-safe single-line devicePublicKey value
  - a compact base64 body derived from the PEM public key
EOF
}

if [[ "${1:-}" == "-h" || "${1:-}" == "--help" ]]; then
  usage
  exit 0
fi

output_dir="${1:-./tmp/device-key}"
private_key_path="${output_dir}/device-private.pem"
public_key_path="${output_dir}/device-public.pem"

mkdir -p "$output_dir"

openssl ecparam -name prime256v1 -genkey -noout -out "$private_key_path"
openssl ec -in "$private_key_path" -pubout -out "$public_key_path" >/dev/null 2>&1

json_safe_public_key="$(
  python3 -c '
import json
import pathlib
import sys
print(json.dumps(pathlib.Path(sys.argv[1]).read_text()))
' "$public_key_path"
)"

public_key_base64="$(
  python3 -c '
import pathlib
import sys

text = pathlib.Path(sys.argv[1]).read_text().strip().splitlines()
body = "".join(
    line for line in text
    if not line.startswith("-----BEGIN ") and not line.startswith("-----END ")
)
print(body)
' "$public_key_path"
)"

cat <<EOF
Generated device key pair:
  Private key: ${private_key_path}
  Public key:  ${public_key_path}

devicePublicKey as JSON-safe string:
${json_safe_public_key}

devicePublicKey as PEM:
$(cat "$public_key_path")

Public key body only (base64, no PEM markers):
${public_key_base64}
EOF
