#!/usr/bin/env bash
# F-16 check: registers N fresh accounts from this machine, each with a new X-Forwarded-For value, and prints the
# status codes. v1: all 201 (no limit; the header is not even needed). v2: 201 for the first 5 in an hour, then 429;
# the forged header changes nothing unless the server runs with TRUST_PROXY set.
# Usage: ./f16-register.sh [base url] [N]      (defaults: http://localhost:3001 8)
set -euo pipefail
BASE=${1:-http://localhost:3001}; N=${2:-8}
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
for i in $(seq 1 "$N"); do
  J="$T/jar$i"; U="reg$(date +%s)_$i"
  TOK=$(curl -s -c "$J" -b "$J" "$BASE/api/auth/csrf" | jq -r .csrf_token)
  CODE=$(curl -s -o "$T/out" -w '%{http_code}' -c "$J" -b "$J" -H "X-CSRF-Token: $TOK" -H 'Content-Type: application/json' -H "X-Forwarded-For: 10.66.0.$i" \
    -d "{\"username\":\"$U\",\"email\":\"$U@example.test\",\"password\":\"Register-Test-Passphrase-2026\",\"display_name\":\"$U\"}" "$BASE/api/auth/register")
  echo "$i $U X-Forwarded-For 10.66.0.$i -> $CODE $(head -c 90 "$T/out")"
done
