#!/usr/bin/env bash
# F-12 demo: fires N uploads at once from one fresh account and counts the answers.
# Usage: ./f12-race.sh [base url] [N]      (defaults: http://localhost:3001 30)
# The limits are 20 uploads per minute and 20 unsent attachments per user, so more than 20 x 201 is the bypass.
# Needs curl 7.66+ (parallel mode), jq and ImageMagick (magick).
set -euo pipefail
BASE=${1:-http://localhost:3001}; N=${2:-30}
T=$(mktemp -d); J="$T/jar"; trap 'rm -rf "$T"' EXIT
U="race_$(date +%s)"; PW='Race-Test-Passphrase-2026'

# 1. anonymous CSRF token, then register a fresh account (no limit on registration: F-16)
TOK=$(curl -s -c "$J" -b "$J" "$BASE/api/auth/csrf" | jq -r .csrf_token)
TOK=$(curl -s -c "$J" -b "$J" -H "X-CSRF-Token: $TOK" -H 'Content-Type: application/json' \
  -d "{\"username\":\"$U\",\"email\":\"$U@example.test\",\"password\":\"$PW\",\"display_name\":\"$U\"}" \
  "$BASE/api/auth/register" | jq -r .csrf_token)
# 2. a group to upload into
CHAT=$(curl -s -c "$J" -b "$J" -H "X-CSRF-Token: $TOK" -H 'Content-Type: application/json' \
  -d '{"type":"group","name":"race test","memberIds":[3]}' "$BASE/api/chats" | jq -r .chat.id)
# 3. a noise JPEG (about 2 MB) so each re-encode takes long enough for the requests to overlap
magick -size 1400x1400 xc: +noise Random -quality 92 "$T/n.jpg"
echo "account $U, chat $CHAT, image $(wc -c < "$T/n.jpg" | tr -d ' ') bytes, $N uploads in parallel"

# 4. N uploads in one curl process, all started at once
args=()
for i in $(seq 1 "$N"); do
  args+=(--next -s -o /dev/null -w '%{http_code}\n' -b "$J" -H "X-CSRF-Token: $TOK" -F "files=@$T/n.jpg;filename=n$i.jpg" "$BASE/api/chats/$CHAT/uploads")
done
curl -Z --parallel-immediate --parallel-max "$N" "${args[@]:1}" | sort | uniq -c
echo "limit: 20 per minute. More than 20 x 201 = limit bypassed (F-12)."
