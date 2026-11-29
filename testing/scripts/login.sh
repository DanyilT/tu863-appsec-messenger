#!/bin/sh
# Log in with curl and keep the session for scripted tests.
# Usage: . ./login.sh <username> [password] [base-url]
#   Sets JAR (cookie jar file) and CSRF (token); then call: api METHOD PATH [JSON]
U=${1:?username}; P=${2:-Messenger-Demo-2026}; BASE=${3:-${BASE:-http://localhost:3001}}
JAR=${JAR_DIR:-/tmp}/jar-$U.txt; rm -f "$JAR"
CSRF=$(curl -sk -c "$JAR" -b "$JAR" "$BASE/api/auth/csrf" | jq -r '.csrf_token // .csrfToken // empty')
RESP=$(curl -sk -c "$JAR" -b "$JAR" -D "$JAR.h" -H 'Content-Type: application/json' -H "X-CSRF-Token: $CSRF" \
  -d "{\"username\":\"$U\",\"password\":\"$P\"}" "$BASE/api/auth/login")
NEW=$(echo "$RESP" | jq -r ".csrf_token // empty" 2>/dev/null); [ -n "$NEW" ] && CSRF=$NEW
echo "login $U -> $RESP" >&2
api() { curl -sk -c "$JAR" -b "$JAR" -H 'Content-Type: application/json' -H "X-CSRF-Token: $CSRF" -X "$1" ${3:+-d "$3"} "$BASE$2"; echo; }
