#!/usr/bin/env bash
#
# End-to-end verification for Warden Hub.
#
# Builds warden-server and warden into a temporary directory, starts the
# server on an ephemeral loopback port with a freshly generated master key,
# and exercises the HTTP API + CLI:
#   - normal reads redact secrets (has_* markers only)
#   - retired client execution/Projects and Reports routes have no handlers
#   - startup rejects a missing key and a key with unsafe permissions
#   - no secret string appears anywhere in captured logs/output
# The native command journeys run separately in ./cmd/warden.
#
# Requires: bash 4+, curl, openssl, jq, go, and a Linux host (the server
# enforces Linux-only master-key validation).
#
# Usage: bash scripts/test.sh

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/warden-e2e.XXXXXX")"
SERVER_PID=""
SECRET="s3cr3t-e2e-value-9f2b7d"
PORT=""

log()  { printf '== %s\n' "$*"; }
fail() { printf 'FAIL: %s\n' "$*" >&2; exit 1; }

cleanup() {
  if [ -n "$SERVER_PID" ] && kill -0 "$SERVER_PID" 2>/dev/null; then
    kill "$SERVER_PID" 2>/dev/null || true
    wait "$SERVER_PID" 2>/dev/null || true
  fi
  rm -rf "$WORK"
}
trap cleanup EXIT

# --- Frontend -------------------------------------------------------------
# The server binary embeds the generated UI, so it must exist before the
# Go build below. Locked install, tests, and production build happen here.
log "building frontend"
npm --prefix "$ROOT/web" ci --include=dev
NODE_ENV=test npm --prefix "$ROOT/web" test
NODE_ENV=production npm --prefix "$ROOT/web" run build

printf "{}\n" >"$WORK/server.json"
export WARDEN_SERVER_CONFIG="$WORK/server.json"
export WARDEN_SERVER_STATIC_FS=""


# --- Build binaries ---------------------------------------------------------
log "building binaries"
mkdir -p "$WORK/bin"
(
  cd "$ROOT"
  go build -o "$WORK/bin/warden-server" ./cmd/warden-server
  go build -o "$WORK/bin/warden" ./cmd/warden
)

# --- Server lifecycle helpers ----------------------------------------------
gen_key() { # $1 = path
  openssl rand -out "$1" 32
  chmod 0600 "$1"
}

start_server() { # $1 = port
  HOME="$WORK" USERPROFILE="$WORK" WARDEN_SERVER_LISTEN_ADDR="127.0.0.1:$1" \
  WARDEN_SERVER_DB_PATH="$WORK/warden.db" \
  WARDEN_SERVER_MASTER_KEY_PATH="$WORK/master.key" \
    "$WORK/bin/warden-server" serve >"$WORK/server.log" 2>&1 &
  SERVER_PID=$!
}

wait_healthy() { # $1 = port ; $2 = attempts
  local i
  for i in $(seq 1 "${2:-30}"); do
    if curl -fsS -o /dev/null "http://127.0.0.1:$1/api/v1/ssh-connections" 2>/dev/null; then
      return 0
    fi
    if ! kill -0 "$SERVER_PID" 2>/dev/null; then
      return 1
    fi
    sleep 0.2
  done
  return 1
}

pick_port() { printf '%s' "$(( (RANDOM % 20000) + 20000 ))"; }

start_healthy_server() {
  local attempt
  for attempt in $(seq 1 20); do
    PORT="$(pick_port)"
    if start_server "$PORT" && wait_healthy "$PORT" 10; then
      log "server healthy on 127.0.0.1:$PORT (attempt $attempt)"
      return 0
    fi
    if [ -n "$SERVER_PID" ]; then
      kill "$SERVER_PID" 2>/dev/null || true
      wait "$SERVER_PID" 2>/dev/null || true
      SERVER_PID=""
    fi
  done
  fail "server never became healthy; last log:" "$(tail -20 "$WORK/server.log" 2>/dev/null || true)"
}

stop_server() {
  if [ -n "$SERVER_PID" ] && kill -0 "$SERVER_PID" 2>/dev/null; then
    kill "$SERVER_PID" 2>/dev/null || true
    wait "$SERVER_PID" 2>/dev/null || true
  fi
  SERVER_PID=""
}

base() { printf 'http://127.0.0.1:%s' "$PORT"; }

# --- Test: startup rejects missing key -------------------------------------
log "startup rejects missing master key"
if WARDEN_SERVER_LISTEN_ADDR="127.0.0.1:$(pick_port)" \
   WARDEN_SERVER_DB_PATH="$WORK/warden-missing.db" \
   WARDEN_SERVER_MASTER_KEY_PATH="$WORK/no-such-key" \
   "$WORK/bin/warden-server" serve >"$WORK/missing-key.log" 2>&1; then
  fail "server started with a missing master key"
fi
grep -q "load master key" "$WORK/missing-key.log" \
  || fail "missing-key error did not mention master key: $(cat "$WORK/missing-key.log")"

# --- Test: startup rejects unsafe key permissions ---------------------------
log "startup rejects key with unsafe permissions"
gen_key "$WORK/unsafe.key"
chmod 0644 "$WORK/unsafe.key"
if WARDEN_SERVER_LISTEN_ADDR="127.0.0.1:$(pick_port)" \
   WARDEN_SERVER_DB_PATH="$WORK/warden-unsafe.db" \
   WARDEN_SERVER_MASTER_KEY_PATH="$WORK/unsafe.key" \
   "$WORK/bin/warden-server" serve >"$WORK/unsafe-key.log" 2>&1; then
  fail "server started with a key that has unsafe permissions"
fi
grep -q "unsafe permissions" "$WORK/unsafe-key.log" \
  || fail "unsafe-key error did not mention permissions: $(cat "$WORK/unsafe-key.log")"

# --- Main server lifecycle --------------------------------------------------
log "generating master key"
gen_key "$WORK/master.key"

log "starting server"
start_healthy_server
API="$(base)"

# --- Test: every emitted UI asset is served ---------------------------------
log "every embedded UI asset is served"
while IFS= read -r -d '' asset; do
  rel="${asset#"$ROOT/internal/web/dist/"}"
  case "$rel" in .vite/manifest.json) continue ;; esac
  curl -fsS -o /dev/null "$(base)/$rel" \
    || fail "embedded UI asset unavailable: /$rel"
done < <(find "$ROOT/internal/web/dist" -type f -print0)

log "index.html is served with only local references"
index_html="$(curl -fsS "$(base)/")"
printf '%s' "$index_html" | grep -q '<div id="root">' \
  || fail "index.html missing the app root mount"
printf '%s' "$index_html" | grep -q '/assets/' \
  || fail "index.html has no local asset reference"
if printf '%s' "$index_html" | grep -Eq 'https?://'; then
  fail "index.html references an external http(s) URL"
fi
if printf '%s' "$index_html" | grep -Eq '//[A-Za-z0-9]'; then
  fail "index.html references a protocol-relative URL"
fi

# --- Test: profile CRUD redaction ------------------------------------------
log "list starts empty"
body="$(curl -fsS "$API/api/v1/ssh-connections")"
[ "$body" = "[]" ] || fail "initial ssh-connections list = $body, want []"

log "create ssh connection with secret"
create_json="$(
  curl -fsS -X POST "$API/api/v1/ssh-connections" \
    -H 'Content-Type: application/json' \
    -d "{\"name\":\"e2e-host\",\"host\":\"example.invalid\",\"port\":22,\"username\":\"deploy\",\"password\":\"$SECRET\",\"jump_connection_ids\":\"[]\"}"
)"
E2E_ID="$(printf '%s' "$create_json" | jq -r '.id')"
[ "$E2E_ID" -gt 0 ] 2>/dev/null || fail "create returned no id: $create_json"

log "list redacts the secret"
list_json="$(curl -fsS "$API/api/v1/ssh-connections")"
printf '%s' "$list_json" | grep -q '"has_password":true' \
  || fail "list lacks has_password marker"
if printf '%s' "$list_json" | grep -qF "$SECRET"; then
  fail "list response leaked the secret"
fi

# --- Test: DB CRUD redaction ----------------------------------------------
log "create db connection with secret"
db_create_json="$(
  curl -fsS -X POST "$API/api/v1/db-connections" \
    -H 'Content-Type: application/json' \
    -d "{\"name\":\"e2e-db\",\"host\":\"db.invalid\",\"port\":3306,\"username\":\"app\",\"password\":\"$SECRET\",\"database\":\"appdb\",\"ssh_connection_id\":0}"
)"
DB_ID="$(printf '%s' "$db_create_json" | jq -r '.id')"
[ "$DB_ID" -gt 0 ] 2>/dev/null || fail "db create returned no id: $db_create_json"

log "db list redacts the secret"
db_list_json="$(curl -fsS "$API/api/v1/db-connections")"
printf '%s' "$db_list_json" | grep -q '"has_password":true' \
  || fail "db list lacks has_password marker"
if printf '%s' "$db_list_json" | grep -qF "$SECRET"; then
  fail "db list response leaked the secret"
fi

log "removed HTTP routes return not found"
not_found() {
  local method=$1 route=$2 code
  code="$(curl -sS -o "$WORK/retired.json" -w '%{http_code}' -X "$method" "$API$route")"
  [ "$code" = 404 ] || fail "$method $route returned $code, want 404"
  ! grep -qF "$SECRET" "$WORK/retired.json" || fail "$route returned a secret"
}
not_found GET "/api/v1/transport/ssh/$E2E_ID"
not_found GET "/api/v1/transport/db/$DB_ID"
not_found POST "/api/v1/http-connections/1/request"
not_found GET "/projects"
not_found GET "/api/v1/projects"
not_found POST "/api/v1/reports"

log "client help works offline"
"$WORK/bin/warden" --config "$WORK/absent.json" ssh --help | grep -q 'warden ssh'
if "$WORK/bin/warden" wish ssh --help >"$WORK/retired.out" 2>"$WORK/retired.err"; then
  fail "retired wish prefix still works"
fi
grep -q 'unknown command "wish"' "$WORK/retired.err"

# --- Test: no secret in logs -------------------------------------------------
log "no secret anywhere in captured logs"
if grep -qF "$SECRET" "$WORK/server.log" 2>/dev/null; then
  fail "server log contains the secret"
fi

log "ALL E2E CHECKS PASSED (server port $PORT)"
