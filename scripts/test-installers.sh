#!/usr/bin/env bash
#
# Smoke tests for release installers using local, checksum-verified assets.
#
# Usage: bash scripts/test-installers.sh

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/warden-installers.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT

RELEASE="$WORK/release"
HOME_DIR="$WORK/home"
mkdir -p "$RELEASE" "$HOME_DIR"

make_release() {
  local server_marker=$1 client_marker=$2
  printf '%s\n' "$server_marker" > "$RELEASE/warden-server-linux-amd64"
  printf '%s\n' "$client_marker" > "$RELEASE/warden-linux-amd64"
  printf '%s\n' "$client_marker" > "$RELEASE/warden.exe"
  (
    cd "$RELEASE"
    sha256sum warden-server-linux-amd64 warden-linux-amd64 warden.exe > SHA256SUMS
  )
}

run_client_install() {
  printf '%s\n' "$1" | \
    HOME="$HOME_DIR" \
    XDG_CONFIG_HOME="$HOME_DIR/.config" \
    WARDEN_RELEASE_BASE_URL="file://$RELEASE" \
    WARDEN_INSTALL_DIR="$HOME_DIR/.local/bin" \
    WARDEN_CLIENT_CONFIG="${CLIENT_CONFIG_OVERRIDE:-}" \
    WARDEN_CLIENT_CONFIG_FILE= \
    WARDEN_PROMPT_INPUT=/dev/stdin \
    bash "$ROOT/scripts/install-client.sh"
}

run_server_install() {
  printf '%s\n%s\n%s\n' "$1" "$2" "$3" | \
    HOME="$HOME_DIR" \
    WARDEN_RELEASE_BASE_URL="file://$RELEASE" \
    WARDEN_SERVER_DIR="$HOME_DIR/.warden" \
    WARDEN_PROMPT_INPUT=/dev/stdin \
    bash "$ROOT/scripts/install-server.sh" | tee "$WORK/server-install-output"
}

make_release server-v1 client-v1
run_client_install "warden.example:2222"
client_config="$HOME_DIR/.config/warden/client.json"
client_binary="$HOME_DIR/.local/bin/warden"
printf '{\n  "wish_addr": "warden.example:2222"\n}\n' >"$WORK/expected-client.json"
cmp "$WORK/expected-client.json" "$client_config"
[ "$(stat -c %a "$client_config")" = 600 ]
grep -q 'client-v1' "$client_binary"
cat >"$client_config" <<'JSON'
 {
   "\u0077ish_addr"
       : "[2001:db8::1]:2200"
 }
JSON
cp "$client_config" "$WORK/client-before.json"

make_release server-v2 client-v2
run_client_install "ignored.invalid:1234"
cmp "$client_config" "$WORK/client-before.json"
grep -q 'client-v2' "$client_binary"

# The CLI accepts brackets around a hostname too; do not rewrite that spelling.
printf ' { "wish_addr": "[hub.example]:2222" }\n' >"$client_config"
cp "$client_config" "$WORK/bracketed-host-before.json"
make_release server-v2 client-v2-bracketed
run_client_install "ignored.invalid:1234"
cmp "$WORK/bracketed-host-before.json" "$client_config"
cmp "$RELEASE/warden-linux-amd64" "$client_binary"

# A fresh install does not require Python. An update without it stops before curl.
mkdir "$WORK/no-python"
for utility in awk bash chmod curl dirname install ln mkdir mktemp rm sha256sum touch; do
  ln -s "$(command -v "$utility")" "$WORK/no-python/$utility"
done
custom_client_config="$HOME_DIR/custom/client.json"
PATH="$WORK/no-python" CLIENT_CONFIG_OVERRIDE="$custom_client_config" run_client_install '[::1]:2222'
printf '{\n  "wish_addr": "[::1]:2222"\n}\n' >"$WORK/expected-client.json"
cmp "$WORK/expected-client.json" "$custom_client_config"

mkdir "$WORK/preflight-hook"
cat >"$WORK/preflight-hook/curl" <<'SH'
#!/usr/bin/env bash
touch "$DOWNLOAD_ATTEMPT"
exit 1
SH
chmod +x "$WORK/preflight-hook/curl"
cp "$client_binary" "$WORK/client-before.bin"
make_release server-v2 client-should-not-install
if PATH="$WORK/preflight-hook:$WORK/no-python" DOWNLOAD_ATTEMPT="$WORK/download-attempt" \
  CLIENT_CONFIG_OVERRIDE="$custom_client_config" run_client_install '' >"$WORK/no-python.out" 2>"$WORK/no-python.err"; then
  echo 'client installer accepted an existing config without a parser' >&2
  exit 1
fi
[ ! -e "$WORK/download-attempt" ]
grep -Fq 'required command not found: python3' "$WORK/no-python.err"
cmp "$WORK/expected-client.json" "$custom_client_config"
cmp "$client_binary" "$WORK/client-before.bin"

reject_existing_config() {
  local label=$1 json=$2 diagnostic=$3
  printf '%s\n' "$json" >"$custom_client_config"
  cp "$custom_client_config" "$WORK/config-before.json"
  if PATH="$WORK/preflight-hook:$PATH" DOWNLOAD_ATTEMPT="$WORK/download-attempt" \
    CLIENT_CONFIG_OVERRIDE="$custom_client_config" run_client_install '' >"$WORK/preflight.out" 2>"$WORK/preflight.err"; then
    echo "client installer accepted $label config" >&2
    exit 1
  fi
  if [ -e "$WORK/download-attempt" ]; then
    echo "client installer tried to download with $label config" >&2
    exit 1
  fi
  if ! grep -Fq "$diagnostic" "$WORK/preflight.err"; then
    echo "missing preflight diagnostic for $label:" >&2
    cat "$WORK/preflight.err" >&2
    exit 1
  fi
  cmp "$custom_client_config" "$WORK/config-before.json"
  cmp "$client_binary" "$WORK/client-before.bin"
}

reject_existing_config 'multiline legacy' '{
  "api_base_url"
    : "https://web.example:8080",
  "wish_addr": "hub.example:2222"
}' 'remove api_base_url and timeout'
grep -Fq 'Wish SSH host:port, not the web URL' "$WORK/preflight.err"
reject_existing_config 'escaped legacy key' '{"API\u005fBASE_URL":"https://web.example:8080"}' 'remove api_base_url and timeout'
reject_existing_config 'escaped timeout' '{"\u0074imeout":"30s","wish_addr":"hub.example:2222"}' 'remove api_base_url and timeout'
for invalid in '{' '[]' 'null' '{"wish_addr":"hub.example:2222"} {}' '{}' \
  '{"wish_addr":2222}' '{"wish_addr":"hub.example:2222","other":true}' \
  '{"wish_addr":"hub.example:2222","\u0077ish_addr":"other.example:2222"}' \
  '{"wish_addr":"hub.example:22\u000022"}' '{"wish_addr":"https://web.example"}' \
  '{"wish_addr":"[user@hub.example]:2222"}' '{"wish_addr":"[hub.example%zone]:2222"}' \
  '{"wish_addr":"[hub.example]:65536"}' '{"wish_addr":"[hub.example:2222"}'; do
  reject_existing_config "$invalid" "$invalid" 'invalid client config'
done

linked_config="$HOME_DIR/config-link.json"
ln -s "$custom_client_config" "$linked_config"
if CLIENT_CONFIG_OVERRIDE="$linked_config" run_client_install '' >"$WORK/link.out" 2>"$WORK/link.err"; then
  echo 'installer accepted config path through a symbolic link' >&2
  exit 1
fi
[ -L "$linked_config" ]
cmp "$custom_client_config" "$WORK/config-before.json"

# Simulate another writer publishing the config after preflight, at download time.
mkdir "$WORK/download-hook"
cat >"$WORK/download-hook/curl" <<'SH'
#!/usr/bin/env bash
if [ ! -e "$RACING_CONFIG" ]; then
  printf '%s\n' '{"wish_addr":"other-writer.invalid:3333"}' >"$RACING_CONFIG"
fi
exec "$REAL_CURL" "$@"
SH
chmod +x "$WORK/download-hook/curl"
race_config="$HOME_DIR/raced.json"
make_release server-v2 client-v2
real_curl="$(command -v curl)"
if PATH="$WORK/download-hook:$PATH" REAL_CURL="$real_curl" RACING_CONFIG="$race_config" \
  CLIENT_CONFIG_OVERRIDE="$race_config" run_client_install 'hub.invalid:2222' >"$WORK/race.out" 2>"$WORK/race.err"; then
  echo 'installer silently accepted a conflicting config publication' >&2
  exit 1
fi
grep -q 'without replacing it' "$WORK/race.err"
grep -Fxq '{"wish_addr":"other-writer.invalid:3333"}' "$race_config"
make_release server-v2 client-should-not-install

mkdir "$HOME_DIR/fresh"
for invalid_endpoint in '' 'https://warden.example:8080' 'warden.example' 'https://warden.example/%zz' 'warden.example:0' 'warden.example:65536' '2001:db8::1:2222' '[:::]:2222' 'bad"host:2222' 'user@example.org:2222'; do
  fresh="$HOME_DIR/fresh/client.json"
  if CLIENT_CONFIG_OVERRIDE="$fresh" run_client_install "$invalid_endpoint" >/dev/null 2>&1; then
    echo "client installer accepted invalid Wish address: $invalid_endpoint" >&2
    exit 1
  fi
  [ ! -e "$fresh" ]
done
grep -q 'client-v2' "$client_binary"
make_release server-v2 client-v2

run_server_install "127.0.0.1" "18080" ""
server_dir="$HOME_DIR/.warden"
server_config="$server_dir/server.json"
server_binary="$server_dir/warden-server"
service_file="$server_dir/warden-server.service"
grep -q '"listen_addr": "127.0.0.1:18080"' "$server_config"
grep -q '"db_path": "'$server_dir'/warden.db"' "$server_config"
grep -q 'ExecStart=' "$service_file"
if command -v systemd-analyze >/dev/null 2>&1; then
  systemd-analyze verify "$service_file"
fi
[ "$(wc -c < "$server_dir/master.key")" -eq 32 ]
key_before=$(sha256sum "$server_dir/master.key")
printf 'database marker\n' > "$server_dir/warden.db"

grep -q 'systemctl --user restart warden-server' "$WORK/server-install-output"

if ! run_server_install '0.0.0.0' '18080' '' >"$WORK/ipv4-wildcard.out" 2>"$WORK/ipv4-wildcard.err"; then
  echo 'server installer rejected an IPv4 wildcard listen host' >&2
  exit 1
fi
grep -q 'WARNING: listen host is not loopback or a Tailscale address; firewall the HTTP and any enabled Wish listener' "$WORK/ipv4-wildcard.err"
if ! run_server_install '0:0:0:0:0:0::' '18080' '' >"$WORK/ipv6-wildcard.out" 2>"$WORK/ipv6-wildcard.err"; then
  echo 'server installer rejected an IPv6 wildcard listen host' >&2
  exit 1
fi
grep -q 'WARNING: listen host is not loopback or a Tailscale address; firewall the HTTP and any enabled Wish listener' "$WORK/ipv6-wildcard.err"
cp "$RELEASE/SHA256SUMS" "$WORK/SHA256SUMS.good"
sed -i 's/^[0-9a-f]\{64\}  warden-linux-amd64/0000000000000000000000000000000000000000000000000000000000000000  warden-linux-amd64/' "$RELEASE/SHA256SUMS"
if run_client_install '' >/dev/null 2>&1; then
  echo 'client installer accepted an invalid checksum' >&2
  exit 1
fi
cp "$WORK/SHA256SUMS.good" "$RELEASE/SHA256SUMS"

make_release server-v3 client-v3
run_server_install "" "" ""
grep -q 'server-v3' "$server_binary"
grep -q 'database marker' "$server_dir/warden.db"
[ "$key_before" = "$(sha256sum "$server_dir/master.key")" ]
grep -q 'systemctl --user restart warden-server' "$WORK/server-install-output"

custom_dir="$HOME_DIR/.warden %state"
run_server_install "127.0.0.1" "19090" "$custom_dir"
custom_service="$custom_dir/warden-server.service"
if command -v systemd-analyze >/dev/null 2>&1; then
  systemd-analyze verify "$custom_service"
fi

grep -q '19090' "$custom_dir/server.json"
printf 'installer smoke tests passed\n'
