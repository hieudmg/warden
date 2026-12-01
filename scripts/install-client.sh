#!/usr/bin/env bash
#
# Install or update the Linux Warden client from the latest GitHub release.
#
# Usage: bash scripts/install-client.sh
# Requires Python 3 (python3 on PATH) when an existing config must be checked.

set -euo pipefail

REPO="${WARDEN_REPO:-hieudmg/warden}"
RELEASE_BASE_URL="${WARDEN_RELEASE_BASE_URL:-https://github.com/$REPO/releases/latest/download}"
ASSET="warden-linux-amd64"
HOME_DIR="${HOME:?HOME must be set}"
INSTALL_DIR="${WARDEN_INSTALL_DIR:-$HOME_DIR/.local/bin}"
CONFIG_DIR="${XDG_CONFIG_HOME:-$HOME_DIR/.config}/warden"
CONFIG_FILE="${WARDEN_CLIENT_CONFIG:-${WARDEN_CLIENT_CONFIG_FILE:-$CONFIG_DIR/client.json}}"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/warden-client-install.XXXXXX")"
CONFIG_TEMP=""
cleanup() {
  [ -z "$CONFIG_TEMP" ] || rm -f -- "$CONFIG_TEMP"
  rm -rf -- "$WORK"
}
trap cleanup EXIT

fail() {
  printf 'ERROR: %s\n' "$*" >&2
  exit 1
}

require_command() {
  command -v "$1" >/dev/null 2>&1 || fail "required command not found: $1"
}

read_prompt() {
  local variable=$1 input="${WARDEN_PROMPT_INPUT:-}"
  if [ -z "$input" ] && [ ! -t 0 ] && [ -r /dev/tty ]; then
    input=/dev/tty
  fi
  if [ -n "$input" ]; then
    IFS= read -r "$variable" < "$input"
  else
    IFS= read -r "$variable"
  fi
}

valid_ipv6() {
  local addr=$1 group='[0-9A-Fa-f]{1,4}' part octet
  local -a groups octets
  local count=0
  if [[ "$addr" == *.* ]]; then
    # An embedded IPv4 tail occupies exactly two hextets.
    local tail="${addr##*:}"
    [[ "$addr" == *:* && "$tail" =~ ^(0|[1-9][0-9]{0,2})(\.(0|[1-9][0-9]{0,2})){3}$ ]] || return 1
    IFS=. read -r -a octets <<< "$tail"
    for octet in "${octets[@]}"; do
      (( 10#$octet <= 255 )) || return 1
    done
    addr="${addr%:*}:0:0"
  fi
  if [[ "$addr" == *::* ]]; then
    for part in "${addr%%::*}" "${addr#*::}"; do
      [ -z "$part" ] && continue
      [[ "$part" =~ ^$group(:$group)*$ ]] || return 1
      IFS=: read -r -a groups <<< "$part"
      count=$((count + ${#groups[@]}))
    done
    (( count < 8 ))
  else
    [[ "$addr" =~ ^$group(:$group){7}$ ]]
  fi
}

validate_wish_addr() {
  local value=$1 port
  local word='[A-Za-z0-9_.][A-Za-z0-9_.-]*'
  # Like the CLI's net.SplitHostPort, also allow brackets around a host word.
  local bracketed_host="^\\[$word\\]:([0-9]+)$"
  local ipv6="^\\[([0-9A-Fa-f:.]*:[0-9A-Fa-f:.]*)(%$word)?\\]:([0-9]+)$"
  if [[ "$value" =~ ^$word:([0-9]+)$ || "$value" =~ $bracketed_host ]]; then
    port="${BASH_REMATCH[1]}"
  elif [[ "$value" =~ $ipv6 ]]; then
    local addr="${BASH_REMATCH[1]}"
    port="${BASH_REMATCH[3]}"
    valid_ipv6 "$addr" || fail 'invalid bracketed Wish IPv6 address'
  else
    fail 'enter the Wish SSH host:port (bracket IPv6), not the web URL'
  fi
  port="${port#"${port%%[!0]*}"}"
  [[ -n "$port" && "${#port}" -le 5 ]] && (( 10#$port <= 65535 )) ||
    fail 'Wish port must be between 1 and 65535'
}

read_existing_wish_addr() {
  # Read decoded keys, retaining duplicates so ambiguous files cannot pass.
  python3 -I - "$1" <<'PYTHON'
import json
import sys


class JSONObject(list):
    pass


try:
    with open(sys.argv[1], encoding="utf-8") as config:
        fields = json.load(config, object_pairs_hook=JSONObject)
except (OSError, ValueError, RecursionError):
    sys.exit(1)

if not isinstance(fields, JSONObject):
    sys.exit(1)

fields = [(key.casefold(), value) for key, value in fields]
if any(key in ("api_base_url", "timeout") for key, _ in fields):
    sys.exit(2)

if len(fields) != 1 or fields[0][0] != "wish_addr":
    sys.exit(1)

address = fields[0][1]
# Bash would discard NUL in command substitution; never pass it through.
if not isinstance(address, str) or any(ord(c) < 32 and c not in "\t\n\r\v\f" for c in address):
    sys.exit(1)
print(address.strip())
PYTHON
}

write_new_client_config() {
  local addr=$1 config_parent
  config_parent="$(dirname -- "$CONFIG_FILE")"
  (umask 077; mkdir -p -- "$config_parent")
  CONFIG_TEMP="$(mktemp "$config_parent/.warden-client.XXXXXX")"
  printf '{\n  "wish_addr": "%s"\n}\n' "$addr" > "$CONFIG_TEMP"
  # A competing installer or a symlink must never be overwritten.
  ln -T -- "$CONFIG_TEMP" "$CONFIG_FILE" ||
    fail "cannot create $CONFIG_FILE without replacing it; inspect the existing path"
}

download_and_verify() {
  local asset=$1 output=$2 checksums expected actual
  checksums="$WORK/SHA256SUMS"
  curl --fail --location --silent --show-error --retry 3 \
    "$RELEASE_BASE_URL/$asset" --output "$output"
  curl --fail --location --silent --show-error --retry 3 \
    "$RELEASE_BASE_URL/SHA256SUMS" --output "$checksums"
  expected="$(awk -v asset="$asset" '$2 == asset || $2 == "./" asset || $2 == "*" asset { print $1; exit }' "$checksums")"
  [ -n "$expected" ] || fail "checksum for $asset not found in SHA256SUMS"
  actual="$(sha256sum "$output" | awk '{print $1}')"
  [ "$actual" = "$expected" ] || fail "checksum verification failed for $asset"
}

require_command curl
require_command sha256sum
require_command install

wish_addr=""
if [ -L "$CONFIG_FILE" ]; then
  fail "client config $CONFIG_FILE is a symbolic link; select the intended regular file explicitly"
elif [ -e "$CONFIG_FILE" ]; then
  [ -f "$CONFIG_FILE" ] && [ -r "$CONFIG_FILE" ] || fail "client config $CONFIG_FILE must be a readable regular file"
  require_command python3
  if saved_address="$(read_existing_wish_addr "$CONFIG_FILE")"; then
    if ! (validate_wish_addr "$saved_address"); then
      fail "invalid client config $CONFIG_FILE: correct wish_addr before updating"
    fi
  else
    if [ "$?" -eq 2 ]; then
      fail "client config $CONFIG_FILE uses retired HTTP settings: back it up, remove api_base_url and timeout, and keep or set wish_addr to the Hub's Wish SSH host:port, not the web URL"
    fi
    fail "invalid client config $CONFIG_FILE: expected a single JSON object containing only a string wish_addr"
  fi
else
  printf 'Warden Wish SSH address (host:port, not the web URL): '
  read_prompt wish_addr || fail 'interactive Wish address prompt was cancelled'
  validate_wish_addr "$wish_addr"
fi

download_and_verify "$ASSET" "$WORK/warden"
mkdir -p "$INSTALL_DIR"
chmod 755 "$INSTALL_DIR"
install -m 0755 "$WORK/warden" "$INSTALL_DIR/warden"

if [ -n "$wish_addr" ]; then
  write_new_client_config "$wish_addr"
fi

printf '\nWarden client installed/updated.\n'
printf '  Binary: %s\n' "$INSTALL_DIR/warden"
printf '  Config: %s\n' "$CONFIG_FILE"
printf '\nUser-scope setup:\n'
printf '  export PATH="%s:$PATH"\n' "$INSTALL_DIR"
printf '  export WARDEN_CLIENT_CONFIG="%s"\n' "$CONFIG_FILE"
printf '\nBefore connecting, enroll a dedicated SSH key in Settings → Wish and pin the verified listener key.\n'
printf 'Native OpenSSH must be on PATH. For copy, install native rsync on the caller and target.\n'
printf 'To update, rerun this installer; existing client config is never rewritten.\n'
