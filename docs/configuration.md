# Configuration

Warden has separate server and client configuration. Configuration files are
strict JSON: unknown fields and trailing data are rejected.

## Client

Default config path:

- Linux: `$XDG_CONFIG_HOME/warden/client.json`, or
  `$HOME/.config/warden/client.json`
- macOS: `$HOME/Library/Application Support/warden/client.json`
- Windows: `%APPDATA%\warden\client.json`

```json
{
  "api_base_url": "http://127.0.0.1:8080",
  "timeout": "30s",
  "wish_addr": "warden.example:2222"
}
```

`api_base_url` accepts only `http` or `https` URLs without query strings or
fragments. `timeout` uses Go duration syntax and must be positive.
`wish_addr` is optional and used only by [Wish commands](cli.md#wish-ssh-commands-experimental).
It is the Wish server's `host:port` (bracket IPv6, e.g. `[2001:db8::1]:2222`),
not a target address or the Hub web URL.

The client file is selected by `--config`, then `WARDEN_CLIENT_CONFIG`,
then the default path. The default file may be absent; an explicitly
selected file must exist when read. `WARDEN_CLIENT_API_BASE_URL` and
`WARDEN_CLIENT_TIMEOUT` override the corresponding HTTP client settings.
For Wish, `WARDEN_WISH_ADDR`, if set, takes precedence and skips file
loading; a blank or invalid override does not fall back to the file.

Client config contains no credentials and never reads server database or
master-key paths.

## Server

Manual/default config path: `/etc/warden/server.json`.
The release installer uses `<warden-dir>/server.json`, with `~/.warden` as its
default directory.

```json
{
  "listen_addr": "127.0.0.1:8080",
  "db_path": "/var/lib/warden/warden.db",
  "master_key_path": "/etc/warden/master.key",
  "static_fs": ""
}
```

Fields:

- `listen_addr` — non-empty `host:port`, with a port from 1 to 65535. The host
  can be a hostname or an IP address (bracket IPv6 literals). Wildcards
  `0.0.0.0` and `[::]` are accepted; an empty host such as `:8080` is not.
  Prefer loopback for a local reverse proxy.
- `db_path` — SQLite database path.
- `master_key_path` — path to exactly 32 raw random bytes with mode `0600`.
- `static_fs` — optional external frontend directory for development; empty
  uses the embedded UI.

Environment overrides:

- `WARDEN_SERVER_CONFIG`
- `WARDEN_SERVER_LISTEN_ADDR`
- `WARDEN_SERVER_DB_PATH`
- `WARDEN_SERVER_MASTER_KEY_PATH`
- `WARDEN_SERVER_STATIC_FS`

Environment values override file values. `WARDEN_SERVER_CONFIG` and the
`--config` flag select a different JSON file.

## HTTP connection profiles

HTTP profiles are managed in Warden Hub's **HTTP** tab (`/http`), not in client or
server configuration JSON. No additional server setting is required. Each stores:

- A unique name (`[A-Za-z0-9._-]`, 1–100 characters).
- An HTTP or HTTPS origin (`scheme://host[:port]`, at most 2048 bytes). No embedded
  credentials, path, trailing slash, query or fragment. Ports are 1–65535;
  IPv6 literals require brackets. Private and loopback hosts are allowed.
- Exactly one auth mode: `bearer`, `x_api_key` or `basic`. Bearer and X-API-Key use
  a credential; Basic uses username and password. Each secret field is encrypted
  independently, limited to 8192 bytes, and cannot contain ASCII controls/DEL.
  Basic username cannot contain `:`.
- Optional shared group and note (up to 4096 bytes), plus archive state.

Management responses expose `has_credential`, `has_username`, `has_password`,
never saved secret values. Inputs are masked and blank on edit. Blank inputs
omit secret fields and preserve existing values only for the same auth mode;
switching modes clears all old secrets. Closing the editor or switching modes
clears local secret drafts. Incomplete profiles can be saved, but cannot execute.
At the API level, an explicitly supplied empty secret string clears that field;
omitted/null fields preserve it on same-mode edits.

Changing the origin deliberately changes where the server sends the saved
credentials. Any reachable management caller is trusted to do so. HTTP is
unencrypted; prefer HTTPS, whose certificates are verified. See
[Security](security.md) and [CLI HTTP requests](cli.md#http-requests).

## Wish listener settings (experimental)

Use **Settings → Wish** in the web UI. The listener is disabled by default.
Enroll each dedicated caller using a name and one plain OpenSSH public-key line
(e.g. the `.pub` line from a separate `ssh-keygen -t ed25519` key pair). Never
paste the private key or copy an OS account's authorized keys. At least one
enrolled key is required to enable Wish; disable it before revoking the last key.

The port and keys persist in the server database. **Apply** takes effect without
a restart; a bind failure leaves the previous settings and listener intact.
Changing the active port disconnects callers. Wish uses the configured HTTP
bind host as-is, including wildcard, public and private addresses, hostnames,
and IPv6. It must use a different TCP port than HTTP. You are responsible for
firewalling both listeners: block direct HTTP access except from your
authenticating reverse proxy, and restrict the Wish port to intended callers.
See [Security](security.md#trust-boundary).

At first enable, Warden generates a separate, persistent Wish host key. Its
private part is encrypted in the database; the UI displays only the public key
and SHA256 fingerprint. For the upstream hop, provision independently verified
target and jump keys in the Warden service account's `.ssh/known_hosts`.
Linux `wish xssh` approvals are stored separately in the service account's
`~/.warden-wish/approved_hosts` and shared by Wish SSH commands and
`wish db` tunnels. Manual
trust can veto those approvals; Wish never writes the manual file. There
is no Wish server environment toggle or authorized-keys file. The existing
managed-data export/import does not transfer Wish settings, keys, or host
identity.

Only one server process can manage or serve Wish for a database. Other
processes retain legacy HTTP service but return a Wish settings error; restart
a secondary after the owner exits to acquire authority. The database must
use a stable local SQLite path and the same WAL/SHM sidecars (do not hard-link
it, replace it while open, or use file aliases that change the sidecar paths).
Wish keeps its own persistent `.warden-wish-*/authority.lock` in the trusted
database directory. Do not link, replace, or remove it while a server is
running, and do not use that directory as a database location. The OS releases
the lock when the owner exits; Warden leaves the sidecar in place.
An invalid saved host identity disables Wish management and serving without
preventing legacy HTTP startup or generating a replacement identity.

## Installer layout

Server installer defaults:

```text
~/.warden/
├── server.json
├── warden.db
├── master.key
├── warden-server
└── warden-server.service
```

It preserves `warden.db` and `master.key` when rerun. The Linux client
installer rewrites its config with the selected API endpoint and existing
timeout. If rerunning it, back up and restore any `wish_addr` you added to
that file.

Warden accepts a `client.json` containing only `wish_addr`, but the Windows
client installer cannot add a missing `api_base_url` to an existing config.
Add `api_base_url` with your Warden API URL before rerunning the installer.
The installer updates that field and preserves the other fields.

## Master key

Generate a key as raw bytes, never base64 text:

```bash
openssl rand -out master.key 32
chmod 0600 master.key
```

The key is separate from the database and decrypts every stored credential.
Back it up separately. Losing it makes the database unreadable.
