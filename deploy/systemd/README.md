# Deploying warden-server as a systemd service

`warden-server` is the Linux-only management API + embedded web UI. It runs
as a dedicated non-root user; this guide uses a loopback bind by default.
The cross-platform `warden` client never runs as a service.

## 1. Build and install the binary

```bash
go build -o /usr/local/bin/warden-server ./cmd/warden-server
```

## 2. Create the service user and directories

```bash
sudo useradd --system --home-dir /var/lib/warden --shell /usr/sbin/nologin warden
sudo install -d -o warden -g warden -m 0750 /var/lib/warden /etc/warden
```

`/var/lib/warden` holds the SQLite database (WAL mode). `/etc/warden` holds
the master key and the environment file. The systemd unit also declares
`StateDirectory=warden` and `ConfigurationDirectory=warden`, so systemd
creates and owns those directories if the manual `install` is skipped.

## 3. Generate the master key

The key is a 32-byte random file, mode `0600`, owned by `warden`. The
server refuses to start if the key is missing, not exactly 32 bytes, owned
by the wrong uid, or has any permission other than `0600`.

```bash
# Correct: raw 32 random bytes.
sudo openssl rand -out /etc/warden/master.key 32
sudo chown warden:warden /etc/warden/master.key
sudo chmod 0600 /etc/warden/master.key
```

Do **not** use `head -c 32 /dev/urandom | base64`: that produces ASCII, not
32 raw bytes, and the server rejects it.

The key is a separate secret from the database: losing it makes every
stored credential undecryptable. Keep an offline copy in a vault or
encrypted backup (see the backup section).

## 4. Environment file (non-secret settings only)

Create `/etc/warden/warden-server.env` (mode `0600`, owned by `warden`):

```ini
# Keep HTTP on loopback behind the authenticating reverse proxy.
# Do not expose this upstream directly to clients; see "Exposure" below.
WARDEN_SERVER_LISTEN_ADDR=127.0.0.1:8080
WARDEN_SERVER_DB_PATH=/var/lib/warden/warden.db
WARDEN_SERVER_MASTER_KEY_PATH=/etc/warden/master.key
# Optional: override the embedded UI with a local copy of the static
# layout (static/index.html, static/app.js, static/styles.css).
# WARDEN_SERVER_STATIC_FS=/srv/warden-ui
```

This file must never contain credentials (passwords, keys, tokens). The
unit loads it with `EnvironmentFile=-`, so the service starts with
compiled-in defaults when the file is absent.

## 5. Install and start the unit

```bash
sudo install -o root -g root -m 0644 deploy/systemd/warden-server.service \
  /usr/local/lib/systemd/system/warden-server.service
sudo systemctl daemon-reload
sudo systemctl enable --now warden-server
```

Check status and logs:

```bash
systemctl status warden-server
journalctl -u warden-server -f
journalctl -u warden-server --since "10 minutes ago" --no-pager
```

Logs contain only startup/shutdown/audit-write warnings — never
credentials, SQL text, or command payloads. If a credential string ever
appears in the journal, treat the deployment as compromised.

## 6. Exposure

The UI and API have no application authentication. Use a reverse proxy that
authenticates and authorizes web administrators for **all** Warden UI and API
routes. Tailnet membership, ACLs, or proxy forwarding alone do not replace
that authentication.

Keep HTTP on loopback for a local proxy and restrict local access, or firewall
the upstream so that only the authenticating proxy can reach it. Never let a
client bypass the proxy. Direct HTTP clients can read legacy credentials and
can enroll their own keys, enable Wish, and run commands on active SSH
profiles using server-held credentials.

Wish is optional and inherits the HTTP bind host, including public or
wildcard addresses, on a separate TCP port. You are responsible for firewalling
both listeners. Restrict the Wish port to intended callers; it authenticates
with enrolled caller keys. For targets and jumps, provision verified pins in
`/var/lib/warden/.ssh/known_hosts` and ensure the service account's `HOME`
points to `/var/lib/warden` under systemd. See [Security](../../docs/security.md).

## 7. Backup and restore

Back up two separate things:

1. **SQLite database** — the authoritative copy is the `-wal`-consistent
   database. Use the SQLite online backup so the WAL is checkpointed:

   ```bash
   sudo -u warden sqlite3 /var/lib/warden/warden.db ".backup '/var/backups/warden/warden.db'"
   ```

   Or with `sqlite3` installed: `sudo -u warden sqlite3 /var/lib/warden/warden.db
   "PRAGMA wal_checkpoint(TRUNCATE);"` then copy the file while the service
   is stopped. Do **not** copy only the main `.db` file while WAL mode is
   active without a checkpoint.

2. **Master key** — stored separately from the database (different
   location, different backup). Without it the database is unreadable.

Restore procedure: stop the service, restore the database file and the key
file with their original ownership (`warden:warden`) and permissions
(`0600` key), start the service. Never restore the key into the database
backup and vice versa.

## 8. Updates

Rebuild the binary, replace `/usr/local/bin/warden-server`, then
`sudo systemctl restart warden-server`. The SQLite schema migrates
automatically at startup; keep a database backup from before the update.
