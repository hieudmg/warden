# Deployment

Warden server is intended for a private tailnet. The release installer is the
simplest path; the detailed traditional systemd deployment reference is
[`deploy/systemd/README.md`](../deploy/systemd/README.md).

## Release installers

Installers download and SHA-256-verify assets from the latest GitHub release.
They prompt for settings and are safe to rerun:

- Linux client: `scripts/install-client.sh`
- Windows client: `scripts/install-client.ps1`
- Linux server: `scripts/install-server.sh`

Client installers run in user scope, prompt for the Wish SSH address only on
fresh installs, and leave existing config unchanged. For a cutover from the
HTTP-based CLI, see [CLI migration](cli-migration.md). The Linux server
installer runs as the target
service user and stores all server files under `~/.warden` by default:

```text
server.json
warden.db
master.key
warden-server
warden-server.service
```

The server installer creates the master key if absent, preserves the existing
key/database during upgrades, and refreshes the service unit.

## Self-upgrade

`warden-server upgrade` replaces the server executable in place without
prompts:

```bash
warden-server upgrade
```

It downloads the latest released server asset, verifies its SHA-256 digest
against the release `SHA256SUMS` file, and replaces only the executable. It
accepts no arguments and never modifies `server.json`, `warden.db`,
`master.key`, or `warden-server.service`. Only the target published in the
latest release is supported; any other OS/architecture fails before the
installed executable is touched.

The command does not restart the service. After it succeeds, run the manual
restart steps for the scope in use, shown under
[Generated systemd service](#generated-systemd-service).

Set `WARDEN_REPO` or `WARDEN_RELEASE_BASE_URL` to upgrade from a release source
other than the default `hieudmg/warden` GitHub releases. The client upgrades
itself with `warden upgrade`; see the [CLI guide](cli.md).

## Generated systemd service

The server installer prints both setup paths after every install or update.
The generated unit has no `User=` field so it works as a user service. For a
system service, install it and add a drop-in assigning the target user.

User scope:

```bash
mkdir -p ~/.config/systemd/user
install -m 0644 ~/.warden/warden-server.service \
  ~/.config/systemd/user/warden-server.service
systemctl --user daemon-reload
systemctl --user enable --now warden-server
```

After an upgrade:

```bash
systemctl --user daemon-reload
systemctl --user restart warden-server
systemctl --user status warden-server
```

System scope:

```bash
sudo install -Dm644 ~/.warden/warden-server.service \
  /etc/systemd/system/warden-server.service
sudo mkdir -p /etc/systemd/system/warden-server.service.d
printf '[Service]\nUser=%s\nGroup=%s\n' "$USER" "$(id -gn)" \
  | sudo tee /etc/systemd/system/warden-server.service.d/user.conf
sudo systemctl daemon-reload
sudo systemctl enable --now warden-server
```

After an upgrade:

```bash
sudo systemctl daemon-reload
sudo systemctl restart warden-server
sudo systemctl status warden-server
```

Check logs with `journalctl -u warden-server -f`. Logs must never contain
credentials, SQL text, or command payloads.

## Exposure

Authenticate web administrators at a trusted reverse proxy and prevent
direct access to Warden's HTTP port. The web UI and API do not authenticate
users; bypassing the proxy lets callers enroll Wish keys and use saved SSH,
database and HTTP profiles with stored credentials, including write access.
Keep HTTP on loopback when the proxy is local, or
restrict the upstream port to the proxy with firewall rules. You are
responsible for firewalling both listeners, especially when the configured host
is public or a wildcard.

If enabled, Wish inherits the HTTP bind host and uses a separate TCP port.
Restrict that port to intended callers; only enrolled SSH keys can authenticate.
HTTP requests from saved profiles can reach any configured origin, including
private/loopback hosts. Review egress separately. Plain HTTP sends credentials
in cleartext; HTTPS verifies certificates. See [Security](security.md).

## Backup and restore

Back up both items separately:

1. SQLite database, using SQLite online backup or a WAL-safe checkpoint.
2. The standalone master key in a separate protected backup.

Restore with the service stopped and preserve key mode `0600`. Losing the key
makes the database unreadable.

For application-level migration, Warden Hub's **Export data** / **Import data**
includes SSH, database and HTTP profiles (including archives), notes, shared
groups, key pairs, and retained Project and Report records. Exports contain plaintext credentials,
including HTTP tokens and Basic usernames/passwords; transfer them securely and
delete them after use. Import is atomic and only succeeds on an empty managed
dataset. The destination re-encrypts secrets with its own master key. Legacy
version-1 bundles without `http_connections` remain importable by this version;
new bundles may be rejected by older strict-decoding servers. Back up before
upgrading; migration 008 adds HTTP storage without changing existing profiles.
