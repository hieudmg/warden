# Warden

Warden is a cross-platform CLI and Linux server for personal development aid.
It keeps SSH, MySQL/MariaDB and HTTP connection profiles in one place, lets you
run development operations through the Hub’s Wish SSH listener.

> **Vibe-coded software:** Warden is a personal aid while developing. Treat it
> as experimental software, review its behavior, and do not assume it is
> production-hardened.

Warden is designed for a private tailnet. The server has no application
authentication for its web UI/API; keep it behind an authenticating reverse
proxy and restrict direct access. Read [Security](docs/security.md) before exposing it.

## Install

Installers download and SHA-256-verify assets from the latest GitHub release.
On a fresh client install, enter the Hub’s **Wish SSH host:port**, not its web
URL. Client installers never rewrite an existing config. The server installer
preserves the database and master key when rerun.

### Linux client

User-scope install; no `sudo` required. If a client config already exists,
the installer requires Python 3 (`python3` on PATH) to validate it before
downloading or replacing the binary.

```bash
curl -fsSL https://raw.githubusercontent.com/hieudmg/warden/main/scripts/install-client.sh \
  | bash
```

Default paths:

- Binary: `~/.local/bin/warden`
- Config: `~/.config/warden/client.json`

### Windows client

User-scope install; no administrator rights required:

```powershell
Invoke-WebRequest `
  -Uri https://raw.githubusercontent.com/hieudmg/warden/main/scripts/install-client.ps1 `
  -OutFile "$env:TEMP\warden-install-client.ps1"
powershell -ExecutionPolicy Bypass -File "$env:TEMP\warden-install-client.ps1"
```

Default paths:

- Binary: `%LOCALAPPDATA%\Warden\warden.exe`
- Config: `%APPDATA%\warden\client.json`

### Linux server

Run as target service user; no `sudo` required during installation:

```bash
curl -fsSL https://raw.githubusercontent.com/hieudmg/warden/main/scripts/install-server.sh \
  | bash
```

Prompts for listen host, port, and Warden directory. Defaults:

- Host: `127.0.0.1`
- Port: `8080`
- Directory: `~/.warden`

Server binary, config, database, master key, and generated systemd unit live
in the selected directory. Installer prints user-scope and system-scope
systemd setup/restart commands after every install or update.

### Upgrade

Both binaries upgrade themselves in place without prompts:

```bash
warden upgrade
warden-server upgrade
```

Each command downloads the latest released binary for the current platform,
verifies it against the release `SHA256SUMS`, and replaces only its own
executable. Client config, server config, the database,
the master key, and the service unit are left untouched.

`warden-server upgrade` does not restart the service. It prints the manual
user-scope and system-scope systemd restart commands, which are also listed in
[Deployment](docs/deployment.md).

## Quick start

1. In Warden Hub, open **Settings → Wish**, enroll a dedicated SSH public
   key, and enable the listener. Get its reachable address and verify its host
   key with the administrator. Add the verified key to your `known_hosts`.
2. Install native OpenSSH on the caller. Save the Wish listener address in
   [client.json](docs/configuration.md#client), or set `WARDEN_WISH_ADDR`.

   ```json
   {"wish_addr": "warden.example:2222"}
   ```

3. Use an exact saved profile name. SSH-backed operations also require
   the Hub to trust the target and any jump hosts.

```bash
warden -n config search "production"
warden ssh prod "uname -a"
warden xssh
warden -n db reporting/audit "SELECT 1"
warden http GET service '/v1/items?limit=10'
warden http POST service /v1/items '{"name":"item"}'
warden cp ./release.tar prod:/srv/releases/
warden port-watch prod 3000,5000-5010
```

Install native rsync on the caller and target for `cp`; `port-watch` needs
`ss` on the Linux target and noninteractive caller authentication. Run
`warden --help` or `warden <command> --help` offline for details.

Upgrading from 0.39.0 or earlier? Read the
[CLI migration guide](docs/cli-migration.md) before replacing the binaries.
There is no HTTP fallback.

### HTTP connections

Use the **HTTP** tab in Warden Hub (`/http`) to create, edit, group, annotate,
archive/restore or delete named profiles. Save an origin such as
`https://api.example.com:8443` (no path, query or trailing slash), then supply the
path/query separately with `warden http`. The web view manages profiles only;
it is not a request builder.

Choose Bearer, X-API-Key or Basic authentication. All HTTP credential fields,
including Basic username, are encrypted at rest and never returned by management
reads. Edit fields start blank; leave them blank to keep saved values when the
authentication mode is unchanged. Changing modes clears the old credentials.
Archived profiles remain manageable but cannot execute requests.

Requests run on the Warden server, not the client. Both HTTP and HTTPS and any
configured host (including private/loopback hosts) are allowed. **HTTP is
unencrypted and exposes credentials and data to interception or modification.**
HTTPS certificates are verified and redirects are not followed. This capability
does not add web application authentication. Web administrators can configure
destinations; any enrolled Wish key can use any active profile.

### Migrate data to another server

The Warden Hub web view exports and imports every managed record: SSH, database
and HTTP connections, groups, key pairs, and connection notes. It also preserves
legacy Project and Report records even though they no longer have a dedicated UI.

1. On the source server, open Warden Hub and choose **Export data**.
2. Transfer the downloaded `warden-data.json` file securely.
3. On the destination server, open Warden Hub and choose **Import data**, then
   select the file.

The export is unencrypted JSON containing plaintext credentials, including
passwords, private keys, passphrases and HTTP credentials (including Basic
usernames). Store it securely and delete it once
the migration is complete. Import only succeeds when the destination has no
managed data, so it never overwrites or merges existing records; a failed import
leaves the destination unchanged. The destination re-encrypts imported secrets
with its own master key, so the source and destination do not need the same key.
Legacy version-1 exports without HTTP records still import; new exports include
`http_connections` and may not be accepted by older strict-decoding servers.
Import reloads every web list, including HTTP profiles.

See [CLI guide](docs/cli.md) for advanced behavior, picker details, database
targets, copy semantics, and host-key handling.

## Development

```bash
make build
make test
make vet
bash scripts/test.sh
```

See [Development](docs/development.md) for build requirements, release
artifacts, Windows builds, and test details.

## Documentation

- [Configuration](docs/configuration.md)
- [CLI guide](docs/cli.md)
- [CLI migration](docs/cli-migration.md)
- [Deployment](docs/deployment.md)
- [Security](docs/security.md)
- [Development](docs/development.md)
- [Systemd deployment reference](deploy/systemd/README.md)

## License

[WTFPL](LICENSE)
