# CLI guide

The client talks to the configured Warden server. SSH/database transport work
runs locally after the client fetches a resolved bundle from the server. HTTP
requests run on the server, which injects saved credentials without returning
them to the client.

## Commands

```text
warden [-n|--non-interactive|-i|--interactive] ssh <connection> <command>
warden wish ssh <connection> <command>
warden wish xssh [connection]
warden wish cp [--] <source> <destination>
warden [-n|-i] wish port-watch <active-SSH-profile> <port-ranges>
warden [-n|-i] wish db <profile>[/database] "SQL"
warden wish http [--content-type TYPE] METHOD CONNECTION PATH [BODY]
warden [-n|-i] wish config search <query>
warden [-n|--non-interactive|-i|--interactive] db <connection> <sql>
warden [-n|--non-interactive|-i|--interactive] db <connection>/<database> <sql>
warden http [--content-type TYPE] METHOD CONNECTION PATH [BODY]
warden [-n|--non-interactive|-i|--interactive] config search <query>
warden report create <project> --title <title> --summary <summary> --agent-model <model>
warden [-n|--non-interactive|-i|--interactive] xssh [connection]
warden [-n|--non-interactive|-i|--interactive] cp <source> <destination>
warden [--config path] port-watch <ssh-connection> <port-range-list>
warden upgrade
```

Output mode is detected automatically from stdout: terminal output uses the
interactive presentation, while redirected or piped output uses the
non-interactive presentation. Use `-n`/`--non-interactive` or
`-i`/`--interactive` to override detection. The two modes cannot be combined.

Exit status mirrors the remote command or query. SSH-backed operations reuse a
local connection agent; cached connections close ten minutes after their last
operation. Interactive `xssh` and direct database connections bypass the
cache.

In non-interactive database mode, query results are written as TSV with a
header row. Values are written one record per line without table borders or
padding; statements without a result set produce no output. In interactive
mode, results retain the fixed-width CLI table and `Query OK` status.

## Configuration search

`warden config search` searches redacted SSH, database and HTTP profiles by
words in name and host/origin. Database profiles also search configured database
names. Matching tolerates bounded typos, retains partial matches, and ranks
sections independently. Interactive output uses a tree; non-interactive output
keeps the `SSH`, `DB` and `HTTP` sections and renders each result as a bullet
list. Notes in all sections are display-only, not matched; saved credentials
are neither returned nor searched. For the same search over native OpenSSH, use
[`warden wish config search`](#wish-ssh-commands-experimental).

## HTTP requests

Create a named profile in the Warden Hub **HTTP** tab (`/http`). Its origin is
`http://host[:port]` or `https://host[:port]`, without credentials, path (even a
trailing slash), query or fragment. Select Bearer, X-API-Key or Basic auth. Basic
username is secret too; management reads show only presence indicators.

```bash
warden http GET service '/v1/items?limit=10'
warden http POST service /v1/items '{"name":"item"}'
warden http --content-type text/plain PUT service /message 'hello'
```

- METHOD is uppercase GET, HEAD, POST, PUT, PATCH, DELETE or OPTIONS.
- PATH starts with `/` and may include a query, but cannot be absolute,
  scheme-relative (`//`), contain a fragment/backslash, or override the origin.
- Quote BODY as one argument. If supplied (even empty), its default content type
  is `application/json`. Put `--content-type` before METHOD to override it.
  There is no stdin/file-body option.
- The server injects only the chosen stored authentication header. No incoming
  browser cookies or authorization headers are forwarded. Redirects are returned,
  never followed. HTTPS verifies certificates; HTTP is permitted but unencrypted
  and vulnerable to interception or modification of credentials and data.
- The destination is contacted from the server, including configured private or
  loopback hosts. This is not an arbitrary URL override facility.
- Request bodies are limited to 1 MiB, response bodies to 2 MiB and server
  operations to 15 seconds. Ctrl-C cancels the request.
- The upstream body goes unchanged to stdout, without an added newline, even on
  non-2xx responses. Non-2xx status goes to stderr and exits 1. Operational errors
  also exit 1; invalid CLI usage exits 2. Redirects therefore exit 1 without being
  followed. Upstream response headers are not exposed.
- Incomplete profiles may be saved but cannot execute until their credentials
  are set. Archive disables execution without deleting the profile.

`warden http --help` works offline without client configuration or network.
HTTP response bodies are not sanitized: an upstream may echo sensitive data, so
handle output as untrusted and potentially confidential.

## Wish SSH commands (experimental)

The caller needs a current native OpenSSH client (`ssh` on `PATH`, or
`ssh.exe` on Windows). There is no bundled fallback. On Windows, install or
update **OpenSSH Client** if it is missing or rejects an SSH option as unknown.
Windows also limits the size of the process command line, so requests near
the 32 KiB encoded limit of `wish ssh` can fail to launch there.

Wish's command-line `IgnoreUnknown=GSSAPIKeyExchange` guard can supersede
your SSH config's `IgnoreUnknown` list. If your OpenSSH build does not recognize
a vendor-specific setting, it can reject the config and fail closed.

Enable the listener in **Settings → Wish** and enroll the public part of a
dedicated caller key pair. Get the Wish host public key and fingerprint from
your trusted administrator. Pin the verified key in your `~/.ssh/known_hosts`
(`%USERPROFILE%\.ssh\known_hosts` on Windows). Use the configured Wish
address, even when SSH config maps an alias to another hostname.
For example, use `[warden.example]:2222 ssh-ed25519 AAAA...`, or
`[2001:db8::1]:2222 ssh-ed25519 AAAA...` for IPv6. At port 22, use only the
hostname or IP address, without brackets or a port.

All Wish commands need the **Wish server's** `host:port`, not the target
connection's address or the Hub web URL. Use the port in **Settings → Wish**
and put brackets around IPv6 literals. Example `client.json`:

```json
{"wish_addr": "warden.example:2222"}
```

If set, `WARDEN_WISH_ADDR` overrides `wish_addr` without reading the file;
a blank or invalid override is an error. Otherwise, the file is selected by
`warden --config <path> wish …`, then `WARDEN_CLIENT_CONFIG`, then the
[default client path](configuration.md#client). Warden does not infer a Wish
address from other settings. Wish help works offline without configuration.

If you set `WARDEN_WISH_CLIENT_KNOWN_HOSTS` to a path, Warden uses only that
file. The caller-to-Wish hop never uses another trust source,
prompts to trust the Wish listener's key, or writes to the caller's
`known_hosts`. A missing trust file or an unknown or changed Wish listener
key fails closed.

OpenSSH uses its usual identities and trusted local SSH config, including
`HostName` aliases and `IdentityFile` entries. An agent is optional. OpenSSH
can prompt locally for a passphrase if a key requires one. To add a key file,
set `WARDEN_WISH_CLIENT_KEY` to its path: Warden passes it as `-i`, **not** as
an exclusive identity. OpenSSH may still use other configured or agent keys.
Blank or missing explicit key or known-hosts paths are errors. Quote paths
containing spaces when setting environment variables. Paths containing
newlines or literal `${...}` tokens, and key paths containing `%`, are not
supported.

```bash
# With wish_addr set in client.json:
export WARDEN_WISH_CLIENT_KEY="$HOME/.ssh/warden_wish"
warden wish ssh example "cd ~/Downloads && ls -la"
warden wish xssh example
warden wish xssh
warden wish cp ./release.tar prod:/srv/releases/
warden wish cp 'prod:/var/log/app.log' ./app.log
warden -n wish db app/audit 'SELECT id FROM events'
warden wish http GET service '/v1/items?limit=10'
warden wish http POST service /v1/items < request.json
warden -n wish config search "production"
```

The caller connects as `warden` on the selected Wish port. All Wish commands
disable proxy/jump routing on this hop, SSH connection sharing, forwarding,
and configured local/remote commands. None calls the Hub HTTP API.

- `wish ssh` runs a single command on the named target, without stdin or a PTY.
  Pass the whole target command as one quoted argument. Stdout, stderr and
  remote exit status are preserved. Target and jump keys must already be
  trusted by the service account; this command never prompts or saves a key.
- `wish xssh` requires a terminal. A name goes directly to that active profile.
  Without a name, the Hub shows a grouped picker of active profiles. Type to
  filter by name, host or group and press Enter to connect. When the target
  shell ends, you return to the picker. Press Esc or Ctrl-C in the picker to
  exit. Inside the shell, input, control keys and resize go to the target's
  PTY; OpenSSH's default `~.` escape disconnects from Wish completely.
  A named session returns the target's exit status. Neither mode starts a
  shell on the Hub.
- `wish db` runs one MySQL/MariaDB statement using a saved active profile and its
  default database, or the named database after `/`. It uses the same table,
  TSV (`-n`), and `Query OK` presentation as `warden db`. The Hub connects
  directly or uses the profile's configured SSH tunnel. It does not retry
  statements or impose a query deadline. MySQL connection setup has a
  15-second timeout. Disconnecting ends the connection
  without promising that the database rolled back. SQL is limited to 1 MiB
  on the SSH wire (the local OS may impose a smaller argument limit). To
  bound Hub memory, each hosted result row and result metadata must fit
  within a 16 MiB receive budget, with at most 4,096 columns. A statement
  that returns more than 1,024 result sets (including hidden and status-only
  results) fails with exit 1; the SQL may already have taken effect and is
  not replayed. There is no total row-count limit. The client collects rows
  locally for legacy formatting.
- `wish http` uses a saved active profile, accepts the same methods and
  origin-relative paths as `warden http`, and never follows redirects.
  A literal BODY wins, including `''` or `-`. Otherwise piped or redirected
  input is read as bytes; an empty stream is no body, and terminal input is
  never read. A supplied body defaults to `application/json` unless
  `--content-type` is set. Use stdin for bodies too large for local argv.
  Limits are 1 MiB in, 2 MiB out, and 15 seconds for the Hub operation. The
  upstream response bytes go unchanged to stdout, including on non-2xx;
  non-2xx prints the status on stderr and exits 1.

- `wish config search` matches active SSH, DB and HTTP profiles with the same
  ranking and display as `config search`. Quote one non-empty query (up to 256
  bytes). Matching uses names, full hosts/origins and configured database names;
  output masks dotted hosts, preserves dotless hosts and IPv6 literals, and may
  include notes and DB tunnel labels. Notes are never matched. Use `-n` for
  bullets or `-i` for a tree; both use a non-PTY channel. No matches prints
  `No matching connections.` and exits 0. Invalid usage exits 2; server-side
  search failures (including metadata, work or result limits) exit 1, without
  partial results on limit errors. Output is limited to 2 MiB. Search does not
  connect to targets or decrypt their credentials, and uses the same Wish
  address and keys as the other Wish commands. It needs Warden 0.37.0 or later
  on client and Hub.

`wish db` and `wish http` need Warden 0.36.0 or later on client and Hub.
They use a non-PTY SSH channel and never start a shell. **An enrolled key
can read or write through every active saved database or HTTP profile,
subject only to that profile's permissions.** Legacy commands are unchanged.

On Linux servers, the first time `wish xssh` sees an unknown target or jump
key, compare the displayed SHA256 fingerprint to a trusted source before
answering `yes` or typing that fingerprint. The Hub saves the exact pin in
the service account's `~/.warden-wish/approved_hosts` before authenticating
to that hop. Wish SSH commands, `wish cp`, `wish port-watch`, and `wish db`
tunnels read those pins and the administrator's `~/.ssh/known_hosts`;
Wish never updates the administrator's file. Changed,
revoked, conflicting, declined, or unstorable keys are not accepted.
Non-Linux server builds require verified manual pins.

Usage errors return 2; Warden configuration and startup errors return 1.
OpenSSH uses 255 for its own connection or authentication errors,
indistinguishable from a remote exit of 255. See
[Wish settings](configuration.md#wish-listener-settings-experimental) and
[Security](security.md#wish-ssh-listener-experimental).

### Copy files or directories through Wish

`warden wish cp` needs Warden 0.38.0 or later on the caller and Hub. It also
needs native OpenSSH on the caller and security-patched native `rsync` on
both the caller's and the target's PATH. The caller's rsync must support
`--no-s` (explicitly disabling secluded arguments) and receiver-side checks
that reject unrequested filenames. The target needs a POSIX-compatible login
shell to start rsync noninteractively; the Hub needs neither rsync nor a
shell. Configure Wish and pin its listener key and the target/jump keys
before copying. Every enrolled key can copy through any active SSH profile
as allowed by the stored account's permissions.

Exactly one operand is local to the caller and the other is an exact active
`PROFILE:PATH`. A colon selects a profile except in a recognized Windows
drive or volume path. Use path spellings supported by your native rsync
build, including its drive/mount syntax on Windows. Quote paths containing
spaces or shell metacharacters; Wish passes the remote path literally (no
target shell glob or tilde expansion), and rsync checks downloads against
the literal requested name, not a wildcard pattern. Use `--` before operands
starting with a dash. There is no remote-to-remote mode, no option passthrough, no backend selector and no fallback. Missing
caller rsync is detected before opening SSH; a target missing rsync is
reported on stderr without attempting another transfer method.

```bash
warden wish cp ./release.tar 'prod:/srv/releases/'
warden wish cp 'prod:/var/log/app log.txt' ./app.log
warden wish cp ./assets 'prod:/srv/staging/'   # copy as staging/assets
warden wish cp ./assets/ 'prod:/srv/staging/'  # copy contents into staging
```

Native rsync copies recursively and preserves permission bits where supported.
For an existing destination directory, a directory source without a trailing
slash is copied under its basename; a trailing slash copies its contents.
Existing files can be overwritten even if their size and mtime match; no
timestamps, symlinks or special files are copied as such. Unrelated destination
files are not deleted. Directory creation, symlink handling and partial
completion follow native rsync, not the legacy SFTP preflight. Create parent
directories if needed. A disconnect or key revocation ends the Hub relay
but does not roll back changes already made. The Hub bounds stalled I/O;
native rsync uses a 60-second I/O timeout. The CLI returns native rsync's
exit status. The Hub sends the target status over SSH; a failure before the
protocol starts may surface as an rsync transport/protocol exit instead,
with the underlying diagnostic on stderr.

`warden cp` and its backends are unchanged in this release. To migrate a
script, install rsync on the caller and target, set up Wish and both layers of
pins, replace `warden cp` with `warden wish cp` and remove any `--backend`
option. Check trailing slashes and destination parent directories on a
disposable path first. Use two explicit copies via a caller-controlled
temporary directory or keep the legacy command for remote-to-remote transfers.
There is no staged Hub copy.

### Watch TCP ports through Wish

```sh
warden wish port-watch prod 3000,5000-5010
```

Requires Warden 0.39.0 or later on the caller and Hub, native OpenSSH with
noninteractive authentication to Wish (an enrolled key usable with no prompt),
and a Linux target with `ss`. Pin the Wish listener on the caller and the
target and any jump hosts on the Hub. The profile name must exactly match
an active SSH profile. A comma-separated list of ports or inclusive ranges
(1–65535) is required; there is no default range or target-address operand.

The Hub watches the target's IPv4 TCP listeners on `127.0.0.1` and IPv4
wildcard binds about every two seconds. The caller binds the **same** port on
`127.0.0.1` only. Local listeners appear and disappear with the target
listeners; a busy local port is reported and retried without stopping the
watch. There is no local-port override. Target credentials stay on the Hub.

The full-screen view has the same columns, best-effort process names,
scrolling, closed rows, and clickable URLs as local port-watch. Redirected
output or `-n` uses the plain forwarding log. Use `q` in the view or Ctrl-C
to stop. Stopping, disconnecting, disabling Wish, or revoking the enrolled
key closes the local listeners and active relays. A remote watch failure
returns 1; invalid arguments return 2. Legacy `warden port-watch` is
unchanged. See [Wish security](security.md#wish-ssh-listener-experimental).

## Database targets

Use `<connection>` for its default database. Use
`<connection>/<database>` to select a configured database explicitly. The
search output shows usable targets and host/database metadata without secrets.

## Interactive SSH picker

When no connection is provided, `xssh` opens a native picker. Connections are
grouped and sorted by group name, then connection name. Type to filter profile
names, hostnames, and group names. Group headers are not selectable.

- Up/Down moves between connections.
- Tab switches between connection list and profile preview.
- Enter connects.
- Esc or Ctrl-C cancels.

The preview never shows passwords, private keys, passphrases, or proxy
passwords; it shows whether each is configured. Terminals under 80 columns use
a stacked layout.

## SSH host keys

On the first interactive `xssh` connection to an unknown host, Warden displays
an OpenSSH-style host authenticity prompt with the key fingerprint. Enter `yes`
or the displayed fingerprint to add the key to `known_hosts`; any other answer
refuses it. Changed keys are always rejected. Non-interactive SSH-backed
commands remain strict and do not prompt; use interactive `xssh` to verify and
trust a new host first.

## Port watch

`warden port-watch` watches TCP listeners on a saved SSH connection and
forwards matching ports to the same port on `127.0.0.1`:

```text
warden port-watch prod 3000,5000-6000,9999-12222
```

The comma-separated port/range list is required; ranges are inclusive and ports
must be between 1 and 65535. The target is assumed to be Linux and must provide
the `ss` utility for listener discovery; if `ss` is unavailable or fails, the
watcher exits with an error. Warden polls it every two seconds, creates forwards
when a matching listener appears, and closes forwards when it disappears. Local
forwards bind only to `127.0.0.1` and are printed as URLs, such as
`http://127.0.0.1:3000/`; if a local port is already occupied, that forward is
skipped and retried on the next poll. The foreground watcher exits
on Ctrl-C and closes all of its forwards.

## File copy

`cp` recursively transfers files/directories and overwrites destinations by
default. A source beneath an existing destination directory is placed using
its basename. Host-to-host copies relay bytes through the local client; the
hosts do not connect directly. Local-to-local copies are rejected.

## Reports

Reports are immutable records with project, title, summary, agent model, and
server timestamp. Summaries are stored as Markdown and rendered by the web UI.

## Upgrade

`warden upgrade` replaces the client executable with the latest released
client binary:

```bash
warden upgrade
```

The command downloads the published asset for the current platform, verifies
its SHA-256 digest against the release `SHA256SUMS` file, and replaces only the
executable. It accepts no arguments, prompts for nothing, and never reads or
writes `client.json` or cached transport credentials. Only the targets
published in the latest release are supported; any other OS/architecture fails
before the installed executable is touched.

On Linux the executable is replaced atomically before the command returns.
On Windows the command schedules replacement and prints the path to its status
log. After the command exits, the helper stops processes whose executable path
matches this installation, including a running local agent. This can interrupt
active sessions. Other copies of Warden are left alone, and no processes are
restarted automatically.

Wait for `Replacement complete` in the log before treating the upgrade as
successful. A failed swap keeps the old executable in place and retains the
staged download beside it; the log names that file and records the error.
Resolve the reported problem before retrying, then remove obsolete logs and
staging files if no longer needed. A concurrent upgrade of the same installation
is rejected.

Windows self-upgrade requires Windows PowerShell and a writable local install
directory. The executable must not be read-only, be a reparse point, or have
additional hard links. If a process's exact image path cannot be confirmed, the
helper does not stop it; an alias, permissions, or a process relaunched during
the swap may leave the executable locked. The helper waits and retries for a
limited time rather than deleting the current executable.

Self-upgrade and the current PowerShell installer use the same lock for binary
replacement. While an upgrade is pending, do not modify the installation path
or executable with older installers or other tools that do not take this lock.
The helper checks the current file ID before every rename attempt, but Windows
does not combine that check and the rename into one operation.

Set `WARDEN_REPO` or `WARDEN_RELEASE_BASE_URL` to upgrade from a release source
other than the default `hieudmg/warden` GitHub releases. The server has its own
`warden-server upgrade` command; see [Deployment](deployment.md).

Archived SSH, database and HTTP profiles remain available for management but
are omitted from `warden config search`. Archived SSH profiles are also omitted
from the interactive `warden xssh` picker. Attempts to connect to archived
profiles (including an explicitly named `xssh` profile or an archived jump/tunnel
host) receive generic not-found behavior; HTTP CLI resolution excludes archived
profiles and the server refuses their execution.
