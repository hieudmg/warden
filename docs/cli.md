# CLI guide

All profile commands connect to Warden Hub over **Wish SSH**. The Hub keeps
target credentials and performs SSH, database and HTTP operations on the caller’s
behalf. No command uses the Hub's web URL to connect. Unlike profile commands,
`upgrade` is local and does not need a configured Hub.

## Commands

```text
warden [--config FILE] [-n|-i] config search <query>
warden [--config FILE] ssh <connection> <command>
warden [--config FILE] xssh [connection]
warden [--config FILE] [-n|-i] db <profile>[/database] "SQL"
warden [--config FILE] http [--content-type TYPE] METHOD CONNECTION PATH [BODY]
warden [--config FILE] cp [--] <source> <destination>
warden [--config FILE] [-n|-i] port-watch <active-SSH-profile> <port-ranges>
warden upgrade
```

Global flags go **before** the command. `-n` (`--non-interactive`) selects
plain output and `-i` (`--interactive`) selects terminal-oriented output;
by default Warden inspects stdout. Do not combine the two. Neither affects
permissions or host trust. Use `--` before a dash-leading profile, query or
copy operand. `xssh` requires a terminal on both stdin and stdout.
`warden <command> --help` works offline.

## Connect to the Wish listener

The caller needs a current native OpenSSH client (`ssh` on `PATH`, or
`ssh.exe` on Windows). There is no bundled fallback. On Windows, install or
update **OpenSSH Client** if it is missing or rejects an SSH option as unknown.
Windows also limits the size of the process command line, so requests near
the 32 KiB encoded limit of `ssh` can fail to launch there.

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
`warden --config <path> <command> …`, then `WARDEN_CLIENT_CONFIG`, then the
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
warden ssh example "cd ~/Downloads && ls -la"
warden xssh example
warden xssh
warden cp ./release.tar prod:/srv/releases/
warden cp 'prod:/var/log/app.log' ./app.log
warden -n db app/audit 'SELECT id FROM events'
warden http GET service '/v1/items?limit=10'
warden http POST service /v1/items < request.json
warden -n config search "production"
```

The caller connects as `warden` on the selected Wish port. All Wish commands
disable proxy/jump routing on this hop, SSH connection sharing, forwarding,
and configured local/remote commands. None calls the Hub HTTP API.

- `ssh` runs a single command on the named target, without stdin or a PTY.
  Pass the whole target command as one quoted argument. Stdout, stderr and
  remote exit status are preserved. Target and jump keys must already be
  trusted by the service account; this command never prompts or saves a key.
- `xssh` requires a terminal. A name goes directly to that active profile.
  Without a name, the Hub shows a grouped picker of active profiles. Type to
  filter by name, host or group and press Enter to connect. When the target
  shell ends, you return to the picker. Press Esc or Ctrl-C in the picker to
  exit. Inside the shell, input, control keys and resize go to the target's
  PTY; OpenSSH's default `~.` escape disconnects from Wish completely.
  A named session returns the target's exit status. Neither mode starts a
  shell on the Hub.
- `db` runs one MySQL/MariaDB statement using a saved active profile and its
  default database, or the named database after `/`. `-n` uses TSV with a
  column header (no output for a status-only result); `-i` uses a table or
  `Query OK`. This display output is not a lossless export. The Hub connects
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
  locally for display.
- `http` uses a saved active profile. Allowed methods are GET, HEAD, POST,
  PUT, PATCH, DELETE and OPTIONS. PATH starts with `/` and can include a query;
  it cannot change the saved origin or include a fragment. Redirects are never
  followed. HTTPS certificates are verified; plaintext HTTP exposes credentials
  and data to interception.
  A literal BODY wins, including `''` or `-`. Otherwise piped or redirected
  input is read as bytes; an empty stream is no body, and terminal input is
  never read. A supplied body defaults to `application/json` unless
  `--content-type` is set. Use stdin for bodies too large for local argv.
  Limits are 1 MiB in, 2 MiB out, and 15 seconds for the Hub operation. The
  upstream response bytes go unchanged to stdout, including on non-2xx;
  non-2xx prints the status on stderr and exits 1.

- `config search` fuzzy-matches active SSH, DB and HTTP profiles. Quote one
  non-empty query (up to 256 bytes). Matching uses names, full hosts/origins
  and configured database names; output masks dotted hosts, preserves dotless hosts and IPv6 literals, and may
  include notes and DB tunnel labels. Notes are never matched. Use `-n` for
  bullets or `-i` for a tree; both use a non-PTY channel. No matches prints
  `No matching connections.` and exits 0. Invalid usage exits 2; server-side
  search failures (including metadata, work or result limits) exit 1, without
  partial results on limit errors. Output is limited to 2 MiB. Search does not
  connect to targets or decrypt their credentials, and uses the same Wish
  address and keys as the other commands.

`db` and `http` use a non-PTY SSH channel and never start a shell. **An enrolled key
can read or write through every active saved database or HTTP profile,
subject only to that profile's permissions.**

On Linux servers, the first time `xssh` sees an unknown target or jump
key, compare the displayed SHA256 fingerprint to a trusted source before
answering `yes` or typing that fingerprint. The Hub saves the exact pin in
the service account's `~/.warden-wish/approved_hosts` before authenticating
to that hop.

If a target or jump presents a different raw key and only the Warden-managed
pin disagrees, Linux `xssh` offers **Replace saved key** during setup. Check
the exact endpoint and verify the new SHA256 fingerprint with the
administrator through a trusted channel. Type the full new fingerprint
(`yes` does not work), or press Ctrl-C to cancel. Canceling, entering the wrong
fingerprint, or timing out before approval leaves the old pin in place. If
another approval replaced the pin first, reconnect and verify the current
fingerprints. Replacement changes shared Hub trust for that endpoint.
Approving the wrong key can expose a stored SSH password to the wrong host.

Wish SSH commands, `cp`, `port-watch`, and `db` tunnels read both the managed
pins and the administrator's `~/.ssh/known_hosts`. Wish never updates the
administrator's file or overrides its mismatch, revocation, or invalid or
unreadable policy. No prompts or pin writes happen on rekey or in
noninteractive commands. Host certificates still require manual trust and
cannot be rotated by `xssh`. Non-Linux server builds use only manual trust.

Usage errors return 2; Warden configuration and startup errors return 1.
OpenSSH uses 255 for its own connection or authentication errors,
indistinguishable from a remote exit of 255. See
[Wish settings](configuration.md#wish-listener-settings) and
[Security](security.md#wish-ssh-listener).

### Copy files or directories through Wish

`warden cp` needs native OpenSSH on the caller and security-patched native `rsync` on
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
the literal requested name, not a wildcard pattern. Put `--` before the
operand pair if either operand starts with a dash. There is no remote-to-remote
mode, option passthrough, backend selector, or fallback. Missing
caller rsync is detected before opening SSH; a target missing rsync is
reported on stderr without attempting another transfer method.

```bash
warden cp ./release.tar 'prod:/srv/releases/'
warden cp 'prod:/var/log/app log.txt' ./app.log
warden cp ./assets 'prod:/srv/staging/'   # copy as staging/assets
warden cp ./assets/ 'prod:/srv/staging/'  # copy contents into staging
```

Native rsync copies recursively and preserves permission bits where supported.
For an existing destination directory, a directory source without a trailing
slash is copied under its basename; a trailing slash copies its contents.
Existing files can be overwritten even if their size and mtime match; no
timestamps, symlinks or special files are copied as such. Unrelated destination
files are not deleted. Directory creation, symlink handling and partial
completion follow native rsync. Create parent
directories if needed. A disconnect or key revocation ends the Hub relay
but does not roll back changes already made. The Hub bounds stalled I/O;
native rsync uses a 60-second I/O timeout. The CLI returns native rsync's
exit status. The Hub sends the target status over SSH; a failure before the
protocol starts may surface as an rsync transport/protocol exit instead,
with the underlying diagnostic on stderr.

### Watch TCP ports through Wish

```sh
warden port-watch prod 3000,5000-5010
```

Requires native OpenSSH with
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

The full-screen view shows best-effort process names, port numbers and
clickable URLs for forwarded ports. Closed rows remain visible. Use Up/Down
to scroll or Left/Right to jump to the ends. Redirected
output or `-n` uses the plain forwarding log. Use `q` in the view or Ctrl-C
to stop. Stopping, disconnecting, disabling Wish, or revoking the enrolled
key closes the local listeners and active relays. A remote watch failure
returns 1; invalid arguments return 2. See [Wish security](security.md#wish-ssh-listener).

## Interactive picker

`xssh` without a profile opens a grouped picker. Type to filter by name, host
or group. Up/Down moves the selection, Tab changes focus to the preview, Enter
connects, and Esc or Ctrl-C exits the picker. The preview shows only the active
profile's name, group, host and port, not notes or credentials. It stacks under
the list on narrow terminals.

## Upgrade

`warden upgrade` replaces the client executable with the latest released
client binary:

```bash
warden upgrade
```

The command downloads the published asset for the current platform, verifies
its SHA-256 digest against the release `SHA256SUMS` file, and replaces only the
executable. It accepts no arguments, prompts for nothing, and never reads or
writes `client.json`. Only the targets
published in the latest release are supported; any other OS/architecture fails
before the installed executable is touched.

On Linux the executable is replaced atomically before the command returns.
On Windows the command schedules replacement and prints the path to its status
log. After the command exits, the helper stops processes whose executable path
matches this installation. This can interrupt active sessions. Other copies of Warden are left alone, and no processes are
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

For removal and compatibility details, see [CLI migration](cli-migration.md).
