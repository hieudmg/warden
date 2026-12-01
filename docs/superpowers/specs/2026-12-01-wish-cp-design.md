# Wish-hosted native rsync copy

## Scope

Warden 0.38.0 adds `warden wish cp [--] SOURCE DESTINATION`. Exactly one
operand is a caller-local path and one is `PROFILE:PATH` on an exact active SSH
profile. Files and recursive directories go in either direction. The caller
and target both need native rsync; the caller also needs native OpenSSH. The Hub
does not run rsync, handle filesystem operands or stage files. The rsync-only
direction supersedes the SFTP proposal. There is no backend flag, fallback, or
remote-to-remote mode. Legacy `warden cp` and port-watch do not change.

## Transport and failure handling

- The caller invokes rsync with fixed recursion, permission, overwrite and
  inactivity options. It rejects invalid directions/operands and checks for
  rsync before connecting. It strips ambient rsync variables and supplies
  the existing strict Wish OpenSSH invocation as rsync's remote shell.
  Rsync gets a bracketed SSH host even for IPv4 and DNS names, so a host
  named `rsync` followed by a path beginning `//` is not a daemon URL.
  The caller requires rsync with `--no-s` and receiver filename checking.
  There is no caller shell, daemon endpoint, management API, or target
  credential on the caller side.
- The versioned exec request frames the literal profile and remote path.
  The separate caller-side rsync download selector escapes wildcards so
  receiver filename checking matches a literal name. This does not change
  the framed path for the target. Wish validates the server role, fixed
  options, and bounded rsync compatibility flags. It ignores that duplicate
  textual path and
  reconstructs one target exec with the validated direction/options and one
  POSIX shell-quoted literal path. It never accepts arbitrary rsync flags,
  commands, or protocol-supplied server arguments (`--secluded-args`).
- The Hub opens an exclusive graph from the active saved bundle, pins the
  target and all configured jumps, and never uses agent authentication or
  forwarding. After setup it streams opaque rsync bytes with SSH
  backpressure and bounded admission, inactivity, and close handling.
  Disconnect, interruption, key revocation, or listener shutdown tears down
  the relay. The Hub sends the exact target exit status over SSH, and the
  caller reports native rsync's exit, which can report a protocol failure
  for an early remote exit. Cancellation is not a filesystem transaction.
- Filesystem rules are native rsync's, including source trailing slash,
  receiver-side replacement, and partial completion. No archive mode,
  delete, in-place write, or symlink/device copy options are passed. Target
  paths are limited by the stored account's permissions; this is not a
  path sandbox. Keep both native rsync installations security-patched.

## Verification milestones

1. A real caller binary with native OpenSSH and rsync uploads a file to a
   disposable named loopback target; the Wish Hub is not given rsync on
   PATH. Download the same file and compare bytes.
2. Exercise both recursive directions, trailing slashes, overwrite and
   nondeletion; missing binaries; literal path metacharacters; strict pins
   and profile activity; rejection of extra rsync flags; exit status;
   interruption and revocation. Run existing Go regressions, targeted race
   checks, vet, and cross-builds. Native Windows interoperability remains a
   separate test, not proven by cross-building.

## Later retirement (separate decision and release)

1. Upgrade callers and Hub, install patched rsync on callers and targets,
   enroll/pin Wish, and provision target/jump pins. Migrate scripts to
   `warden wish cp` without `--backend`. Test destination parents, trailing
   slashes, overwrite rules and failures on disposable paths.
2. Migrate remote-to-remote jobs explicitly to two caller-side transfers
   with an appropriately protected temporary directory and cleanup policy,
   or retain legacy cp until the operator has an alternative. Account for
   caller disk, network, and data handling in that choice.
3. Only after migration and owner approval, remove legacy `warden cp`,
   its SFTP/Go rsync plumbing, and unneeded dependencies. Verify other
   consumers before deleting shared code or dependencies. Approve the
   breaking release and removal timeline separately; do not fold in
   report/projects or port-watch.
