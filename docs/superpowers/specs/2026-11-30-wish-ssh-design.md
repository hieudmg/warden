# Experimental Wish SSH

## Scope

`warden wish ssh example "cd ~/Downloads && ls -la"` makes one authenticated
SSH exec request to Wish. The bounded, versioned request carries two base64url
strings (exact profile name and command); it is not interpreted as a shell
command at the Hub. The Hub resolves the active SSH profile by name, dials its
stored route with strict host-key checking and agent use disabled, and streams
target stdout, stderr and exit status. Wish alone caps the proxy's CONNECT
status line and headers at 32 KiB; legacy CLI/API flows retain their previous
behavior.

Starting with v0.34.0, `warden wish xssh [connection]` uses a separate
versioned exec token. It requires prior PTY negotiation; the parameters
describe the caller terminal, not a local Hub PTY. A named request opens a
target shell; a request without a name renders the active-profile picker
and can open successive target shells. Only interactive requests can confirm
an unknown outbound target or jump key on Linux, writing to the service
user's private `~/.warden-wish/approved_hosts` before authentication. Both
commands check this store separately from the read-only administrator
`known_hosts`; neither source can bypass a mismatch or revocation. On
non-Linux servers only manual trust is used. The v1 command request stays
noninteractive and never enrolls a key.

## Settings and lifecycle

The existing web administrator plane manages the stored enable flag, port and
named dedicated caller keys through Settings → Wish. The singleton DB row
also holds the separately generated, encrypted Wish host key. It is excluded
from the existing managed-data transfer format. No new web authentication is
added: an authenticating reverse proxy and blocked direct HTTP access are a
deployment requirement.

Before loading settings, even when Wish is disabled, the manager takes an OS
lock on a persistent sidecar keyed to the verified database in its trusted
directory. Database metadata is inspected by name without opening its inode:
on POSIX, closing any separate descriptor for that inode can drop SQLite's
record locks. The sidecar is published with a marker that distinguishes it
from an empty SQLite database, and is never unlinked on release. The OS
releases the lock after Wish connections close or on process death. Nonowners
keep legacy HTTP but cannot read or mutate Wish settings. SQLite aliases that
change WAL/SHM paths are not valid Wish configurations.

A manager serializes settings and listener changes. It reserves replacement
sockets before persisting, commits the full new settings before serving, and
keeps the old listener on bind or persistence failure. A startup bind conflict
keeps the stored settings and reports that Wish is not listening; HTTP still
starts. Disable and a successful port change close the old socket and all its
connections. The listener tracks sockets from accept and checks authorization
after signature verification, not just on key probes, so revocation closes the
affected connections and a cached probe cannot complete authentication. The
pre-authentication deadline is fixed at accept time, despite upstream deadline
resets, and does not apply after signed authentication. SSH disconnect cancels the corresponding target transport, not arbitrary detached
processes on the target.

Wish v1.4.7 constructs the SSH server. Warden owns its session channel
handler and accepts only the encoded exec protocols, and PTY dimensions
and resize for interactive use. No generic SSH shell, subsystem, environment
or forwarding handler is registered. The hosted picker renders over the
SSH channel; native OpenSSH on the caller owns the actual terminal.
