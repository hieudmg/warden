# Security model

Warden is a personal development aid, not a production security boundary.
Review code and deployment choices before using it with sensitive systems.

## Trust boundary

Warden has no application authentication for the web UI or API. **The reverse
proxy is the sole web administrator authentication boundary.** Configure it to
authenticate and restrict all access to the UI and API, including
`/api/v1/settings/wish`. Block direct HTTP access to Warden except from that
proxy (for example, use a loopback bind and restrict local access, or enforce
firewall rules on the upstream HTTP port).

**Bypassing the reverse proxy gives an attacker administrator access:** they can
enroll their own Wish key, enable the listener, and use active SSH, database
and HTTP profiles with server-held credentials. Direct API callers can also manage
profiles, retrieve credentials through legacy transport endpoints, and invoke
credentialed HTTP requests. Tailnet reachability alone is not web administrator
authentication. Never allow public access to the upstream HTTP port, even
when it binds a public or wildcard address.

## Credential handling

- Credentials are encrypted at rest with AES-256-GCM.
- Each value uses a fresh nonce and resource-bound additional authenticated
  data.
- The standalone 32-byte master key must have mode `0600`.
- The server owns the database and master key. It sends HTTP requests and, if
  Wish is enabled, connects to saved databases to run SQL and delegates SSH
  commands to their named targets. It does not start a shell on the Hub.
- HTTP management reads (list, individual GET and write responses) return only
  metadata/presence flags. Even Basic username is encrypted and never returned.
  There is no HTTP saved-secret download or transport endpoint.
- SSH/database metadata reads are redacted. Existing transport endpoints and
  individual key-pair vault reads intentionally disclose credentials/key material.
- Decrypted transport responses use `Cache-Control: no-store`.
- Audit records contain operation/resource/source/result/timestamp, never
  credentials, SQL text, or command payloads.

Protect the master key separately from the database. Losing it makes all
stored credentials unreadable.

## HTTP destinations and transport

An HTTP profile fixes the origin (`scheme://host[:port]`); callers supply only an
origin-relative request path/query. Absolute URLs, scheme-relative URLs,
fragments and origin credentials are rejected. Only Bearer, X-API-Key or Basic
authentication is injected, not incoming cookies, Authorization or Host headers.
Redirects are never followed, HTTPS uses normal certificate verification, and
upstream headers (including Set-Cookie and Location) are not returned. The proxy
does not use ambient proxy settings, a cookie jar or reusable connections.

**Plain HTTP is explicitly allowed and is not confidential or integrity-protected.**
Credentials, paths, bodies and responses can be intercepted or modified. Prefer
HTTPS. Any configured host is allowed, including server loopback, private and
internal destinations. Network-trusted management callers may create/change
origins and use stored credentials: this is not an SSRF isolation boundary or an
application-authenticated credential vault. Restrict server egress externally
where appropriate.

Request bodies are bounded to 1 MiB, responses to 2 MiB and operations to 15
seconds. Cancellation propagates upstream. Proxy responses use `Cache-Control:
no-store`; transport failures are generic and do not disclose raw URLs, TLS
errors or credentials. Audits omit request paths, bodies and credential fields.
Upstream bodies are returned unchanged, even on non-2xx, and are not secret
sanitizers: a destination may echo credentials or return untrusted terminal data.

Full-data export is the intentional plaintext migration exception. It includes
all HTTP secrets as well as existing passwords and key material, with
`Cache-Control: no-store`. Protect/delete downloaded files after migration.
Import re-encrypts using the destination master key and requires an empty managed
dataset. Encryption at rest does not protect against a caller who can reach the
network-trusted management API or a host compromise exposing the master key.

## Wish SSH listener (experimental)

Wish is disabled by default and configured only in **Settings → Wish**. It
inherits the configured HTTP bind host, including wildcard and public
addresses, on its own TCP port. You are responsible for firewalling both
listeners: limit the HTTP port to the reverse proxy and the Wish port to
intended callers. The reverse proxy authenticates web administrators, not Wish
callers. Wish authenticates only with dedicated enrolled SSH public keys.
No OS authorized-keys files, login credentials, passwords, certificates, or
per-profile ACLs are used for Wish caller authentication.

**Every enrolled key can use every active profile:** run commands or open
shells on SSH targets; read and write files with `wish cp`; reach eligible
target loopback services with `wish port-watch`; run SQL (including writes
and DDL); and send HTTP
requests (including writes). Target permissions are those of the saved
credentials; Wish does not add per-profile or read-only restrictions. The
hosted picker also shows active SSH profile names, groups, hosts and ports
to enrolled callers, not notes or credentials. `wish config search` shows
active SSH, DB and HTTP profile names, masked hosts/origins, database names,
optional notes and DB tunnel labels. Host masking is display-only: search
matches full hosts/origins. Keep secrets out of notes and other display
metadata. The hosted search reads only its allowlisted metadata and does not
decrypt profile credentials or connect to targets. Treat enrollment and
private key custody as granting all of that access. Revoking a key closes its existing
Wish connections; disabling closes all of them. Disconnects cancel hosted
operations and release connections but cannot guarantee a detached target
process stopped or that a database or HTTP write did not take effect. There is
no Hub shell or Hub PTY, agent forwarding, arbitrary TCP forwarding, or
subsystem access. Only the target provides a PTY for `wish xssh`. Stored
jump routes are still used; neither the caller's nor the Hub's agent is
forwarded or used to authenticate to the target.

`wish cp` relays the native rsync protocol per transfer to one named active
target. It does not expose an SSH subsystem, an rsync daemon, arbitrary
target arguments, port forwarding, or a Hub filesystem operand. The Hub
does not run rsync or store the payload; the caller and the target run
their own rsync binaries and perform all filesystem I/O. Keep both
binaries security-patched. The target account's filesystem permissions are
the boundary; this is not a path sandbox on the target. A failed or revoked
transfer can leave files that rsync had already copied or replaced.

`wish port-watch` resolves one named active SSH profile per watch. Only
Hub-observed IPv4 loopback or IPv4 wildcard TCP listeners in the caller's
explicit ranges are eligible. Each relay uses native OpenSSH without a PTY,
and requires a live watch ID, the same verified enrolled key, and a fresh
port grant. A relay needs a fresh SSH transport reserved for its only session,
so cancellation cannot close a sibling session. The Hub chooses the fixed
destination `127.0.0.1:PORT` on the target. The protocol does not accept a
host, command, tunnel, or alternate destination, and does not expose general
SSH forwarding. A grant is based on a recent scan (the lease starts when
discovery begins), not an assertion of service identity: a different service
can start on the same port between scans. The caller's loopback listener
does not authenticate other processes on that machine.

Watches do not share target SSH connections. Limits are eight watches per
Hub, 256 matching ports per watch, and 32 concurrent relay streams per
watch. Setup and shutdown are bounded; a stalled target SSH channel may
terminate its own watch. Key revocation, listener shutdown, or control
disconnect cancels that watch and its streams. Other watches stay
independent, though their local binds can conflict on the same machine.

Pin the separate Wish host key in the caller's `~/.ssh/known_hosts`
(`%USERPROFILE%\.ssh\known_hosts` on Windows) using the public key and
fingerprint from a trusted administrator. If set,
`WARDEN_WISH_CLIENT_KNOWN_HOSTS` selects a single file instead, with no
fallback to the default. The caller uses native OpenSSH, but for Wish it
enforces strict verification against this one file and the label from
the configured Wish address (`WARDEN_WISH_ADDR` or `wish_addr` in
`client.json`). It does not take host trust from SSH config, global files,
DNS, host-key commands, GSSAPI key exchange, or an existing multiplexed
connection. Outbound SSH host trust is separate. Wish SSH commands, `wish cp`,
`wish port-watch`, and the configured SSH tunnels used by `wish db` read the
administrator's service-account
`~/.ssh/known_hosts`. Wish never creates, edits or replaces that file. On Linux,
they also check the service account's
`~/.warden-wish/approved_hosts`. An absent source is not a veto, but an
unreadable or malformed present source is. A source that disagrees with the
presented key vetoes it, even across algorithms. A key allowed by the Warden
file cannot override a manual mismatch or revocation. Host certificates
still require a valid manual host CA; an approved pin, if present, must
match the certified key. A revocation is not an approval.

On Linux, `wish xssh` can offer an authenticated caller approval of an
**unknown** target or jump key. Verify the fingerprint out of band before
accepting: approving an attacker's key can expose stored credentials to
that host. Manual verified pins avoid first-use risk. The Hub writes the
accepted exact endpoint and key **before** SSH authentication to that hop.
`wish ssh` and `wish db` never prompt or write pins.

The Warden directory is service-account-owned (0700); the approval file
and stable `approved_hosts.lock` sidecar are also service-account-owned
(0600). Wish rejects unsafe aliases and refuses to overwrite a file that
does not match its managed format. It rechecks trust under lock, then writes
and syncs a private file on the same filesystem before atomic publication.
A failed write or sync does not expose the pin to strict readers. A crash
can still lose the newest rename before it reaches disk. Do not edit or
replace the Warden-managed file or lock while serving; the sidecar
coordinates Wish processes, not external editors. Manual policy edits
have effect on subsequent trust checks; they do not proactively terminate
established sessions.

On non-Linux server builds, provision verified manual pins; Warden's
approval file is not used. This does not limit clients on other platforms.

The interactive setup timeout disconnects a stalled caller, including one
that is not reading the host-key prompt. It does not limit an established
shell. No terminal input, output or prompt response is recorded in the Hub
audit log. SQL, HTTP paths and bodies, and credentials are not written to
Wish logs. Wish HTTP records the resource ID, caller fingerprint, and safely
classified outcome using the HTTP proxy audit. It inherits the saved origin,
auth, TLS and no-redirect policy. The data commands admit up to eight
concurrent operations and bound frame reads and result delivery. DB setup
has a timeout, but authenticated queries have no fixed execution deadline.
The Hub caps result sets per statement, including status-only results, and
does not collect rows. Legacy
tools and transport endpoints are unchanged; Wish does not send a target
credential bundle. Query results and upstream response bodies can themselves
contain sensitive data; treat the caller's output accordingly.

## SSH host keys (legacy commands)

The client verifies host keys against:

- Linux: `~/.ssh/known_hosts`
- Windows: `%USERPROFILE%\.ssh\known_hosts`

Known keys are accepted. Changed keys fail as a possible man-in-the-middle
attack. Interactive `xssh` shows an OpenSSH-style fingerprint prompt for unknown
keys and persists only explicit confirmation. Non-interactive SSH-backed
commands fail closed and never prompt for unknown keys.

Malformed `known_hosts` lines are skipped OpenSSH-style, with a warning.

## Logging and secrets

Do not put credentials in server environment files, service units, command
arguments, reports, or logs. Server logs contain only lifecycle and audit-write
warnings.
