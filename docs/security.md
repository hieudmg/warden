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
enroll their own Wish key, enable the listener, and execute commands on active
SSH profiles with server-held credentials. Direct API callers can also manage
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
  Wish is enabled, delegates SSH commands to the named target using stored
  credentials. It does not execute those commands locally or execute SQL.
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

**Every enrolled key can execute commands on every active SSH profile.** Treat
enrollment and private-key custody as granting that access. Revoking a key
closes its existing Wish connections; disabling closes all of them. Disconnects
close the target SSH session but cannot guarantee a detached target process has
stopped. No caller shell, PTY, agent forwarding, TCP forwarding, or subsystem
is exposed. Existing stored jump routes can still be used to reach the target.

Pin the separate Wish host key in the caller's `~/.ssh/known_hosts`
(`%USERPROFILE%\.ssh\known_hosts` on Windows) using the public key and
fingerprint from a trusted administrator. If set,
`WARDEN_WISH_CLIENT_KNOWN_HOSTS` selects a single file instead, with no
fallback to the default. The caller uses native OpenSSH, but for Wish it
enforces strict verification against this one file and the label from
`WARDEN_WISH_ADDR`. It does not take host trust from SSH config, global files,
DNS, host-key commands, GSSAPI key exchange, or an existing multiplexed
connection. The Warden service account must separately pin the target and any
jump keys in its own platform-standard `known_hosts` file. Both hops reject
missing trust files and unknown or changed keys without trust prompts or
writes to the files. Legacy tools and transport endpoints are unchanged;
the Wish client never receives a target credential bundle.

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
