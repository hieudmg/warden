# Migrate the v0.39.0 CLI

Profile operations now use the Hub's Wish SSH listener exclusively. There is no
HTTP compatibility mode. The former `warden wish …` spelling is removed, not an
alias. `warden upgrade` still updates only the local executable.

## Before the cutover

1. Back up the Hub database, master key and client configuration. Configure
   **Settings → Wish** on the Hub, enroll a dedicated SSH public key, and get the
   reachable Wish SSH address and host-key fingerprint from your administrator.
   Keep the web management API behind an authenticating proxy and restrict the
   Wish port to intended callers.
2. Install native OpenSSH on the caller. Verify the Wish host key out of band and
   pin it in the caller's `known_hosts` (or the single file specified by
   `WARDEN_WISH_CLIENT_KNOWN_HOSTS`). Separately provision verified target and
   jump host keys in the Hub service account's `known_hosts`. Linux
   `xssh` can approve an unknown target or jump fingerprint into the Hub's
   managed approval file; it never changes the administrator's manual pins.
3. In the selected client config, remove `api_base_url` and `timeout`. Keep an
   existing `wish_addr` if it is correct, or explicitly set the verified
   **Wish SSH host:port**. Do not derive it from the web URL, port, or target.
   For example:

   ```json
   {"wish_addr": "warden.example:2222"}
   ```

   Remove the obsolete `WARDEN_CLIENT_API_BASE_URL` and
   `WARDEN_CLIENT_TIMEOUT` from your environment or automation. A set
   `WARDEN_WISH_ADDR` overrides the file and does not read it, but does not
   migrate it. Old files with retired fields are rejected when read, not
   rewritten. Both installers preserve existing configs and stop on legacy
   settings; edit the file yourself before rerunning them.
4. Verify the new client against your intended Hub and check the commands below.
   Coordinate the Hub update with callers: old HTTP-based clients stop working
   when the Hub's CLI-only transport and execution routes are removed. Web
   administration and full-data export/import remain available. Project and
   Report rows remain in the database and full-data exports; only their
   dedicated UI, API and CLI were retired.

## Update scripts and workflows

- Drop `wish` from the command line. For example, use
  `warden -n db reporting/audit "SELECT 1"` or
  `warden -n config search "production"`. Keep global flags before the command.
- Even if a script used the old top-level spelling, it now runs on the Hub
  against the saved active profile. `ssh` sends one command without stdin or a
  PTY. Use `xssh` for a real terminal shell or the hosted picker. Check exit
  statuses; native OpenSSH uses 255 for its own connection failures.
- `cp` requires native rsync on the caller and target. Remove `--backend` and
  convert remote-to-remote jobs to two explicit copies via a caller-controlled
  staging path. Test path spelling, trailing slashes and overwrite behavior on
  disposable data first. There is no SFTP or embedded rsync fallback.
- `port-watch` requires native OpenSSH with noninteractive authentication and
  `ss` on the Linux target. It forwards only Hub-observed IPv4 loopback or
  wildcard listeners within the requested ranges, to the same local IPv4
  loopback ports.
- Remove scripts that invoke Projects/Reports commands or the removed transport
  endpoints. Use the existing full-data export for archival/migration needs
  and handle it as plaintext secrets.

The old Warden local connection agent is no longer used. Once old sessions are
finished, stop any verified old `warden agent serve` process or custom service
for that installation; the new client neither starts it nor deletes its runtime
files. If manual cleanup is needed, first verify that no old client uses the
private `warden/agent` directory under the OS user cache. Do not remove native
OpenSSH's agent, SSH keys, host pins, or the Hub's `.warden-wish` state.

For command details see the [CLI guide](cli.md) and [Security](security.md).
