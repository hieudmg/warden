# Wish-hosted port-watch

Warden 0.39.0 adds `warden wish port-watch PROFILE PORTS`. The caller uses
native OpenSSH to open one non-PTY watch and an independent non-PTY relay
exec for each accepted loopback connection. The caller still owns the
same-port IPv4 loopback listeners and renders the port-watch view locally.

The watch owns a strict, agent-free target SSH graph. It runs a fixed Linux
`ss` query; only IPv4 loopback and IPv4 wildcard TCP listeners in the
explicit ranges become grants. A bounded watch-only snapshot contains the
port numbers and optional sanitized process labels, not target addresses or
secrets. A relay exec contains only the opaque watch ID and port. Wish
requires a live watch on the same listener, the same verified enrolled
key, and a current grant; the target SSH endpoint is always
`127.0.0.1:PORT`. No generic SSH forwarding handlers are installed. The
data stream starts only after the target accepted the loopback connection.
Native relay processes use batch authentication; the watch and its relays
must authenticate with the same key without prompting.

Disconnect, quit, disable or key revocation cancels the watch and its
streams. Listener disappearance invalidates that port's grant and cancels
its streams; a caller-side bind conflict is reported and retried without
terminating the watch. EOF half-closes the opposite write side; errors
abort the relay. Bound watch and relay admission, snapshot sizes and
setup/cleanup. New relay admission expires when the last observation is
stale. An unresponsive target SSH transport may terminate its own watch
rather than leave a channel operation behind. Full channel close drains
the target's final output before joining the caller input pump; directional
EOF keeps the reverse direction alive. Optional process lookup uses its
own pinned, bounded graph and never authorizes a relay. Other watches
remain independent.

Verification uses disposable loopback SSH and TCP fixtures: one native
watch with concurrent half-closed requests and active streams during
revocation, then refusal, disappearance, bind conflict and terminal
behavior. Existing local port-watch and other commands remain supported.
