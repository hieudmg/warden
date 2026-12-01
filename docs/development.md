# Development

## Requirements

- Go toolchain from `go.mod`
- Node `^20.19.0 || >=22.12.0`
- npm `>=10`
- Linux Hub smoke tests require Bash 4+, `curl`, `openssl`, and `jq`.
- Native hosted journeys use OpenSSH, rsync with `--no-s`, and (on Linux) a PTY.
  The Go tests launch disposable local peers and never need a deployed Hub.

The server embeds the generated Vite distribution. Clean-checkout server
builds and tests therefore build the frontend first through Make targets.

## Local development

```bash
make build
make test
make test-race
make vet
bash scripts/test.sh
```

`make test` runs frontend tests, installer smoke tests, and Go tests.
`scripts/test.sh` starts a loopback server and checks the web/API and offline
help. `go test -v ./cmd/warden` runs the disposable native client journeys for
SSH, interactive SSH, DB, HTTP, search, copy and port watch.

Files under `docs/superpowers/` are historical design records; follow the
current CLI and deployment guides for operational instructions.

The generated frontend distribution at `internal/web/dist/` is gitignored.

## Release artifacts

```bash
bash scripts/build-release.sh
```

This creates `dist/` artifacts:

- `warden-server-linux-amd64`
- `warden-linux-amd64`
- `warden.exe`
- `SHA256SUMS`

Release builds use `CGO_ENABLED=0`, `-trimpath`, stripped symbols, and the
frontend production build. GitHub release automation reads the version from
`web/package.json`.

`warden upgrade` and `warden-server upgrade` consume these assets and pick the
one matching the running binary and platform:

| Binary | Target | Asset |
| --- | --- | --- |
| `warden` | linux/amd64 | `warden-linux-amd64` |
| `warden` | windows/amd64 | `warden.exe` |
| `warden-server` | linux/amd64 | `warden-server-linux-amd64` |

Other combinations fail before the installed executable is touched. Point the
commands at a local or alternate release with `WARDEN_REPO` and
`WARDEN_RELEASE_BASE_URL`; the release layout must include `SHA256SUMS` beside
the asset.

## Windows client build

The client does not import the embedded web package and can be built without
the frontend toolchain:

```bash
GOOS=windows GOARCH=amd64 go build -o warden.exe ./cmd/warden
make build-client-windows
```

## Installer tests

```bash
make installer-test
bash scripts/test-installers.sh
```

The smoke test uses local fake release assets and verifies checksum handling,
fresh Wish address entry, legacy and invalid config rejection, custom paths,
upgrades, state preservation, and generated systemd units. It requires Python 3
for the existing-client cases.

Run `pwsh -NoProfile -File scripts/test-install-client-config.ps1` (or use
`powershell.exe` on Windows) to smoke-test the production PowerShell config
helpers: fresh JSON creation and refusal to overwrite. This does not exercise
full Windows installer orchestration, native binary publication or user
environment updates. The installer lock fixtures under `internal/upgrade`
require native Windows PowerShell; a Windows cross-build only checks Go
compilation.
