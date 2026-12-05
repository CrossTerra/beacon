# Development and gates

## Changes

Before writing code, read [the plan of plans](../plans/README.md) in full, especially
[Decisions](../plans/README.md#decisions), and the [trust model](trust-model.md).
New dependencies need a reason in the pull request. Prefer the standard library.
Docs describe the code as it is. When behaviour changes, change the doc in the same pull request.

## Gates

Use Go **1.24.3** from [go.dev/dl](https://go.dev/dl/). There is no Xcode project, signing identity or cgo
requirement. CI runs [`scripts/gates.sh`](../scripts/gates.sh) on macOS and Linux. All gates must pass in CI,
including the full race-enabled test suite and the reproducible build check. The script also runs formatting,
vet, staticcheck, installer fixtures and ShellCheck when available. CI builds the actual install artifact in a
temporary prefix without starting a user service. Linux CI exercises the review pages with headless Chrome and
a virtual authenticator. `scripts/repro.sh REF` builds the given Git commit twice from archives.

Locally, agents run `gofmt`, `go vet`, `staticcheck` and `go test -race -count=1` for changed packages.
Set `GOEXPERIMENT=synctest` for `go vet`, `staticcheck` and tests, and `BEACON_REQUIRE_SYNCTEST=1` for tests so the
fake-time approval deadline tests do not silently skip. The CI gates use the same environment settings; the
race-test gate fails if those tests are not compiled. When upgrading to a Go toolchain that removes the
experiment, migrate the deadline tests to the stable `testing/synctest` API and remove the old build tags,
guards and experiment setting.

## Fixture environments

Agents and CI never read the person's Keychain, vault, or configuration, or start, stop or install a live
service. Use temporary directories, fixture secrets, and fake service managers. Only the person runs the real
installer, the one-time collector import, and the Swift cutover. The installer has a separate `--dry-run` with
no live jobs.

Use only temporary fixture environments:

- `internal/approval`, `internal/approvalserve`, `internal/review` and `internal/actsocket` cover Beacon's
  [checked-in approval fixtures](audit.md#approval-fixtures), recovery without replay, same-user admission,
  browser sessions and assertions.
- `internal/actionexec`, `internal/passkey`, `internal/webauthn` and `internal/vault` cover fake providers,
  exact-write and read-back checks, key enrollment, scope segregation and the KeePassXC format.
- `internal/supervisor` and the subprocess tests in `cmd/beacon` cover sweep, process groups, cleanup and lifetime
  pipe failure. `scripts/test-install.sh` uses fake user managers and temporary home directories.
- `internal/cutover` uses fixture SQLite data, including committed WAL, and a private socket. The `vault` CLI
  tests inject the old credential reader. Tests do not open the login Keychain or migrate a live app.

Do not run a real install, `vault import-keychain`, `migrate-swift` or any command against a person's live state.
For the operator's cutover and smoke tests see [installing Beacon](install.md).

## Reading review diagnostics

These commands are for the operator on an installed service, or for inspecting disposable fixture logs.

On macOS, the installer routes service stderr to `serve.log` inside the state directory. To see the last ten
review preflights in the default installation, run:

```sh
grep '^review_preflight ' "$HOME/Library/Application Support/beacon/serve.log" | tail -n 10
```

On Linux, `beacon.service` writes stderr to the systemd user journal. The service account owner can read
its own user journal when enabled; root and accounts granted journal access can also read it, subject to
the system's journal configuration. The owner can run:

```sh
journalctl --user -u beacon.service -o cat | grep '^review_preflight ' | tail -n 10
```
