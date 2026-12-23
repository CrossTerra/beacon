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
vet, staticcheck, installer fixtures, the [OpenCode gate's](opencode-gate.md#tests) Node.js tests and ShellCheck
when available. CI builds the actual install artifact in a
temporary prefix without starting a user service. Linux CI exercises the review pages with headless Chrome and
a virtual authenticator. `scripts/repro.sh REF` builds the given Git commit twice from archives.

Locally, agents run `gofmt`, `go vet`, `staticcheck` and `go test -race -count=1` for changed packages.
Set `GOEXPERIMENT=synctest` for `go vet`, `staticcheck` and tests, and `BEACON_REQUIRE_SYNCTEST=1` for tests so the
fake-time deadline tests (approval deadlines and the supervisor's drain) do not silently skip. The CI gates use
the same environment settings; the race-test gate fails if those tests are not compiled. When upgrading to a Go toolchain that removes the
experiment, migrate the deadline tests to the stable `testing/synctest` API and remove the old build tags,
guards and experiment setting.

The review appearance tests check the rendered pages in light and dark at desktop and phone widths. To
save screenshots from the disposable fixtures, set `BEACON_TEST_SCREENSHOTS` to an existing directory:

```sh
BEACON_TEST_SCREENSHOTS=/absolute/path/screenshots go test -count=1 \
  -run '^TestBrowser(ReviewAppearance|CompactNeedsYou)$' ./internal/review
```

Set `BEACON_TEST_CHROME` if Chrome is not discovered automatically. The stylesheet is self-contained and
must stay under 12 KiB gzipped.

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
- The `internal/spike` listener and browser fixtures use test ports. Chrome maps the canonical test origin
  to the fixture so the tests do not need the installed service's port.
- `internal/supervisor` and the subprocess tests in `cmd/beacon` cover sweep, process groups, cleanup and lifetime
  pipe failure. `scripts/test-install.sh` uses fake user managers and temporary home directories.
- `internal/cutover` uses fixture SQLite data, including committed WAL, and a private socket. The `vault` CLI
  tests inject the old credential reader. Tests do not open the login Keychain or migrate a live app.

Do not run a real install, `vault import-keychain`, `migrate-swift` or any command against a person's live state.
For the operator's cutover and smoke tests see [installing Beacon](install.md).

A development session may have the person's `signal` MCP server connected, and older installs' instructions say to
call `start_session` at the start of every conversation. In a session developing Beacon, ignore that: do not call
`start_session` or any other tool of that server. It is the person's live install (DEC-81). Test MCP behavior
with the fixtures in `cmd/beacon`.

## Signal end-to-end test

`TestE2E` skips when `BEACON_E2E_ENV` is unset; Beacon CI does not run against Signal. For an opt-in run,
point it at a **disposable loopback** fixture and use an absolute path to its contract file:

```sh
BEACON_E2E_ENV=/absolute/path/fixture.env go test -race -count=1 -run '^TestE2E$' -v ./cmd/beacon
```

The test reads literal `KEY=value` lines in an owner-only (`0600`) regular file. Blank lines and lines starting
with `#` are ignored. Do not quote, export or source the entries; there is no expansion or shell execution.
Missing, duplicate and unknown keys fail the test. Only the file path comes from the environment. The harness
provides all fixture inputs, runs Signal and cleans it up; Beacon neither provisions it nor uses live Beacon state.
Use a fresh fixture for each full run: pairing, question answers, FYI receipts, playbook confirmations and
collector writes change it. Do not run another writer against the fixture during the test.

| File key | Value |
| --- | --- |
| `BEACON_E2E_MODE` | Optional. `full` is the default; `collector` runs only the collector cases and accepts only this mode and the next four keys. |
| `BEACON_E2E_SIGNAL_URL` | HTTP or HTTPS origin with a literal loopback IP and explicit port, without a path. |
| `BEACON_E2E_KEY` | Collector fixture integration key with read, write and relay access for `fixture:*`. It can relay the fixture person's own identity `fixture:user:<handle>` (without the `@`). It is separate from the collector role issued in the pairing case. |
| `BEACON_E2E_READER_KEY` | The fixture person's read key for checking collector events, threads and state. |
| `BEACON_E2E_HANDLE` | That person's `@handle`. |
| `BEACON_E2E_PERSON_ID` | That person's `act_…` ID. |
| `BEACON_E2E_PAIRING_CODE` | The person's fresh one-use Beacon v2 pairing code for this origin. The exchange issues the approval-app and assistant keys used in the other cases; do not put those keys in the file. |
| `BEACON_E2E_QUESTION_ID` | An open, unsealed, answerable question (`evt_…`) addressed to that person. |
| `BEACON_E2E_DRAFT_ID`, `BEACON_E2E_PROVENANCE_DRAFT_ID` | Two open organization playbook drafts (`evt_…`) on distinct items, visible in the paired person's owner inbox and publishable together against the initial release. The first is not outside-derived and has no provenance; the second is outside-derived and carries import provenance. |
| `BEACON_E2E_DECLINE_DRAFT_ID` | Optional in full mode. A separate open organization playbook draft visible in the owner's inbox. The server must advertise `playbook.dispositions`. The browser confirms a decline with a passkey, then checks that the owner inbox lost the draft without a new release. |
| `BEACON_E2E_RESTORE_RELEASE`, `BEACON_E2E_RESTORE_EVENT_ID` | Positive release number and `evt_…` ID of an earlier organization release. It must be restorable and differ from the release produced by the batch. Provide the manifests, instruction history and pinned routines Beacon needs to review those differences. |
| `BEACON_E2E_FYI_ID` | Initial current published organization release (`evt_…`) and an unread FYI for the paired person. The restore uses the newly published batch release as its base, not this ID. |
| `BEACON_E2E_OWNER_BASE_ID`, `BEACON_E2E_NEW_OWNER_ID` | Current organization owner-list event (`evt_…`) and an active person (`act_…`) not on that list. The fixture must accept adding this owner under its normal rules, and all resulting owners must resolve to active people. |
| `BEACON_E2E_STOP_MARKER` | Absolute path in the harness's temporary directory, absent before the run. |

The paired person must be an active organization playbook owner whose cooling-off has ended. The v2 pairing
must issue an approval-app key that can read that owner's inbox and review data, open the FYI, and submit all
three [playbook claims](protocol.md#playbook-review). Beacon enrolls a fresh software test passkey in temporary
local state. No env keys or Signal-side passkey enrollment are needed: Signal receives only the approval app's
claim with the credential ID hash, verification time and claim binding, not the passkey or signature. The
fixture must accept fresh, valid claims from that bound app for the eligible owner under its normal rules.

The full run pairs, reads and answers the question, opens the staged FYI, then publishes the batch, restores the
pinned release as a new release and adds the new owner. It checks the canonical bindings, signs into Beacon's
temporary loopback review service and uses a fresh assertion for each confirmation. Beacon's normal client and
review handlers interpret the replies: only `201 Created` confirms a claim, with no response-body requirement.
The run checks that the published drafts leave the inbox, the batch advances the release once and the owner list
changes as reviewed. Then it drains app records and runs the collector cases. The question case still exercises
the answer client, not the browser passkey ceremony, and checks the frozen answer hash before sending.

In the last case, a fresh `beacon mcp` connects through the paired assistant: `initialize` must return Beacon's
record-only instructions, `tools/list` must list Signal's tools without the hidden ones, and a call to a hidden tool
must be refused without reaching Signal. The test creates the empty stop marker only after the online checks
succeed. On seeing it, the harness can verify writes, then must stop the disposable Signal listener within 60
seconds. The test waits for a refused TCP connection, then opens another fresh connection and checks that it
initializes locally with Beacon's instructions and lists no tools.
The marker is not a command; the harness owns shutdown, including cleanup if no marker appears.

[`scripts/signal-e2e.sh`](../scripts/signal-e2e.sh) is a separate local collector helper. It writes a
collector-only file, which uses the same entry command and does not use the stop marker. Repeat collector-only
runs sequentially against the same fixture and origin: they use fresh local state and event keys but reclaim
the same fixture lease. The second-instance case still uses a different lease holder.

## Work loop end-to-end test

`TestE2EWorkLoopOpenCode` runs the [work loop](work-loop.md#end-to-end-test) with the real OpenCode and calls a
model, so it is opt-in and not run in CI.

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

A line ending with `intake=<type>`, for example `intake=github.pr.create`, is a refused proposal at socket
intake, not a review; see [intake vault waits](go-approvals.md#intake-vault-waits). `intake_repeats=N` counts identical
intake lines coalesced since the last one written, and `code=cancelled` is a cancelled request. For PR creation,
`vault=timeout` means the vault did not open in four seconds, and a `batch_ms` near the vault wait plus 4000
with `code=unavailable` means the GitHub reads ran out of time. A complete PR creation intake makes five
reads (more if open pull requests span pages); fewer means one failed, and `step_max` names the slowest.

A line for a batch whose review of a when-ready merge reached its Bugbot gate ends with two fixed codes for the
last such merge, for example
`bugbot_evidence=write_token_check_runs rollup=nodes_refused`. They carry no content. The batch can be a
**Resolve and review** selection, a standing approve-all attempt or the approve-all sheet; see
[provider credentials](go-approvals.md#provider-credentials-and-github) for the sheet's line. Only an
immediate merge's review reads the `reviews` step, so `step_max=reviews` means the line includes an immediate
merge. A line covering both kinds, such as an approve-all sheet with an immediate and a when-ready merge, can
show `step_max=reviews` together with the Bugbot codes.

`bugbot_evidence` is the Bugbot evidence review chose:

| Code | Meaning |
| --- | --- |
| `check_runs` | The read token read check runs directly. |
| `rollup` | Bugbot's check in the status rollup. |
| `review` | Bugbot's no-new-issues review on the pinned head. |
| `write_token_check_runs` | Deferred to the write token's own check-run read (DEC-90). |
| `none` | No evidence was chosen: review refuses, or a read Bugbot depends on was unavailable. |

`rollup` is how the read token's status rollup read was classified:

| Code | Meaning |
| --- | --- |
| `not_read` | The rollup was not read, for example because check runs were readable. |
| `complete` | Fully read. Without a Bugbot run it is classified `absent`. |
| `absent` | No rollup, or no Bugbot run in it. |
| `forbidden` | Refused with a recognised permission error or message. |
| `nodes_refused` | Every page read and consistent, with check-run nodes null or refused with `FORBIDDEN` errors, and no visible Bugbot run pending or failed (one that is would decide the gate as `complete`). |
| `incomplete` | Partly read, inconsistent, or cut short by the deadline. |
| `unavailable` | Throttled, quota, 401, 5xx or a transport error. |
| `unrecognised_reply` | Any other HTTP reply, such as a 403 or 404 without a recognised permission message, or a 200 that is not a GraphQL response. |

On a private repository whose read token got the check-runs 403, `absent`, `forbidden` and `nodes_refused` defer
to the write token unless the rollup or a review already proves Bugbot's result; the other codes never do.
