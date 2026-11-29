# OpenCode Signal profile (opt-in, macOS)

With an already available native OpenCode **2.2.6** executable and an existing
[private local-session binding](local-session-host.md#trusted-host-binding), run this in a terminal:

```sh
beacon opencode-signal --opencode /absolute/path/to/opencode --binding /absolute/session/binding.json
```

Add `--check` to verify offline startup and the MCP connection without opening the TUI. It checks the
paired local state but neither calls a tool nor tests the reader credential, proposal socket or passkey.
The command does not install, enroll, issue a key, launch a runner, or start or change any existing service.
It does not depend on Bosun or load or change the ordinary OpenCode profile.

## Isolation

- The trusted Beacon launcher runs the unchanged local session host outside OpenCode. It supplies only one
  private Unix socket for the host's MCP stream. OpenCode connects to that socket through macOS `nc -U`;
  the host binding, vault, receipt and raw approval socket never enter OpenCode. Beacon's egress is still
  the bound Signal read origin (`beacon egress --host-binding FILE`), and only on an attention call.
- The client starts from a new, empty, read-only workspace with a separate disposable home and XDG state.
  Its configuration and short local guide are read-only. OpenCode denies tools by default and exposes
  `signal_what_needs_me`, `signal_propose_agent_run` and `signal_get_run_receipt` directly, not via Code Mode.
  Other MCP servers, skills, plugins, subagents, shell, file and web tools are not enabled.
- macOS Seatbelt (`sandbox-exec`), not the guide or permissions alone, enforces the boundary. It allows
  only scratch files, selected OS runtime files and executables, and the inherited terminal. It does not
  admit ordinary profile files, credentials, Keychain services, arbitrary subprocesses or destinations.
  The launcher excludes inherited descriptors other than the terminal from the restricted processes.
  OpenCode 2.2.6's `--standalone` chooses an ephemeral port itself; this launcher starts a private,
  authenticated server on one selected IPv4 loopback port and connects explicitly. Only the client
  sandbox allows outbound TCP to that port; only the server sandbox allows access to the MCP socket.
  The fresh transport password authenticates only that local connection. No shared service is discovered
  or started. Unsupported binaries, sandboxes or startup configurations fail closed; there is no fallback.

Open a returned proposal link in your ordinary browser and review it there with Touch ID. A partial or
empty read is not an all-clear. A denied read supplies no evidence. A receipt can be uncertain even if
there is a proposal in Beacon. If so, use Beacon's review surface, not a second submission.

Closing the profile, including a terminal hangup (`SIGHUP`), stops its private server and host connection
and removes the scratch tree, not the receipt. `--check` does this cleanup before printing success, even
if the output pipe has closed. If the MCP connection closes, restart the whole profile with the same
binding; retain its receipt. An uncatchable kill or power loss can leave disposable files in
`/private/tmp/beacon-signal-*`.

**This is an offline launch path, not an inference or sign-in path.** No provider is enabled and there is
no provider egress, browser handoff from OpenCode, or credential import. Live sign-in, Touch ID and inference
need separate acceptance; do not weaken the sandbox or reuse ordinary OpenCode state to get past this limit.
Trust the OS, the local user outside the sandbox, and both executables. This was tested on Apple Silicon
macOS 15.7.7 with the exact native release.

## Disposable checks

On macOS the Go tests probe both sandbox roles, the real MCP bridge, and launcher cleanup on hangup and
closed check output using fixture state. To include native OpenCode startup, the effective profile and
TUI exit, point at an already available binary:

```sh
BEACON_TEST_OPENCODE=/absolute/path/to/opencode \
  go test -race -count=1 -v ./cmd/beacon -run '^TestOpenCodeSignal'
```

These tests send no model prompts. They check the private endpoints and cleanup, and compare a disposable
ordinary profile before and after. The host's separate fixture tests exercise projected partial and denied
reads and the proposal handoff without any live state.
