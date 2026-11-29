# OpenCode Signal profile (offline, macOS)

Beacon does not launch a model-enabled Signal session on OpenCode **2.2.6**. The
[one-thread reader](local-session-host.md) is available separately as
`beacon local-session-host --read-only --binding FILE` over stdio. It does not need a model provider.

## Offline check

With an already available native OpenCode 2.2.6 executable and an existing
[private local-session binding](local-session-host.md#trusted-host-binding):

```sh
beacon opencode-signal --opencode /absolute/path/to/opencode --binding /absolute/session/binding.json --check
```

This verifies startup and the MCP connection without opening the TUI. It checks the paired local state
but neither calls a tool nor tests the reader credential, proposal socket or passkey. Omitting `--check`
opens the same offline profile in the TUI; provider sign-in and inference are disabled, so it cannot
run a model turn. The launcher does not use or change any connected accounts or incur model charges.
The command does not install, enroll, issue a key, launch a runner, or start or change any existing service.
It does not depend on Bosun or load or change the ordinary OpenCode profile.

## Isolation

- The trusted Beacon launcher runs the local session host outside OpenCode. It supplies only one
  private Unix socket for the host's MCP stream. OpenCode connects to that socket through macOS `nc -U`;
  the host binding, vault, receipt and raw approval socket never enter OpenCode. Beacon's egress is still
  the bound Signal read origin (`beacon egress --host-binding FILE`), and only on an attention call.
- The client starts from a new, empty, read-only workspace with a separate disposable home and XDG state.
  Its configuration and short local guide are read-only. OpenCode denies tools by default. The offline profile
  exposes `signal_what_needs_me`, `signal_propose_agent_run` and `signal_get_run_receipt` directly, not via Code Mode.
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

Closing the profile, including a terminal hangup (`SIGHUP`), stops its private server and host connection
and removes the scratch tree, not the receipt. `--check` does this cleanup before printing success, even
if the output pipe has closed. If the MCP connection closes, restart the whole profile with the same
binding; retain its receipt. An uncatchable kill or power loss can leave disposable files in
`/private/tmp/beacon-signal-*`.

Trust the OS, the local user outside the sandbox, and both executables. The offline path was tested on
Apple Silicon macOS 15.7.7 with the exact native release.

## Missing interface for connected-account inference

OpenCode's native [`/models`](https://opencode.ai/docs/models) picker uses the model catalog of the
server and location it is connected to. The private server has its own disposable data directory,
not the [SQLite store of already connected accounts](https://opencode.ai/docs/cli/providers#storage).
Pointing the TUI at the ordinary service with `--server` is not an isolation boundary. In 2.2.6 the
[server password and pairing tokens](https://github.com/anomalyco/opencode/blob/v2.2.6/packages/server/src/auth.ts)
authorize the full API, including other sessions, filesystem and shell routes. Session permissions
do not restrict a client holding that authorization.

The experimental [client MCP attachment](https://github.com/anomalyco/opencode/blob/v2.2.6/packages/server/src/handlers/mcp.ts)
registers tools for a location while its socket is open. Its ticket is for that attachment, not a
restricted model connection or a session-only tool grant. The experimental
[`generate/text` endpoint](https://github.com/anomalyco/opencode/blob/v2.2.6/packages/protocol/src/groups/generate.ts)
is a one-shot prompt-to-text API under the same server authorization, not the native picker and tool loop.

What is missing is a native **session-scoped, inference-only interface** that lets the isolated TUI
use `/models` and run turns via the user's already connected accounts, without access to the rest of
the ordinary server, its tools, or its credentials. OpenCode must keep provider selection, authentication
and the account's normal subscription or usage billing on that side of the boundary. The selected provider
may see the prompt and that thread's projected result, not other Signal content or receipts. Switching
models must not change the pinned Signal person, thread, grant or tool catalog. Beacon does not copy
credentials, substitute a provider, or connect to the ordinary service to work around the missing interface.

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
