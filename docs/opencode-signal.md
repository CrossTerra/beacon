# OpenCode Signal profile (opt-in, macOS)

With an already available native OpenCode **2.2.6** executable and an existing
[private local-session binding](local-session-host.md#trusted-host-binding), run this in a terminal:

```sh
beacon opencode-signal --opencode /absolute/path/to/opencode --binding /absolute/session/binding.json
```

Add `--check` to verify offline startup and the MCP connection without opening the TUI. It checks the
paired local state but neither calls a tool nor tests the reader credential, proposal socket or passkey.
Without `--ollama-model` there are no enabled providers and no model requests. `--check` cannot be
combined with `--ollama-model`.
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

Open a returned proposal link in your ordinary browser and review it there with Touch ID. A partial or
empty read is not an all-clear. A denied read supplies no evidence. A receipt can be uncertain even if
there is a proposal in Beacon. If so, use Beacon's review surface, not a second submission.

Closing the profile, including a terminal hangup (`SIGHUP`), stops its private server and host connection
and removes the scratch tree, not the receipt. `--check` does this cleanup before printing success, even
if the output pipe has closed. If the MCP connection closes, restart the whole profile with the same
binding; retain its receipt. An uncatchable kill or power loss can leave disposable files in
`/private/tmp/beacon-signal-*`.

Trust the OS, the local user outside the sandbox, and both executables. The offline path was tested on
Apple Silicon macOS 15.7.7 with the exact native release.

## Local inference (opt-in)

`--ollama-model MODEL` selects one existing tool-capable Ollama model by local name and optional tag.
OpenCode uses its built-in [OpenAI-compatible runtime](https://opencode.ai/docs/providers#custom) at `http://127.0.0.1:11434/v1`;
only its restricted **server** gains outbound TCP to that IPv4 loopback port, not the TUI client.
No other provider or sign-in is enabled. Beacon does not run Ollama or load credentials for it.
Use a trusted Ollama server already listening on loopback with cloud features disabled (`OLLAMA_NO_CLOUD=1`
or `disable_ollama_cloud`). Ollama runs outside Seatbelt. It receives the prompt and projected tool result;
the kernel restricts the OpenCode destination, not what Ollama does with the data or which HTTP paths it serves.
Do not use a hosted relay or cloud model at that port.

The same bound host, read projection, and vault checks apply. In this mode the host requires exactly one
pinned thread and serves only `signal_what_needs_me`: it rejects even direct MCP calls to proposal and
receipt tools. The binding's separate `model` field still names a potential **delegated run** model;
it does not select the inference model. No Signal credential or private binding enters either OpenCode process.
To inspect the two destinations without reading a key or calling either one, use
`beacon egress --host-binding FILE --ollama-model MODEL`.

### Manual staging smoke test: one thread, one turn

1. In your ordinary staging Signal UI, choose one permitted, non-sensitive, unarchived thread with one
   visible open ask to the bound test person. Note the thread number and asking event reference and time
   privately. Use a private [local-session binding](local-session-host.md#trusted-host-binding) that pins
   just that thread in active paired staging state. Its vault needs the dedicated `signal-attention` entry
   bound to the staging origin, person and read-only reader actor. If that entry or binding is missing,
   stop and ask the staging operator to supply it through the trusted host setup; `--check` does not verify
   the entry and this launcher does not provision it. Sign in to the ordinary staging Signal UI if needed
   for comparison. No OpenCode or Ollama sign-in or passkey is needed for the read.
2. With native OpenCode 2.2.6 and a tool-capable Ollama model already available locally (for example
   `qwen3:8b` if present), launch the restricted TUI in a terminal:

   ```sh
   beacon opencode-signal --opencode /absolute/path/to/opencode \
     --binding /absolute/staging/session/binding.json --ollama-model qwen3:8b
   ```

   In `/models`, confirm the selected model is the tag you passed under **Local Ollama (Signal)**
   (`signal-local/ollama`). If the runtime or model is unavailable, stop; do not fall back to ordinary OpenCode.
   Use the TUI, not `opencode run` or `--check`.
3. Submit one prompt: “Use `signal_what_needs_me`. For **[pinned label]**, is there an open ask for me?
   Cite its Signal thread number, asking event ID and time. Say if the evidence is unavailable or partial.”
   Do not put the expected references or any thread text in the prompt. Inspect the tool result in the
   TUI (use **Cycle transcript verbosity** in the command palette if it's hidden). The turn must call
   `signal_what_needs_me` and return an `open_ask` for the pinned thread with `signal_complete: true`
   and `complete: false`. The answer must report the open ask as partial and cite the same thread and event
   as both the result and Signal. Compare the event time in Signal as well. A missing call, denied or empty
   result, or guessed/mismatched reference is not a pass. Exit the TUI; retain the binding directory.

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
