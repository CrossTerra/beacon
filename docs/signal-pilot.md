# Local Signal pilot

`beacon signal-mcp` is a stdio MCP prototype for one proposal from one local session. It uses the existing
[same-user Go proposal socket](go-approvals.md#proposal-socket), not the Signal API. It needs no provider
credentials, does not start a service, and cannot review, approve, withdraw, give shell access, list history,
or launch a run. A recorded proposal still needs review and a fresh passkey assertion in Beacon.
This command's catalog stays at two tools. The separately bound [local session host](local-session-host.md)
reuses the adapter, opts into the attention tool and checks the live journal. The original pilot trusts the
same-user socket at the selected path without that journal binding.

## Trusted launch binding

Give each session its own stable label in the trusted MCP host's launch arguments. All five flags are required:

```text
beacon signal-mcp --state-dir /absolute/beacon-state --receipts-dir /absolute/pilot-receipts \
  --session pilot-session-1 --checkout fixture-work --model fake/model
```

Both directories must already exist and be owned by the user, mode `0700`. The adapter checks the existing
socket path and peer UID through Beacon's socket client. `--checkout` is a configured Beacon checkout name,
not a path or a Git revision; Beacon still resolves and pins the actual directory at review. The proposer name
is `signal-mcp`; `--session` is a label, not verified actor or run attribution. Never let the model choose the
flags or launch the adapter itself. Keep the same arguments and receipt directory on restart. Do not share
a binding across sessions. A different directory, deleted receipt or rolled-back backup can lose the one-shot
guard; this isn't isolation from a same-user process with filesystem or direct socket access.

## Tools and receipts

The server speaks newline-delimited JSON-RPC on stdio (MCP `2025-06-18`), with initialization, `ping`,
`tools/list` and `tools/call`. It runs calls serially. Frames are bounded to 256 KiB including the newline;
there is no batch, background polling, remote transport or runner output.

- `propose_agent_run` requires `prompt` (1–32,000 Unicode scalars) and `reason` (1–4,000). The adapter passes
  the decoded strings unchanged. It cannot accept a checkout, model, agent, ID or socket operation from tool
  arguments. It attempts submission only once for this binding, even if the socket refuses or is unavailable.
  A recorded proposal includes Beacon's ordinary `review_url` when available.
- `get_run_receipt` takes no arguments, not even a proposal ID. It returns a JSON object as MCP text content.
  `not_submitted` means no attempt was recorded. `recorded` gives the Beacon `proposal_id`, the saved
  `review_url` if it still validates, and, on a successful socket read, `status` and `version`. If that read
  fails it reports `readback: "unavailable"`, not a cached status. `refused` carries only a definite `busy` or
  `type_disabled` response. No prompt, reason text, sign-in code, runner ID or raw socket error is returned.

The adapter does not build or open a link. It accepts a `review_url` only from the proposal acknowledgement,
and only when it exactly matches the canonical origin in the bound state's private `settings.json` and
`/p/<proposal_id>`, with no query, fragment or alternate spelling. It repeats that check when returning the
receipt. If settings are unavailable or the origin changes, the link is omitted; a known proposal is still
`recorded`. Opening the link still requires a browser session and does not approve the proposal.

Before sending, the adapter saves an `unknown` receipt using an atomic replacement and syncs the file and
directory. Receipt files and locks are `0600`; a lock excludes another process using the same slot. The receipt
keeps the launch binding and minimal outcome metadata, not the prompt or reason. In a recorded receipt it
keeps the validated review link and, if Beacon returned a valid `runner_id`, retains that ID privately for
future report correlation. Both fields are optional; older receipts still identify the proposal and prevent
resubmission without them. This adapter does not fetch reports or read Signal credentials. A valid acknowledgement
is saved before the MCP reply, so a lost **MCP** response can be followed by `get_run_receipt`. If the **Beacon**
reply is lost, ambiguous, or was never saved, the slot stays `unknown`, even after restart. That can mean no
proposal reached Beacon, or one is already in the journal. The socket cannot look it up by session; the adapter
makes no such query and cannot resend. The operator should check Beacon's normal review surface, not create a
new session to retry an uncertain submission.

## Offline demonstration

```sh
go test -race -count=1 -v ./cmd/beacon -run '^TestSignalMCP(Pilot|IncompleteHandoff|LostBeaconReply)$'
```

The fixture launches the CLI over pipes with temporary homes, a fake model and session labels, and a private
Unix socket backed by the real Beacon journal. It prints the actual `tools/call` and checks the exact journal
prompt, including spaces, CRLF, a tab, quotes and Unicode. It verifies the genuine handoff across restart and
denies another session even when it supplies the metadata. It tests old receipts and uses private socket
fixtures for missing and mismatched handoff fields. The lost-reply fixture lets Beacon commit the proposal and
drops its reply, then verifies that the restarted CLI reports `unknown` and opens no second socket connection.
No review listener, provider, credential, runner or Signal delivery worker is used.
