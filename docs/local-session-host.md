# Local session host (opt-in)

`beacon local-session-host --binding /absolute/session/binding.json` serves exactly `what_needs_me`,
`propose_agent_run` and `get_run_receipt` over stdio. The original `beacon signal-mcp` still serves
only the last two, without opening a vault. Neither command installs or starts a service, runs inference,
or approves or dispatches a proposal. The opt-in [macOS OpenCode profile](opencode-signal.md) uses this
same host outside its sandbox; it never places the binding or the raw approval socket in OpenCode.

`beacon local-session-host --read-only --binding /absolute/session/binding.json` requires exactly one
pinned thread and serves only `what_needs_me`. It rejects direct calls to the proposal and receipt tools
and never connects to the approval socket. It uses the same binding, activation, vault and projection
checks, including the slot lock, but does not create or modify a receipt. The binding's `model` pin
names a potential delegated run in the combined catalog; it is not an inference model. The reader takes
no model or provider setting from the client and does not launch OpenCode or send model requests.

## Trusted host binding

The host operator selects an absolute path to a private, user-owned `0600` JSON file in a dedicated
`0700` directory that is distinct from the Beacon state directory by filesystem identity, not just
by path spelling. The binding, slot lock and receipt must also be separate files, not aliases
(including on case-insensitive filesystems). While the host runs, the supplied binding and `state_dir`
paths must keep resolving to the bound locations, even through symlinked ancestors. There is no default
path. The file contains only nonsecret pins; no field comes from a tool call or its metadata. For example
(all pins are fictitious):

```json
{
  "format": 1,
  "state_dir": "/absolute/beacon-state",
  "session": "fixture-host",
  "checkout": "fixture-work",
  "model": "fake/model",
  "read_scope": {
    "origin": "https://signal.example.test",
    "person_id": "act_01m6a6ft00e40r2081040g2082",
    "handle": "fixture",
    "reader_id": "act_01m6a6ft00e40r2081040g2081",
    "collector_id": "act_01m6a6ft00e40r2081040g2083",
    "threads": [
      {
        "id": "thr_01m6a6ft00e40r2081040g2085",
        "number": 42,
        "subject": "github:pr:fixture/work#9",
        "label": "Selected review",
        "source": "code"
      }
    ],
    "sources": {"code": "no_channel_reach"}
  }
}
```

Use `require_channel_reach` for a Slack source; `no_channel_reach` for a source that never reports it.
Every thread has exactly one named source; every named source must be used. The operator chooses the
labels and source pins. Duplicate or unknown fields, duplicate threads, missing source pins, and
alternate Signal bindings are refused. The origin, person ID and handle, and collector ID must match the
canonical paired Signal state in `state_dir`, including its localhost review settings and journal
attachment. Legacy state without a collector actor pin is not supported. The localhost **review** origin
and the HTTPS Signal **read** origin are distinct.

`beacon egress --host-binding /absolute/session/binding.json` validates the nonsecret binding and lists
the sole HTTP destination. It checks slot file identities from metadata only; it does not open the
vault or slot files, check activation, or make network calls. The proposal tools use Beacon's same-user
Unix socket. They do not open the review link.

## Tools and credential boundary

The preparation files alone do not activate the connection. The host must find both matching roles
committed for that preparation and journal in the canonical unattended vault. It verifies this before
opening the receipt slot, before tool calls, and again before returning work or a receipt. For a
submission, it checks both before saving the outcome and after the receipt is durable, before
releasing the handoff. The read-only vault check returns neither paired credential and does not
contact Signal.

- `what_needs_me` accepts no arguments. It obtains only the protected reader entry from the same vault
  snapshot that verifies activation:
  `beacon.service=signal-attention`, `beacon.origin=<origin>`,
  `beacon.account=<person_id>:<reader_id>`, `beacon.use=read`, no workspace. Only the paired reader
  accessor can return this reserved slot; generic vault lookup refuses it. No credential is taken
  from the binding, environment, MCP, or another role's slot. Missing, ambiguous or aliased entries
  fail closed. No command here provisions the entry. The [reader](attention-reader.md) verifies the
  credential's exact role, read-only grant, person and collector at the pinned HTTPS origin before
  and after reading work. Before releasing work, the host also checks the active vault again: the same
  key must still occupy that unambiguous, non-aliased reader slot. Removal, rotation or ambiguity
  discards the result without retrying or trying another key. A mislabelled key not otherwise present
  in the vault can only be detected by the remote identity check.
- Successful reads return the reader's projected JSON as MCP text content. Even healthy or empty results
  are partial (`signal_complete: true`, `complete: false`). A missing coverage report alone does not lose
  verified work. Failed identity or work reads, or authorization refusal on any read, return a tool error
  with no evidence or coverage. Reads are not approval or dispatch evidence.
- `propose_agent_run` accepts only `prompt` and `reason`. `get_run_receipt` accepts no arguments. Both reuse
  the [proposal adapter](signal-pilot.md#tools-and-receipts): at most one attempt, no retries and no search
  by session. After the live socket confirms the pinned journal, the host rechecks its authorization
  immediately before sending the draft or a saved proposal ID on that connection. Refusal sends neither.
  The outcome must name that journal; there is no fallback to an unbound socket protocol. A review URL must
  come from a verified acknowledgement and still match the local review origin and proposal path. If the
  host is still authorized but read-back cannot confirm the proposal, it returns `readback: "unavailable"`
  with no link. A host authorization refusal returns `host_binding_unavailable` instead of receipt fields.
  These tools need no successful attention read. A draft still needs the person's review and a fresh passkey
  assertion (Touch ID on a compatible Mac); the socket cannot approve it.

The binding and slot files are private, but tool results go to the MCP client. It may include the
returned labels, projected work and receipt fields (including the proposal ID and review URL when
available) in requests to its model. Choose labels with that audience in mind. The stored runner ID
is not returned.

The binding directory owns one slot (`local-session-host.lock` and `local-session-host.json`). Keep it
across restarts. The receipt binds all pins plus the nonsecret paired state and journal ID. An edited
binding cannot read it or get a fresh slot in the same directory; reformatting the JSON does not change
the pins. A missing, changed or ambiguous binding or activation stops the tool with
`host_binding_unavailable`. After the host syncs the one-shot marker, a failed pre-send or pre-save check,
no reply, or an unbound or ambiguous reply leaves the attempt `unknown`. It stores no proposal ID or link
in that case and does not read back or retry. If the check fails after the outcome is saved, the tool returns
no receipt or link, but leaves the durable receipt in place. Later read-back still requires the matching
active binding and follows the live-journal checks above. Restoring the matching state never allows a
second submission in that slot.

Receipts from earlier local-session-host versions did not verify the live journal; they are treated as
consumed and `unknown`, without using their stored IDs or links. Losing only the MCP response after a
verified receipt was saved does not lose the handoff.

These are checks at specific boundaries, not a transaction spanning the filesystem, socket and Signal.
They do not detect a change that is reverted between checks. The journal ID is not a code signature or
protection against a copied journal or a dishonest same-user socket. This is isolation between separately
bound sessions, not from the local user or filesystem rollback. Do not delete, move or roll back slot
files, or start a new session or use the original pilot to retry an uncertain submission. Check the normal
Beacon review surface instead. Tests use only disposable Signal TLS, vault and socket fixtures; no live
setup or deployment is part of this entry point.
