# Local session host (opt-in)

`beacon local-session-host --binding /absolute/session/binding.json` serves exactly `what_needs_me`,
`propose_agent_run` and `get_run_receipt` over stdio. The original `beacon signal-mcp` still serves
only the last two, without opening a vault. Neither command installs or starts a service, runs inference,
or approves or dispatches a proposal. No launcher or conversation-harness integration is provided.

## Trusted host binding

The host operator selects an absolute path to a private, user-owned `0600` JSON file in a dedicated
`0700` directory, separate from Beacon state. There is no default path. The file contains only nonsecret
pins; no field comes from a tool call or its metadata. For example (all pins are fictitious):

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
the sole HTTP destination without opening the vault, reading receipts, or making network calls. It
does not check activation. The proposal tools use Beacon's same-user Unix socket. They do not open the
review link.

## Tools and credential boundary

The preparation files alone do not activate the connection. The host must find both matching roles
committed for that preparation and journal in the canonical unattended vault. It verifies this before
opening the receipt slot and before and after every tool call. The read-only vault check returns
neither the collector nor the approval-app credential; it does not contact Signal.

- `what_needs_me` accepts no arguments. It obtains only the protected reader entry from the same vault
  snapshot that verifies activation:
  `beacon.service=signal-attention`, `beacon.origin=<origin>`,
  `beacon.account=<person_id>:<reader_id>`, `beacon.use=read`, no workspace. No credential is taken
  from the binding, environment, MCP, or another role's slot. Missing, ambiguous or aliased entries
  fail closed. No command here provisions the entry. The [reader](attention-reader.md) verifies the
  credential's exact role, read-only grant, and person at the pinned HTTPS origin before any work read,
  and rechecks the collector. A mislabelled key not otherwise present in the vault can only be detected
  during this remote identity check.
- Successful reads return the reader's projected JSON as MCP text content. Even healthy or empty results
  are partial (`signal_complete: true`, `complete: false`). A missing coverage report alone does not lose
  verified work. Failed identity or work reads, or authorization refusal on any read, return a tool error
  with no evidence or coverage. Reads are not approval or dispatch evidence.
- `propose_agent_run` accepts only `prompt` and `reason`. `get_run_receipt` accepts no arguments. Both reuse
  the [proposal adapter](signal-pilot.md#tools-and-receipts): at most one attempt, no retries, no search
  by session, and no review URL except a validated, genuine acknowledgement. They do not require a
  successful attention read. A draft still needs the person's review and passkey assertion.

The binding directory owns one slot (`local-session-host.lock` and `local-session-host.json`). Keep it
across restarts. A receipt binds all pins plus the nonsecret paired state and journal. An edited binding
cannot read it or get a fresh slot in the same directory; reformatting the JSON does not change the pins.
If the binding changes or activation is lost or ambiguous, the host refuses tool calls with
`host_binding_unavailable` before they can read or consume the slot. It also suppresses work and
receipt results if the final check fails. These are local checks, not a transaction with Signal or
the socket: a submission already marked as attempted remains consumed even if its reply is withheld.
Restoring the matching pair does not reopen an occupied slot. An uncertain Beacon acknowledgement
leaves the slot `unknown`, with no socket read-back or retry. Losing just the MCP response after the
receipt was saved does not lose the handoff.

This is isolation between separately bound sessions, not from the local user or filesystem rollback.
Do not delete, move or roll back the slot files, or start a new session or use the original pilot to retry
an uncertain submission. Only disposable local Signal TLS, vault and journal fixtures were used to test
this entry point; no live setup or deployment is part of it.
