# Commands

Collector commands take `--config PATH`. See
[`configuration.md`](configuration.md) for where the config is found otherwise.

## `beacon mcp`

Run `beacon mcp [--state-dir DIR]` as a stdio MCP server from your AI app after `beacon setup --pair`.
The app needs only the command, not a Signal URL, account or credential. Before forwarding, Beacon uses
`GET /api/me` to verify the paired assistant's identity and exact `read` and `write` scopes, without `relay`.
It also uses `GET /api/actors/<id>` to confirm the actor is active and has no directory, execution or reconciliation capabilities.
Signal forwarding works with the service running or stopped. The command does not take the instance lock and does
not use the review service's socket.

`beacon mcp` connects the app to Signal for reading and recording, and nothing else (DEC-140). It has no tools of
its own. It does not offer `start_session`, a **Start Signal** prompt, action proposals, pull request status, Gmail
drafts, rules edits or the shared playbook. It does offer the person's own standing instructions, as their
preferences (DEC-146).

Each forwarded app message or batch goes to the paired origin's `/mcp` in a separate POST. Replies are JSON-RPC lines
on stdout, including tool errors. Beacon reports `signal_response_error` for each request ID left unanswered
by a successful HTTP response; notifications remain silent. An HTTP-level JSON-RPC error is relayed under each
request's own ID. Diagnostics go to stderr without message bodies. The input line limit is
1 MiB, the forwarded response limit is 8 MiB, and up to 16 app requests run at once. Forwarded calls have a 45-second deadline,
allowing for Signal's 30-second long polls. If the app has a call timeout setting, allow at least 60 seconds.
If Signal can't be reached or its response is unusable during initial verification, Beacon tries verification
again on the next request. Missing or conflicting bindings, a mismatched identity, or HTTP 401 block forwarding
until the process is restarted. If Beacon reports the assistant is not connected, run `beacon setup --pair`,
then restart the MCP server in the app.

Signal's server instructions in `initialize` reach the app unchanged, and Beacon adds nothing to them (DEC-147).
Only when Signal sends none (no text, or an empty one) does Beacon supply a one-line fallback that names no tool.
Signal's text may no longer name the tools Beacon hides; Beacon still hides and refuses them.

Beacon removes these Signal tools from every returned catalog, including continuation pages and batched replies, and
refuses calls to them without contacting Signal: `ask_question`, `get_answer`, `withdraw_question`, `get_playbook`,
`get_routine`, `get_instruction_history`, `get_runners` and `start_session` (names are compared without case or
surrounding spaces). A refused call gets JSON-RPC error `-32602` with reason `tool_unavailable`; a batch containing
one is refused in full. A `record_event` that would publish, decline, restore or change the owners of a shared
playbook is refused the same way.

`get_instructions` is listed as a read with Beacon's own description and without Signal's `scope` argument, so it
reads only a person's standing instructions and pending proposals. A call that passes `scope` (which would read the
shared playbook's instructions) is refused the same way, without contacting Signal.

Beacon replaces forwarded tool annotations. A reply with both `result` and `error` is replaced with an error. Only a
fixed list of known Signal reads (such as `get_queue`, `search`, and `get_thread_context`) are marked read-only.
New or unknown Signal tools, and `get_attention`, which moves the caller's mark, are marked non-read-only and
potentially destructive, so clients that auto-run reads can still ask before writes. Beacon drops upstream
idempotence and open-world hints. Prompts and other messages pass through unchanged.

If Signal is unreachable or refuses, a single `initialize` or first-page `tools/list` request gets a local-only reply
saying Signal is unavailable, with no tools. This is not a successful Signal connection for `beacon connect`. Signal tool
calls and continuation pages still report failures. Refresh discovery or restart the MCP server to see the Signal
tools after recovery.

Beacon-generated JSON-RPC errors include a stable `error.data.reason`. Signal's
own JSON-RPC errors pass through without an added reason. Do not parse the human-readable message.

| Reason | Meaning |
| --- | --- |
| `not_paired` | No paired installation or no assistant slot. |
| `identity_mismatch` | Signal did not confirm the bound agent, person, exact scopes or permitted actor capabilities. |
| `signal_unauthorized` | Signal returned HTTP 401 during verification or forwarding. |
| `signal_unreachable` | Network failure, timeout or HTTP 5xx. |
| `conflict` | Invalid or conflicting local pairing records, including an assistant slot for a different binding or multiple assistant slots. |
| `invalid_request` | Malformed JSON-RPC input or a line over the input size limit. |
| `tool_unavailable` | The call names a tool this connection does not offer, or a shared playbook write. |
| `signal_response_error` | An otherwise unclassified HTTP failure or unusable Signal response. |

## `beacon init`

```bash
beacon init --signal-url https://signal.example.com --handle @winton
```

Writes the config (mode `dry-run`, no sources), an empty rules file beside it and the state directory, and stores
the Signal key, read from standard input, in the unattended vault. Echo is off while it reads from a terminal, and Ctrl+C
restores it and ends `init` without writing anything. It refuses to overwrite a config without `--force`.
An instance with [paired Signal setup](install.md#connect-signal-offline-on-a-new-installation)
refuses `init` before it asks for the key or creates files, even with `--force` or another config path.
`--keychain-account` is the historical option for the collector's credential slot; it does not use Keychain.

## `beacon key set`

```bash
beacon key set [--force]
```

Replaces the collector's Signal key in the unattended vault, in the same slot `init` used. It reads the new key from standard input,
with echo off when that is a terminal, and does not print it. Before storing, it checks the key with `GET /api/me`.
Signal must accept it, and the key's actor must be the configured person or their agent: the handle in
`person.handle`, the actor the stored key already is, or an agent of that person. If the stored key is refused,
it cannot name its actor, so an agent key is accepted and a different person is not. `--force` stores it anyway. A refusal, a mismatch, or no
answer stores nothing and leaves the previous key. It prints the actor and the scopes, so a rotation or a wider key
can be confirmed, and never the key.

## `beacon run`

Collects, applies rules and projection, and records what it decided.

- With `mode: dry-run`, or with `--dry-run`, or with `--first`, it prints each item's tier, the rule that decided
  it and the body it would send, and writes nothing except `--first`, which records in `first.json` which sources
  completed that summary. A failure can still record status as described below; a later successful dry run does
  not replace that record. A dry run may contact source APIs to collect. It does not contact Signal.
- `--first` is that dry run with a summary by source and type. A source with no cursor reads open state (DEC-23).
  Sending for that source stays off until `beacon accept-first`. A collect that failed is not written to `first.json`.
- With `mode: send`, it appends send items to the outbox, holds and drops the rest locally, takes the lease, and
  sends pending bodies while it holds it. A source whose first run has not been accepted is printed and not
  recorded, and its cursor is not moved. It prints each new decision (tier, key, rule) without its body, the
  lease, each answer from Signal, and how many event bodies are still pending. `--bodies` adds the body of each
  new decision. Decisions from earlier passes are not printed again.

`--summary` shows pass totals and status. The supervised collector uses it for both dry runs and send passes.

With a Google or Slack source, a send pass first reads Signal's restricted prefixes. A source whose prefix is not restricted
has its send items held, and `run` prints `source <name>: N items held, not sent: <prefix> is not restricted in
Signal …` and which prefix to ask Signal's admin to restrict. If Signal reports the prefix restricted but there
is no local confirmation, the items are held and `run` points to **Needs you** (`prefix_unconfirmed`). If the restrictions cannot be read, those items are
printed as not sent and not recorded, the source's cursor stays, and `run` says why (`no_read_scope` when the key
lacks `read`). Pending bodies on such subjects stay pending. The summary counts unread restrictions,
missing restrictions, missing local confirmations, and a missing local Signal binding (`binding_missing`)
separately. A Slack source whose token lacks
`users:read` or `im:read` says so once a pass: its threads keep generic titles until the app has them. When a pass
renamed threads Beacon opened earlier, it prints how many. When Gmail's change history has expired,
`run` says so and what was re-read, and when a read stopped at its limit, it says that too. When a Gmail open-state
scan stops at a rate limit, `run` says the next pass continues from where it stopped. Only a send pass stores that
place. A dry run does not, so the next send reads the window again. See [`sources.md`](sources.md#google).

A sealed item is printed with `sealed at owner` or `sealed at owner+agents`, and `(raised; beacon explain shows why)`
when something raised it; never what. An item held for sealing says so: `body_needs_seal` (its rule would send a
personal body plain) or `sensitive_shared` (it would be sealed on a shared subject, which Signal cannot seal). A rules
error, a DEC-32 personal body without `seal` included, stops `run`.

It exits non-zero when the pass cannot go on: Signal refused the key (401; store another with `beacon key set`) or the lease claim, another process holds
the outbox, the vault is locked or the required credential is unavailable,
or the config, rules or a source cannot be loaded. The message names the
reason and the command that shows details (`beacon rules check`, `beacon outbox`); it never repeats an error's text,
which can name item keys or rule patterns. An unreachable Signal is not an error: bodies stay pending for the next
pass.

Without `--once` or `--first`, that non-zero exit waits first. The wait is one `poll_interval`, then double that, up
to 30 minutes, and the reason is in `pass.json` before the wait, so `beacon status` shows it. After the config
loads, rules, source, and paired activation failures use its state directory and poll interval. Tether's
restart backoff is on top of that wait. SIGTERM during the wait exits 0. SIGINT does not: the failure is still
reported. `--once` and `--first` do not wait.

`--once` makes one pass over every source, one after another, and exits. `--first` does too. Without either, `run`
runs each source on its own loop until interrupted, in dry-run and in send mode (DEC-41): a source makes a pass, waits
its own `interval` ([configuration](configuration.md#sources): Slack 15 seconds, Gmail 30, GitHub and Jira a minute,
Calendar and Drive two), and makes the next. Every source makes its first pass at once when the loop starts. A source
that is slow, rate limited or failing delays no other: its collect runs while other sources' passes decide and send.
Deciding, recording and sending is one source's pass at a time, since every pass shares the outbox, the hold queue,
the cursors and the lease, and each send pass sends every pending body, whichever source decided it. Each source pass
prints its own report, reads the cursors and the first-run acceptance again, reads Signal's restricted prefixes
(twice, as any send pass does), and, in send mode, writes `pass.json`. A pass that fails the run (a refused key, a
refused lease, a state file) stops every loop, after the passes already deciding finish, and the run fails as above.
With no source configured, one loop makes a pass every `poll_interval`: it sends what is pending and keeps the lease.
A dry-run loop still writes nothing. The log goes to standard error.

When the machine wakes from sleep, every source makes a pass at once. Beacon tells a sleep from a long pass by its two
clocks: the wall clock runs on while the machine sleeps and the monotonic clock does not, so when the wall clock has
moved 30 seconds or more further than the monotonic clock between two checks (every 5 seconds), the machine slept for
the difference. The log says `woke` with how long, a send loop records the sleep in `coverage.json`, and a pass's
time (`collected` `ms`) is monotonic, so a pass the sleep interrupted does not look long. A pass right after a wake
that fails (the network may not be up yet) is tried again 10 seconds later, not a whole interval later. A wall clock
set forward by 30 seconds or more also reads as a wake; it only starts the passes early.

A send loop records each source's coverage after its pass, in `coverage.json`, and reports it to Signal while this
instance holds the lease (DEC-42): a heartbeat lease per source, renewed after a pass that collected, and a coverage
snapshot when the source's coverage changes. See [`beacon status`](#beacon-status) and
[events](events.md#coverage). `--once` does neither.

On SIGTERM every loop finishes the pass it is making (the send already in progress is recorded), and the run exits 0
without starting another send or another pass. Tether sends SIGTERM, then escalates if needed. A lease renewal already underway
finishes; no further event send, coverage snapshot or heartbeat starts after it. SIGINT still cancels the in-flight
request. `beacon run` refuses to start as root.

## `beacon status`

```bash
beacon status [--coverage | --review] [--config PATH] [--state-dir DIR]
```

Prints the last pass from `pass.json` (`last_pass`, `outcome`, `lease`, `holder`, and a `withheld:` line per personal
source), without asking the service manager. `pass.json` also records
when a held lease runs out (`lease_until`), why a lease was not taken (`lease_reason`), and why sending stopped part
way through an otherwise clean pass (`send_reason`: `unavailable` or `lease_expired`), all as fixed codes. With the source loops, the last pass is the last
source's pass; a personal source's `withheld:` line stays until that source's next pass. A record keeps at most 16
`withheld:` rows; `withheld: more rows not listed` means some were left out, which never costs the rest of the record.
The record notes which sources had rows left out, and each clears when that source's next pass is recorded. A
failure, or a pass interrupted before it accounts for withheld items, keeps them; omissions past 64 sources clear only after a pass of every
source.
Status and the collector read `pass.json` only as a private regular file owned by you; a
link, FIFO or shared file reads as unreadable.
For a paired collector it adds `Edited rules: not applied (rules_not_applied)` while
[edited rules](rules.md#change-rules-on-a-paired-collector) differ from the applied policy, or
`Edited rules: unreadable`.

`held:` lines count the whole local hold queue after the last send pass: the total, then one line per source and
reason (`held: gmail prefix_unconfirmed 3`). Reasons are `hold` (a hold rule), `body_needs_seal`,
`sensitive_shared`, `prefix_unrestricted`, `prefix_unconfirmed`, `binding_missing` and `unlabelled` (an item held
because its projection failed, or a row from before Beacon labelled rule holds). Held items are not sent
until Phase 5 adds release. `held: unknown` means the last pass record has no count (for example, no send pass
since an upgrade); a pass that fails before counting keeps the previous count. `held: breakdown incomplete`
means the record lists only some source and reason pairs (at most 64, and only names and codes it can carry);
the total still counts every held item. The counts come from `pass.json`,
which the collector writes from its in-memory hold queue; status never reads `held.jsonl` or item content.

With a live approval service, status also prints `Record delivery: not blocked`, or the blocked record's Signal
record type, action type, when delivery stopped and how: refused (by HTTP status class, from Signal or a proxy in
front of it), Beacon stopped it before sending, or unknown. A stop recorded before Beacon kept these shows both as
unknown. For a refusal the next step is to check the Signal origin, proxy and access first, and to update Signal only
if `beacon doctor` reports a missing Signal capability. Each case points
to [Blocked record delivery](assistant-setup.md#blocked-record-delivery) and says to run `beacon act resume-delivery`
only once the cause is understood. It never shows the record's content or Signal's refusal text. `unknown` means an
older service did not report it.

`--coverage` adds each source's coverage from `coverage.json`, which a send loop writes after every source pass:

```
source: gmail
  status: failing
  every: 30s
  last_pass: 2026-11-18T09:00:00Z (4s ago), collect took 412ms
  last_success: 2026-11-18T03:00:00Z (6h0m4s ago)
  last_failure: 2026-11-18T09:00:00Z (4s ago) source_unauthorized
  failing: 720 passes in a row, since 2026-11-18T03:00:30Z (5h59m34s ago)
  flags: none
source: slack
  status: limited
  every: 15s
  ...
  flags: none
  channels: 40 read of 140, 0 never read, 12 waiting, 0 with a gap, oldest read 2026-11-18T08:41:12Z (18m52s ago)
asleep: 2026-11-18T01:12:40Z to 2026-11-18T08:59:31Z (7h46m51s)
```

`status` is `failing` after two failed passes in a row (one is recorded, and may be a network that is not up yet),
`limited` when the last pass's read was cut at its limit (`cut`), Gmail's history had expired (`history_expired`), a
read paused at a rate limit to continue next pass (`paused`), an API answered with its rate limit (`rate_limited`), or
Slack channels wait: past the 40 a pass (`waiting`), below a page limit (`with a gap`), or more than 30 minutes since
their last read; otherwise `ok`. `last_failure` keeps the last failure and its reason code after the source recovers.
`flags` adds a names warning (`names_scope`, `names_failed`). `channels` (Slack) is how many of the channels the source
reads its last pass read, how many it has not read yet, and when the least recently read one was read. `asleep` is the
last sleep the loop saw. Times are UTC. A dry run writes no `coverage.json`, so a dry-run loop has no coverage to show.
`status` also asks the live approval socket for the open window's expiry (`--state-dir DIR` selects a nondefault
approval service). Collector status does not use provider credentials; managed collector config validation
can use the local config-seal key. It contacts neither the user service manager nor Signal. It prints nothing it did not validate:
names, times, counts, flags and fixed reason codes.

## `beacon doctor`

```bash
~/.local/bin/beacon doctor [--json] [--google-actions]
```

Checks the installed user service and the default state directory. It does not start, stop, or repair anything,
open a vault or credentials, or contact Signal or any source. For a Tailscale review origin it runs the same
read-only Serve check as `status --review`. Use [the assistant setup guide](assistant-setup.md#diagnose-and-fix)
for finding codes and fixes.
For a send-mode collector, Doctor lists governing stems in the last local restriction report that still need
passkey confirmation in **Needs you**. Narrower stems can include subject identifiers; check the report before
sharing it. After an [upgrade](install.md#upgrade-notes) there are no local confirmations.
The list is a snapshot, not a live Signal check; it appears in `notices` in `--json` and does not affect the exit
status. An unreadable or corrupt confirmation file instead produces `personal_confirmations_unknown`; an
unreadable or corrupt restriction snapshot produces `personal_restrictions_unknown`. If the local Signal
binding cannot be verified, Doctor reports `binding_missing` instead (exit 2 for these findings).
For a paired collector, `rules_not_applied` means [edited rules](rules.md#change-rules-on-a-paired-collector) differ
from the applied policy (exit 1); `rules_edit_unknown` means the edited files could not be read, for example because
one is not mode 600 (exit 2). Doctor compares them with the unverified managed config, so this is a hint, not a check
of what the collector runs.
For agent runs it checks the configured or locally discovered OpenCode executable with `--version` in a
disposable home. Discovery searches the terminal's `PATH`, which may differ from the service's. Doctor does
not inspect OpenCode configuration or provider sign-in. If `agent-runs.json` is invalid, Doctor reports the
settings problem and checks for OpenCode independently, without using any paths from the rejected settings.

Only if the person explicitly adds `--google-actions` and the provider is configured, Doctor opens the action
read slot, checks the collector client binding locally and makes a fresh token exchange and Gmail profile read
with the action read grant. It does not use the collector grant or open the write slot. It does not establish
that Gmail or Calendar can be written to. Without the flag, Doctor does not make this provider check.

`--json` prints one object, with `schema_version: 1`. Use `findings[].code` rather than parsing the human
output or `findings[].fix`. Each finding has `code`, `who` (`person` or `assistant`), and `fix`.

| Field | Evidence |
| --- | --- |
| `version`, `commit`, `receipt_matches` | The invoked build's version and commit (empty if unavailable). The current installed executable must match the installer’s SHA-256 receipt, which does not store its own version or commit. `receipt_matches` is `null` if no comparison was established for this invocation. |
| `service.loaded`, `service.running`, `service.socket_answers` | User manager status and a separate same-user proposal socket `types` check. Booleans are `null` if not determined. The checks are snapshots; they do not authenticate the running executable. |
| `record_delivery` | From the same live socket, when it answers: `{"blocked": false}`, or `blocked: true` with the Signal record `type`, the `action` type, `stopped_by`, `status_class` and `since` (UTC, `null` if not recorded) of the record ordered delivery stopped at, plus the `record_delivery_blocked` finding (`who: person`). No record content or refusal text. Absent when the socket did not answer or an older service did not report it. |
| `review_origin`, `passkeys_enrolled` | The configured address (empty if unknown) and the journal's active enrollment count (`0`, `1`, or `null`). This does not exercise a passkey or validate the write vault. |
| `signal.status`, `signal.origin`, `signal.handle` | `paired` means the answering service reports it checked a pairing for the configured origin and handle at startup. `prepared` means the matching startup evidence is unavailable (including older services). `legacy_configured` reports `signal_legacy_configured` (exit 1 if no check is inconclusive): the older binding is present, but it cannot confirm assistant pairing. This is not evidence that the legacy setup is broken. Other states are `not_configured` and `unknown`. No key, scope, or live Signal health is checked. |
| `collector.mode`, `collector.coverage` | Doctor reads the managed `config.yaml`, which holds the private list (`seal.owner`), without verifying its seal. From the config it reports only the declared mode (`off`, `dry-run`, `send`, `unknown`) and source names, not the list or its entries. Coverage comes separately from recorded send-mode snapshots: `source`, `status` (`ok`, `limited`, `failing`, `missing`), `last_pass`, `last_success`, and `consecutive_failures`. It does not prove that the collector is active, current, or delivering. An override via `BEACON_CONFIG` is not opened. |
| `google_actions` | `not_configured` is informational; `not_checked` means the provider is configured but the read grant was not probed. With `--google-actions` the read check reports `read_verified` or `read_refused`. `unknown` means the provider setting could not be determined. |
| `mcp_apps` | One `app` and `registration` per supported app. Claude Code and OpenCode are `not_checked` because native app commands can rewrite the config. For Codex and Claude Desktop, `recorded` means metadata matches a `connect` receipt; `changed` means it no longer matches, not that the MCP entry was removed. Neither `not_checked` nor `changed` is a finding. `not_recorded` is not proof of disconnection. For `unknown`, see the finding for the specific receipt, `CODEX_HOME`, or app config path problem. Doctor reads no app config contents, launches no app, and checks no live MCP connection. |

Exit status is **0** for no local findings, **1** for findings, **2** when an indicated check is inconclusive
(takes precedence over 1). Invalid arguments or failure to write the report also exit 2.

## `beacon check-opencode [--during-install]`

Runs the advisory OpenCode preflight shared by both Beacon installers. It searches absolute directories on
the current `PATH`, then `~/.opencode/bin`, `/opt/homebrew/bin`, and `/usr/local/bin`. It vets the path and
checks `--version` in a disposable home. If it cannot verify a safe OpenCode 2.2.6 or newer, it prints a
warning and still succeeds. The installers pass `--during-install` to add that Beacon installation will
continue. The standalone check does not read agent-run settings, install OpenCode, or change the service.

## `beacon logs`

`beacon logs [--service] [--state-dir DIR]` prints the supervised collector's summary by default (up to
8 MiB from `collector.log`). On macOS `--service` instead shows up to the last 8 MiB of `serve.log`.
The installer sets launchd's `Umask` to `077`, so launchd creates `serve.log` at `0600` if absent. Both files
must be regular, single-link, owner-only files (`0600`); Beacon does not follow a log symlink or repair an
existing log's permissions. A missing file is not an error.
On Linux `--service` shows up to 200 recent entries and at most 8 MiB from the current user's installed
`beacon.service` journal, without following it. Omit `--state-dir` for that journal; it is not a custom-instance log.
None of these commands read run output, the outbox, or vaults.

## `beacon lock`

`beacon lock [--state-dir DIR]` tells the running Go approval service to end the approval window and erase its held write
tokens. It needs no passkey. It does not quit the service, cancel individual approvals, or stop work already approved.
If there is no open window, it succeeds without recording another end.

## `beacon compass`

Reads each configured Slack and GitHub source into [Compass](https://github.com/CrossTerra/compass), a record that stays
on this machine. It gives Compass everything the source reads, with full text. Rules decide what reaches Signal, not
what reaches Compass; see [the trust model](trust-model.md#the-local-compass-dec-148) first.

```sh
beacon compass --once
beacon compass
```

- `--once` reads each source once and exits, with a non-zero code if one failed. Without it, each source is read at its
  own [interval](configuration.md) until you stop the command. Nothing starts it for you.
- `--compass PATH` names the program. The default is `compass` on `PATH`.
- It uses the collector's config and read credentials, and works in either `mode`. It writes none of the collector's
  state: `beacon run` keeps its own cursors, and running both reads each service twice against the same rate limits.
- Compass keeps the position each read starts from. The first read is the source's usual first window: 7 days of Slack,
  and open pull requests. It goes in as history. Later, anything that happened more than a day before the last read,
  such as a channel's past when you join it, goes in as history too.
- An edited message is saved as another version if a later read returns it. Beacon rereads only recent messages, so it
  misses most later edits. It notices a deletion only of a message that addressed you, for 7 days.
- Pull request descriptions, attachments and files are not read.
- Each pass prints a line of counts. When a source can't be read, Compass is told so with a fixed code and keeps its
  position. Limits and gaps in a read are reported to Compass too, so its `status` shows them.

## `beacon explain KEY`

Shows, for one item key: its source, subject and type; the rule that matched and its line, or the default; the
tier; for a send or hold item its level (`plain`, `owner+agents` or `owner`), the rule's own level, and what raised it
(the `seal.owner` word, sender or label and where it matched, its meeting's level, or the subject's floor) and whether
it is held as `body_needs_seal` or `sensitive_shared`; the classifier's answer (`not configured` until Phase 6);
whether it is held; and the body. For a key in the outbox the body is the exact stored bytes, with the state and
Signal's event id or refusal. Otherwise it is the body the item would be sent as now. A sealed body is shown with each
sealed part replaced by its size unless `--bodies` is given. What raised an item is read on this machine and shown
only here: `run` prints "raised" and the log a count.

## `beacon outbox`

Lists every outbox entry in order: when it was appended and last updated, its state, kind (`event` or `lease`),
key, Signal event id (or the status and code that refused it) and rule. `--bodies` adds each body; `--json`
prints one JSON object per entry, with the body. Neither prints the decided item stored with an append.

## `beacon outbox retry --rejected`

Runs the current rules on each stored item and sends only what they still send. A field leaves only when both the
stored decision and the current rule list it. If the rules now hold or drop the item, the entry is recorded
`superseded` and not sent. It requires `mode: send` and the lease. It does not send an entry Signal accepted, and
it does not touch a `409`. An entry with no stored item is not sent by this command. A `400` of that kind is
decided again when a later collect yields the key. A personal entry is withheld unless Signal reports the prefix
restricted and it is confirmed locally. The log and the summary count sent, replayed, refused, conflict,
missing, failed, hold, never, withheld, and pending. The summary separates unread restrictions, missing
restrictions, missing local confirmations, and a missing local Signal binding. An unreadable hold queue
produces a warning: it can make Needs you incomplete, but retries do not use held items.
See [`events.md`](events.md#retrying-a-refusal).

```bash
beacon outbox retry --rejected
```

## `beacon cursor reset`

```bash
beacon cursor reset github
```

Removes the committed cursor for each named source, so the next collect reads open state, not history (DEC-23).
It does not send, and it does not clear acceptance. A source with no cursor is already reading open state.

This is the recovery for a `400` recorded before the decided item was stored. Signal never stored those events, so
they do not block a later decision. Then:

```bash
beacon run --once
```

That pass reads open state, not history (DEC-23). For GitHub that is open pull requests the person wrote or was
asked to review, the current review requests, and checks on their own open pull requests. For Gmail it is inbox
threads and starred mail from the last 14 days, for Calendar the next 7 days, for Drive the last 7 days. A `400` with no stored
item is sent once if that collect yields the key, with the current projection. The refused lines stay in the
outbox. Timeline history (a review already submitted, a comment, a push) is not read again. A `409`, and anything
Signal accepted, is not sent again.

## `beacon egress`

Prints every host Beacon may contact under the current config, as `host:port` and why: the Signal host, and each
enabled source's hosts. It also lists the approval provider hosts configured in
`action-providers.json` in the service state directory, and the approval service's Signal host from its Signal binding: the pairing
preparation record on an installation paired from new, or the `signal.origin` binding in `action-providers.json` on
an older installation, including an administrator-made collector that was paired later. A hosted
classifier would be listed here (DEC-7); there is none until Phase 6. Beacon's transport refuses every other host.

## `beacon rules check`

Validates the rules file and reports rules that can never match, personal bodies without `seal` (DEC-32), seals no
personal subject can take, and, as warnings, plaintext personal content in `send` rules (DEC-36). See
[`rules.md`](rules.md#beacon-rules-check).

## `beacon rules show`, `edit` and `apply`

For a paired collector (`--state-dir DIR` for a nondefault installation). See
[Change rules on a paired collector](rules.md#change-rules-on-a-paired-collector).

- `beacon rules show [--private]` prints the applied rules, a summary of each rule and the private list's counts.
  `--private` adds the entries and works only in an interactive terminal. It says when edited rules are not applied.
- `beacon rules edit [--reset]` copies the applied policy to `signal-collector/edit/rules.yaml` and `private.yaml`,
  unless an edit exists, and prints the paths. `--reset` replaces an existing edit.
- `beacon rules apply [--propose-again]` needs an interactive terminal. It checks the edit and lists the changes. A
  change that only sends less applies after `y`. A change that may send more or protect less is never applied here:
  after `y` it is proposed as a `beacon.rules` action that needs your passkey, and the review link is printed.
  Running it again reports the open proposal instead of making another. `--propose-again` makes a new proposal when
  Beacon could not record whether an earlier one was made. Exit 1 means nothing was applied or proposed, or the
  outcome is unknown, as the message says.

## `beacon restrictions`

`beacon restrictions [--config PATH]` lists personal restriction prefixes you confirmed (personal items under them
can be sent) and those waiting for confirmation (held). Confirming lets personal items leave, so it needs your
passkey on the review page (DEC-142). `beacon restrictions remove PREFIX` takes a confirmation away in an
interactive terminal, after you type the exact prefix; matching personal items are held again from the
collector's next check.

## `beacon provider`

`provider schema` prints the action-provider settings schema. `provider show` inspects settings and slot save
receipts without opening a vault. `provider check` validates offline and lists all recoverable problems together;
`--live` adds bounded GitHub read-slot checks. `provider add github` and `provider remove github` edit the private
settings file after confirmation and offer to restart the installed service. `add workflow` and `remove workflow`
edit offline workflow policy only; they do not enable dispatch. See [action setup](action-setup.md) for examples.
`provider add hubspot --portal ID --account EMAIL` and `provider remove hubspot` edit the separate HubSpot
action binding. Neither command takes a key argument or changes the collector.

## `beacon source add`

Stores a source credential in the unattended vault and enables the source in the config. The token is not printed and is
not written to the config. The read-only paired Signal starter refuses all source adds before any prompt or
provider request. If the ordinary config is absent, `source add github` and `source add google` on a paired instance
enroll in the separate managed collector. GitHub uses direct token entry and the standard source name. It matches the
login without regard to case and uses the exact identity from the Signal grant for `by`. Google requires
`--client-file` and defaults `--account` to the grant's single email identity. With no source flag it previews Gmail
metadata and Calendar; `--gmail` alone selects Gmail only. Terminal opt-in (`--email-text`) adds sealed text to the
starter colleague rule; `--no-email-text` skips the prompt and keeps headers only. For an enrolled Gmail account,
use `beacon source add google --email-text --reconsent [--open]` in a terminal to use the stored client, give fresh
consent, and update an unchanged starter rule. Drive is not supported on the paired path. At enrollment Beacon
verifies the relay identity, previews only the new sources, then confirms send mode and checks the required personal
prefixes before saving. Existing starter entries are kept byte for byte; Beacon won't change an edited rules file.
`beacon source review NAME` repeats the open-state dry run and confirmation for a managed source. After acceptance,
a terminal prompts to restart the verified running installed service.
`--manage-service` authorizes that restart without a terminal, but never starts an already stopped service or
skips source confirmation. Common public mail domains cannot be used for the Gmail colleague rule.
`beacon rules check` works without `--config` for the managed collector when no ordinary config exists.

```bash
beacon source add github --repo owner/name [--repo owner/*] [--project KEY] [--host HOST] [--from-gh --yes | --new-read-token]
beacon source add jira --site SITE --project KEY [--project KEY]
beacon source add hubspot --portal ID --account EMAIL
beacon source add google --account EMAIL [--client-file FILE] [--gmail] [--calendar] [--drive] [--bodies] [--open]
beacon source add google [--account EMAIL] --client-file FILE [--gmail] [--email-text | --no-email-text] [--open]  # paired
beacon source add google --email-text --reconsent [--open]  # paired, already enrolled
beacon source add slack [--channel ID|member]... [--name NAME]
```

With `--from-gh`, the keychain package imports the output of `gh auth token`. With `--host`, that is
`gh auth token --hostname <hostname>`, using the hostname portion of the flag. The command asks for confirmation.
Use `--yes` to confirm when input is piped. GitHub verification reads `X-OAuth-Scopes` from the configured API's
`GET /user` (`/api/v3/user` on Enterprise) and refuses broad scopes such as `repo` and `public_repo`.
An import cannot prove the scope of a fine-grained PAT from GitHub's endpoint-permission headers. If GitHub does
not report the grant, create a **new** fine-grained PAT with only read permissions on the required repositories,
and enter it at the hidden prompt with `--new-read-token` to confirm those permissions. This option is for direct
entry only; it is never accepted with `--from-gh` and does not override reported non-read-only scopes. For Jira,
enter the account email and API token. The keychain reader hides terminal token input and also accepts the two lines
from a pipe. The credential slot is `source:<name>` at the source's origin. `--name` overrides the default,
which is the kind.

`google` enables Gmail, Calendar and Drive, or only those named with `--gmail`, `--calendar` and `--drive`, and
authorises read-only access to the person's own OAuth client, for the Google account `--account` names (required;
written to each source as `account`). `--client-file` is the JSON of a *Desktop app* client from the person's
Google Cloud project. The keychain package reads the file and stores its id and secret as `google:<account>:client`.
Without it, the command uses that account's stored client. The command prints the consent URL
(`--open` also opens it in the default browser; `login_hint` is
the account), waits up to five minutes on `127.0.0.1` for the redirect, exchanges the code with PKCE, and stores the
refresh token as `google:<account>:refresh`. The grant asks for the scopes of every Google source of that account
in the config; `--bodies` asks for `gmail.readonly` instead of `gmail.metadata`. It prints the scopes granted, never a token. The token exchange goes
through the egress guard to `oauth2.googleapis.com`; the browser, not Beacon, opens the consent page. See
[`sources.md`](sources.md#google).

`slack` reads the person's user token (`xoxp-…`) with echo off, and refuses any other kind of token. It calls
`auth.test` through the egress guard to `slack.com`, and nothing else. If the token lacks one of the read scopes
(`search:read`, `channels:history`, `groups:history`, `im:history`, `mpim:history`, `channels:read`, `groups:read`,
`mpim:read`, `usergroups:read`, `users:read`, `im:read`), it names them and stores nothing. A token already stored
without `users:read` and `im:read` still collects; see [`sources.md`](sources.md#slack). Setup also refuses
unreported grants and any scope outside that read-only list, including `chat:write`. On success it stores the token
under the verified workspace and user, writes the source and each `--channel` (`--channel member` reads every
channel the person is in), and, when
`person.identities` has no entry for the source, prints the one to add. See [`sources.md`](sources.md#slack).

`hubspot` reads a dedicated read-only service key with echo off. It verifies the Hub ID and exactly one active owner
with the given email, tests the required read routes, and reports missing CRM read scopes by name when HubSpot identifies
them. It writes the source and its `hubspot:owner:<id>` identity to the ordinary collector config and prints the
portal and owner IDs, never the key. It refuses names other than `hubspot` because its event key prefix is fixed.
It does not add rules or enroll a managed collector. See
[`sources.md`](sources.md#hubspot) for the breadth of the grant and the local note-text read.

## `beacon seed FILE`

Imports a seed file into the state directory (DEC-24). A line is `<subject> never|send`. A `#` at the start of a
line is a comment; a subject may itself contain `#`. Blank lines are ignored. A subject may appear once.

A `never` line drops that subject before the rules file, so an item already dismissed stays dismissed. A `send`
line is recorded and does not force a send.

## `beacon accept-first`

```bash
beacon accept-first [source...]
```

Records that the named sources' first runs were accepted. With no names, every source but a fixture. Each named
source must have a completed `beacon run --first` for that source; accepting without that summary is an error. A
collect that failed is not a completed summary. The next send pass may send their open-state items and then commit
a cursor. It does not send by itself. A running collector reads the acceptance before each pass, so
it does not need a restart.

## Approval service

`beacon serve` runs the local approval pages, socket, reaper and configured collector under the user service
manager. `beacon setup --origin localhost|tailscale` sets the origin and prints a registration code. It must run
with the service stopped. `beacon setup --reset-passkeys` destroys the write vault, revokes every browser session
and prints a replacement code. Changing the review origin also revokes every session.
A paired instance can change review origin only after Beacon verifies the pairing is complete. The offline
switch asks for confirmation, destroys the passkeys and write vault, and leaves the Signal keys in place.
Before enrollment, `./scripts/install.sh --reissue-code` from the audited checkout replaces an expired or used
registration code. It briefly restarts a running service; the underlying `beacon setup --reissue-code` refuses
unless it can take the instance lock. Neither the browser nor the socket issues a registration code.
Bare `beacon setup` issues a passkey setup code. `beacon setup --pair [--manage-service]` accepts a v2 Signal
pairing code at a hidden prompt. In a terminal, it asks before stopping a running installer-managed service
with the default state directory. `--manage-service` gives that permission without the service prompt, even
with redirected output; it does not bypass hidden terminal input or the Signal checks. After successful pairing
or a refusal before any files were published, Beacon has up to 30 seconds to bring the service back and confirm
its socket answers. It retries inconclusive status checks and starts the service only after confirming it is
stopped. If it never confirms that the job is stopped or that its socket is ready, it reports that it did not
attempt a restart and prints the manual start command.
An interrupted pairing that published files leaves the service stopped and prints the start command. A stop
timeout does not change pairing files or attempt a restart. Already stopped services are not started.

Use [Service controls](install.md#service-controls) for other offline setup commands or custom jobs and state
directories. Offline setup waits up to 60 seconds for the installed instance's lock if launchd has unloaded
the job or systemd reports it deactivating. If the job is still running and not managed by `--pair`, or its
status is unknown, setup refuses and shows the stop command. On timeout, check for a manually started
`beacon serve`, another setup command at its prompt, or a running migration, then retry. Pairing waits or
refuses before asking for the code. `--check-stopped` checks the lock immediately. In pairing,
confirm an unpinned origin before any request and confirm the verified person before saving. `--signal-origin ORIGIN`
pins the origin and optional `--person @handle|act_ID` pins the person.
On an existing administrator-made collector installation, `--pair` pairs only the approval app and assistant,
leaving collection and its key unchanged. `beacon setup --signal` still verifies the legacy v1 approval-app code.
[`beacon setup verify-signal`](install.md#verify-signal-credentials-for-localhost-beacon) checks both Signal
credentials at a trusted origin for one localhost installation. It does not save or apply anything.
[`beacon setup apply-signal`](install.md#connect-signal-offline-on-a-new-installation) repeats
those checks offline and saves both keys together for v1. Neither flow starts the service or enables collection.
`beacon status` shows the live approve-all window and pending proposals with their review links and passkey
wait marker. `beacon status --review` also checks the configured origin and Tailscale proxy. `beacon logs` prints the collector's
bounded summary log. See [installs, updates and service controls](install.md).

Normally, open the review site and sign in with the enrolled passkey. `beacon open` is the fallback for browsers
without WebAuthn or scripts, or when the passkey is unavailable. It prints a two-minute, one-use sign-in link.
Open it privately; the resulting session cannot approve on its own.
The browser listeners are `127.0.0.1:7317` and `[::1]:7317`, with no fallback port. Service commands have an
optional `--state-dir DIR`; defaults are documented under [Go approvals](go-approvals.md).
Configure [agent runs](go-approvals.md#agent-runs-and-checkouts) with `agent-runs.json` in that state directory.
A checkout can list a `worktrees` root; `path` prepends owner-listed tool directories to the run's PATH.
Set a `worktrees` root only after the Signal instance receiving records supports the `worktree` parameter.
The service's own environment is not inherited. Runs require passkey approval unless covered by an
[approve-all window](go-approvals.md#approval-windows).

## `beacon sign-out --all`

Ends all review-site browser sessions, including across a restart. Use `--state-dir DIR` for a nondefault
installation. It asks the same-user proposal socket to revoke sessions when Beacon is running; when stopped,
it clears the session file under the instance lock. It does not reset passkeys, close approval windows or undo
approved actions. To end just one session or all other sessions, use **Settings → Signed-in browsers**.

## `beacon act`

```bash
beacon act types
beacon act propose < REQUEST.json
beacon act get ID
beacon act wait ID[@VERSION]... [--until changed|ended] [--timeout SECONDS]
beacon act withdraw ID
beacon act resume-delivery
beacon act command-check < COMMAND.json
```

This is the client for the same-user service socket ([approvals](approvals.md)). `propose`
reads one JSON object from standard input,
`{ type, params, reason, agent: { name, session? }, context?: { subject }, approval_required? }`, at most 256 KiB.
Each command prints one line of JSON. A reply with `error` exits 1. `propose` returns `review_url` and, for
`agent.run`, `runner_id`. Pass `--state-dir DIR` before the operation to select a different socket.

For a declined [command permit](opencode-gate.md#answering-a-permit), `get` and `wait` entries also carry the
person's `note`.

`get` prints the proposal's status as the socket reports it to the same caller,
with its ownership checks, including a refusal such as `not_found` or `forbidden` with its `message`
(exit 1): `proposal_id`, `status`, `version`, `approval_window`, and, as they apply,
`review_url`, `waiting_on`, `runner_id`, `runner_event` and the receipt fields. For `agent.run`, `executed` means
launched; `runner_event` (`app.runner.finished` or `app.runner.failed`) means the run ended. A run queued for its
checkout shows `waiting_on: "checkout"` (and `checkout_holder` when you own the holding run). A queued
approval that runs out of time ends as `expired` with a fixed `reason`; a `refused` run
shows its `refusal` code ([refused runs](go-approvals.md#refused-runs)). This changes the
earlier `get` output: the ID is now `proposal_id` (it was `id`), and HubSpot entries no longer repeat `type` and
`portal`.

`wait` follows 1 to 20 distinct proposals. Give each as `ID` or `ID@VERSION`, the last version seen (default 0).
Flags can come before, between or after the IDs.
With `--until changed` (the default), it returns when any listed proposal's version is newer than its own. With `--until ended`, it returns only when at least one listed proposal has ended: its run
recorded a finish or failure, or it reached `declined`, `withdrawn`, `expired`, `failed`, `refused` (a run Beacon
closed before approval), `blocked` (a stopped when-ready merge), `merged_otherwise` or `closed`, or `executed` (or
HubSpot `partial`) for a type without a run.
A run's launch does not end it; `needs_reapproval` and `outcome_unknown` can still change, so they have not
ended. A proposal that has already ended ends the wait at once, so leave it
out to keep waiting for the others. `--timeout` is 1 to 300 seconds (default 300) with `changed`, and up to
86,400 seconds (24 hours) with `ended`. The command repeats the [batched status
request](go-approvals.md#proposal-socket), each at most 40 seconds and none past the deadline. At the deadline
it stops any request in progress and exits 3 with the latest snapshot it read; a reply that arrives after the
deadline does not count. If it read none, each ID is listed as `unavailable`. The older single-ID form
`wait ID --after VERSION` still works.

`wait` prints `{"until", "result", "proposals"}`. `result` is `met`, `timeout` or `refused`. `proposals` lists
every ID, ended ones first and otherwise in the order given. Each entry is what `get` prints for that ID, plus
`ended` (`true` or `false`). An ID this caller can't read (`not_found` or `forbidden`) is listed with
`proposal_id` and its `error`; it never ends the wait. Exit status:

| Exit | Meaning |
| --- | --- |
| 0 | The condition was met. |
| 1 | An error: the service refused the request (for example `busy`, printed with its `message`), the socket was unavailable or dropped the connection, for example during a service restart, or every ID was refused (`result: "refused"`). `wait` does not retry. |
| 2 | Usage error, including an unknown flag or a nonnumeric `--timeout` or `--after`. |
| 3 | The timeout passed first (`result: "timeout"`). Entries show the latest state. |

A client that can run a shell command in the background and resume when it exits can wait for delegated runs
without polling:

```bash
beacon act wait apr_A@4 apr_B@2 --until ended --timeout 86400
```

When it exits 0, report the ended entries and run it again with the remaining IDs and their latest versions.
On exit 3, run it again or check in later. On exit 1, check `beacon act types` or `beacon act get` before
waiting again. A status read never approves, retries or stops anything.

`command-check` reads one parsed command from standard input,
`{ program, subcommand, options: [{ name, value }], arguments, embedded? }`, and prints `{"rule": ID}` when one of
the person's [command rules](opencode-gate.md#command-rules) allows it, or `{"rule": null}`. A match is logged
before it is answered. A rules file or match record the service cannot use answers `unavailable` (exit 1). Any admitted
peer, including a supervised run, gets the same answer. The [OpenCode gate](opencode-gate.md) uses it.

A request reads no credential. Until an action type is configured, `propose`
answers `type_disabled` or `not_configured`. There is no command to approve, list or quit. `resume-delivery` wakes the journal's
ordered sender; it cannot resend an acknowledged record or retry an action.

[`github.pr.create`](go-approvals.md#open-a-github-pull-request) is available only with a PR creation repository
allowlist. Propose `{repo, head, head_sha, base, title, body, draft}` for a branch already pushed to GitHub.
`get` and `wait` include `native`, `pr_number` and, for GitHub.com, `pr_url` once Beacon confirms a matching PR. They do not
confirm Signal delivery. A proposal from this command can be eligible for approve-all
(DEC-78); `approval_required: true` keeps it for its own assertion. It never joins an ordinary batch. Intake
refuses with `busy` while both intake slots are in use, `credential_unavailable` when the vault does not open
within four seconds, and `unavailable` when a GitHub read fails or misses its deadline. Each refusal writes a
local [`review_preflight` line](go-approvals.md#intake-vault-waits) with its code.

`beacon act types` lists `gmail.send` when the Google account is configured. Intake and review use the action read
grant, so Gmail refuses proposals without it (`not_configured`); the sealed write grant is opened only at approval,
so a missing write grant fails the approval, not the proposal. It does not offer Calendar responses. Connect and disconnect grants in
[Settings → Google action grants](go-approvals.md#gmail-and-calendar-grants) at the configured review origin, not
with `beacon connect` (which registers an MCP app) or `beacon source add google` (which configures collection).
Complete Google's consent in a browser on the Mac running Beacon.

For `agent.run`, `params.model` is an exact configured ID, such as `provider/model` or `provider/model#high`.
An unlisted ID returns `{"error":"model_unavailable"}` at `propose`, before a pending request is recorded.
Older requests still pending in the journal can be reviewed by choosing a currently configured model on the review page.
Use optional `params.worktree` to name a linked worktree directly under the root configured for `params.checkout`.
Pass the directory name only, such as `feature-1`, not a path. Omit it to run in the configured checkout.
If the named checkout has no configured root, `propose` returns `worktree_root_unconfigured` without creating a record.

Use optional `params.continue` with an earlier `runner_id` to resume its OpenCode session. The earlier run must
be closed in this Beacon's journal, in the same checkout and worktree, with a stored session ID. Use the
Beacon `run_…` ID, not an OpenCode ID. The new proposal supplies its own model and prompt. See
[agent runs](go-approvals.md#agent-runs-and-checkouts) for refusal codes. Without the owner opt-in,
`propose` returns `continue_disabled`. Enable only after Signal accepts the field.

`beacon act types` lists `agent.review_loop` with its parameter schema when the service runs loops: agent runs, the
GitHub action provider and a paired Signal playbook. Otherwise it does not list it, and `propose` answers a loop with
`unavailable`. A supervised run's loop proposal is `forbidden`, except from the work loop's job (DEC-121). Intake refuses merge mode `include` with
`merge_include_unavailable`: use `{"mode":"off"}`, then merge the approved head with an ordinary when-ready
`github.merge`. Its statement, intake checks, review, engine and gates are described in
[review loops](go-approvals.md#review-loops), with the steps to [start one](go-approvals.md#start-a-loop). For a
loop's proposal ID, `beacon act get` and `wait` add the
[`loop` object](go-approvals.md#following-a-loop): `phase`, `round`, `head`, the last `verdict` and `verdict_head`
(`verdict` is `mismatched` when a review named another head than its pinned one), `gate_reasons` (the latest gate
reasons at the gates), `waiting`, the `outcome` and `stop_reason` once it ended, and `children` (`type`,
`proposal_id`, `status`, `runner_id`). A loop's own `status` is `running` while its grant is live,
`needs_reapproval` after a restart and `ended` once it ended; `wait --until ended` returns when it ends.

In a `propose` request, set the optional top-level boolean `"approval_required": true` when relaying a request
that the proposing program has not judged itself. The request needs individual passkey approval: it cannot join
a selected batch, the window-opening sheet, or standing window dispatch.

`beacon act [--state-dir DIR] window-peer` is a read-only diagnostic. It prints caller/service audit session and
coalition IDs, whether the caller held the connected endpoint, and the rule allowing or excluding this peer.
A matching peer is only one prerequisite; the diagnostic does not open a window or approve anything.

## `beacon connect`

After pairing, install your app and run `beacon connect opencode`, `beacon connect claude` (Claude Code),
`beacon connect claude-desktop` (macOS only), or `beacon connect codex`. OpenCode needs version 2 or later.
Codex can use the CLI or the ChatGPT app's existing Codex configuration. Open a new project session and check
`/mcps` in OpenCode or `/mcp` in Claude Code or Codex. For Claude Desktop, fully quit and reopen the app.

The user-level `signal` entry runs the installed `~/.local/bin/beacon` with one argument, `mcp`. The entry
contains the absolute path, not `~`, and has no key, URL, or environment variables. Invoke `connect` from that
installed Beacon, not a checkout build. Before adding or replacing an entry, Beacon checks that the installed
MCP server initializes with only `HOME`, `PATH` and `LANG`, as it might when launched by a desktop app.
Beacon prints a progress line before checking. Each attempt has a 30-second deadline; a timeout leaves
the config unchanged. On Linux, if that environment reports no pairing and `XDG_STATE_HOME` selects a
non-default state directory, Beacon checks once more with that variable. This second check cannot authorize
a write. If it initializes or returns a reason other than `not_paired`, pair with `XDG_STATE_HOME` unset
or register the server by hand with `beacon mcp --state-dir "$XDG_STATE_HOME/beacon"` (substitute the
absolute directory in the app's configuration). macOS does not use `XDG_STATE_HOME`.

Removal works without pairing or a connection to Signal. Beacon does not follow symlinked config files;
follow the printed instructions to edit the linked file by hand.

On first use, OpenCode and Claude Code create their own config. Beacon creates missing Claude Desktop and
Codex config directories and files with modes `0700` and `0600` respectively (the Codex CLI is required if
its config directory is missing). Claude Desktop uses `mcpServers` in
`~/Library/Application Support/Claude/claude_desktop_config.json`, with `command` and `args` for the local
stdio server, as described in [Anthropic’s configuration guide](https://api.anthropic.com/mcp-registry/docs/claude-desktop).

An identical entry is left alone. Claude Desktop is add-only: Beacon refuses a different `signal` entry.
Review or remove that entry by hand before retrying; `--replace` and `--remove` do not apply. For a different
entry in OpenCode, Claude Code or Codex, review its redacted summary and use
`beacon connect <app> --replace` if you want Beacon to take its place. Removing a plaintext Signal key from
an app does not revoke it or clear the app's backups. Revoke the reported key ID in Signal unless something
still uses it. To remove Beacon's own entry, run `beacon connect --remove <app>`; it will not remove a
different entry. Claude Code project-specific entries can take precedence over the user entry.

Beacon changes only `signal` when it adds a Claude Desktop entry, adds or removes a Codex entry, or removes
an OpenCode entry. It checks the parsed edit, checks for concurrent changes, and atomically replaces the file
without a backup. Beacon refuses malformed Claude Desktop JSON rather than rewriting it.
For Claude Code adds and removals and OpenCode adds, the app may update its bookkeeping or reformat the file.
Beacon checks `signal` and all other MCP entries at that scope (and stored project MCP entries in Claude
Code). A failed check stops without repair. If replacement removes the old entry but the app command cannot
add the new one, review the named file and rerun `beacon connect <app>` to finish.

Codex gets `default_tools_approval_mode = "writes"` on `signal` only. This lets tools Signal marks read-only
run without approval; other tools still require approval. Codex reads this setting in 0.155.1 and later
(verified in the source for 0.155.1, 0.168.0, 0.169.0, and 0.171.0). The first release with it was not
established. On Codex without this support, reads can prompt or be refused in non-interactive runs.

## `beacon vault`

`beacon vault key-file PATH` exports an owner-only key file for KeePassXC; it refuses an existing path.
`beacon vault import-keychain [--config PATH]` is an offline, one-time macOS migration of configured collector
items. It never replaces an existing Go entry, discloses a value or deletes an item. See [cutover](install.md).

## `beacon spike-passkey`

The passkey PRF spike (13.01 part 1). It listens on `127.0.0.1:7317` and `[::1]:7317` only, registers a passkey
with the PRF extension, and asserts with user verification. It prints a SHA-256 of the PRF output, never the
output. It does not read the keychain and does not contact any host. How to run it, including through
`tailscale serve`, is [the spike runbook](passkey-spike.md).

## `beacon version`

Prints the version and commit set at link time (or the VCS revision Go recorded), the Go version and platform, and
the build flags Go recorded (`-trimpath`, `-ldflags`, `-tags`, `CGO_ENABLED`, `-buildmode`).

## The log

JSON lines on standard error. Each line has `time`, `level`, `msg` (the event name) and attributes that are counts,
source names, the mode, outcomes, HTTP statuses, Signal error codes, lease periods, a fixed `reason` code, and on
`rate_limited` the source API's own rate-limit reason code from a fixed list and the `Retry-After` it named. A log
line never holds item content, a rule's match, an item key, a request body, a credential or an error's text.

| Event | When |
| --- | --- |
| `run_started`, `run_finished` | Each pass. |
| `collected`, `collect_failed`, `item_invalid` | Per source. `collected` has `ms`, how long the collect ran, not counting time asleep. `item_invalid` is a count of dropped items and the reason `item_invalid`. A GitHub `collect_failed` with `scope_denied` also has `family`: the refused path as a template of GitHub API words and placeholders (`repositories/{unlisted}/issues/{n}/timeline`, `repos/{owner}/{name}/contents/{x}`, `host`), never the URL, a query, a name or an id. |
| `decided` | Counts per tier. |
| `project_failed` | A count of items a send or hold rule matched that could not be built, with the reason `project_failed`. The cursor still moves. |
| `dry_run` | A dry run ended without sending. |
| `lease_held`, `lease_not_held`, `lease_failed`, `lease_expired` | The lease; `lease_expired` is a pass stopped because the lease ran out. |
| `send_result`, `send_stopped` | Each answer from Signal; a pass that stopped sending. |
| `retry` | `beacon outbox retry --rejected` finished. Counts only: sent, replayed, refused, conflict, missing, failed, hold, never, withheld, pending. |
| `withheld` | A personal source's send items were held (`prefix_unrestricted`, `prefix_unconfirmed`, `binding_missing`) or not recorded (`restrictions_unknown`). A count and the source. |
| `restrictions_unread` | A send pass could not read Signal's restricted prefixes, with the reason. |
| `names_unavailable` | A source collected without display names: `names_scope` (the token lacks the scopes) or `names_failed` (a lookup failed this pass). Its items are complete; they carry no names or titles. The source and the reason. |
| `retitled` | A send pass checked threads Beacon opened for a new title. Counts only: checked, titled, left. |
| `sealed` | Items a pass decided to seal, by level: `owner` and `owner_agents` counts. |
| `raised` | Items the local check, a meeting's level or the subject floor raised: a count. Never why. |
| `seal_held` | Items held instead of sent, with the reason `body_needs_seal` or `sensitive_shared`, and a count. |
| `history_gap` | A source's change history expired; it re-read what it could. The source, and `cut` 1 when the re-read stopped at its limit. |
| `read_cut` | A source's read stopped at its limit (Gmail's first run, a Slack search); older items in its window were not read. The source only. |
| `read_paused` | A Gmail open-state scan stopped at a rate limit and will continue next pass. Not a failure. The source, and `reason` `rate_limited`. |
| `rate_limited` | A source's API answered with its rate limit and that stopped the source, before its `read_paused` or `collect_failed`. The source, the HTTP `status`, the API's `limit_reason` (a reason code from a fixed list, `other`, or empty), `retry_after` in seconds (`-1` when none was named), and `units`, the quota units the source spent in the last minute (Gmail; 0 for the others). See [sources](sources.md#rate-limits). |
| `run_failed` | `beacon run` or `beacon outbox retry` stopped with an error. |
| `run_stopped` | The poll loop exited after SIGTERM. Not a failure. |
| `woke` | The machine woke from sleep: `slept`, in seconds. Every source makes a pass at once. |
| `coverage` | A source's coverage snapshot sent to Signal: the source, its `status` (`ok`, `failing`, `limited`), the outcome (`pending` when Signal did not answer), Signal's status and code. |
| `status_report` | A `beacon.status` snapshot delivery attempt: the outcome (`pending` when Signal did not answer), and the HTTP status and allowlisted code when available. No snapshot contents. |
| `heartbeat_failed` | Signal did not renew a source's heartbeat lease: the source and a reason (`lease_refused` with Signal's status and code, `unauthorized`, `unavailable`, `lease_expired`). Not a failure of the pass. |

Reason codes: `config`, `source_failed`, `unauthorized`, `unavailable`, `lease_refused`, `lease_expired`,
`egress_denied`, `outbox_locked`, `state_files`, `credential_unavailable`, `vault_locked`, `vault_key_missing`,
`vault_unreadable`, `vault_ambiguous`, `canceled`, `internal`, `rate_limited`,
`source_unauthorized`, `scope_denied`, `identity_mismatch`, `item_invalid`, `project_failed`,
`prefix_unrestricted`, `restrictions_unknown`, `no_read_scope`, `names_scope`, `names_failed`, `body_needs_seal`,
`sensitive_shared`. A source that was not collected is also printed by
`run`, with the reason and not the error text.
