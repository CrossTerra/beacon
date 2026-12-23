# Phase 21 — Beacon is a collector only

**Status:** slices 0 and 1 built (DEC-140, DEC-131, DEC-132); slices 2 to 11 proposed. DEC-128 to DEC-147; DEC-141 to DEC-147 amend the
plan for the web page (22 Dec 2026). Coordinated with
[Signal plan 13.10](https://github.com/CrossTerra/signal/blob/main/plans/phase-13/13.10-no-asks.md),
which removes asks, agent questions and the approval app from Signal. Done in slices 1 to 10, then slice 4a (the
web view, before the review pages go) and slice 11 (the filter editor), each one pull request with every gate
passing.

## The problem

Beacon does two jobs today. Its **collector** reads one person's accounts, applies their rules, projection and
sealing, and sends events to Signal. Its **approval service** does everything else: passkeys and browser review
pages, approve-all windows, provider writes (merges, pull requests, Slack posts, Gmail sends, HubSpot drafts),
agent runs, review loops, the work loop, the OpenCode gate and its command permits, answering agents' questions,
reviewing playbook changes, delivering records of all this to Signal, and `beacon mcp`, the server that connects AI
apps to Signal.

The second job is now most of the code. About 120,000 of Beacon's 191,000 lines of Go (tests included; about 53,000
without tests) serve approvals and agents. It is also most of the risk: write credentials, an append-only journal, a
local socket, browser sessions, a reaper for agent processes. And it ties Signal to Beacon: Signal keeps a pairing
role, routes, records and a questions inbox only because Beacon's approval service uses them.

The owner decided (Winton, 20 Dec 2026): **Beacon is entirely separate and only sends events to Signal.** A separate
product runs agents and holds all authority over what they do: approving their side effects, their questions to the
person, and starting them. That product does not integrate with Beacon or Signal. Agents reach Signal only through
Signal's own MCP server, which supplies its own instructions and tools.

## Goal

When this phase is done:

1. Beacon reads the person's accounts, applies their rules, and sends to Signal the events that need no one's
   intervention. Nothing else.
2. The collection rules still decide what is collected, projected, sealed and held. They are Beacon's own filter.
   The person changes them in Beacon's web page. A change that may send more or protect less is applied there with
   a passkey; a change that only sends less can also be applied in a terminal. An agent cannot widen the filter
   through Beacon (DEC-142).
3. Beacon's web page shows what leaves the Mac: what was sent, what is held and why, what was dropped and by which
   rule, source coverage, and why for any item (DEC-141).
4. Beacon calls only Signal's collector and pairing routes, with the collector key or a one-use pairing code.
5. Assistants connect to Signal directly. Beacon has no MCP server, no `beacon connect`, and no assistant role.
6. Beacon's events open and close no asks. Signal can remove asks, questions, the approval app role and app records
   without breaking a Beacon that has been upgraded.

## Why the order matters

Three things make this more than a deletion.

- **Collector code is mixed into approval packages.** `internal/approval` holds the private-file helpers and instance
  lock that collector packages use. `beacon serve` (`internal/approvalserve`) is the service that runs the collector.
  `internal/actionexec` holds Signal pairing and the recovery of the paired collector's rules. The proposal socket
  carries the collector's capability reports and the installer's "is the service up" check. The only way to confirm a
  personal restriction is a passkey page in `internal/review`; without it, personal items are held forever.
- **The collector itself asks.** Rules with `ask: me` send `to`, `priority` and `due_at`; the person's own acts and
  `close_by_others` rules send `closes`; `close_when_resolved` writes resolution events and runs a daily sweep; the
  lease writes a `beacon.lease_moved` event that withdraws old asks. If Signal refuses those fields before Beacon stops
  sending them, the refusal is final (DEC-8): the most important events (review requests, mentions, starter mail and
  calendar asks) are dropped, and `outbox retry --rejected` rebuilds the same `closes` from the outbox.
- **Signal tests the Beacon it pins.** Signal's `beacon.lock` pins a Beacon commit and contract format. Signal's CI
  checks every pinned fixture and runs that Beacon's real end-to-end suite, which pairs three roles, answers a
  question, publishes playbook changes and drains app records. Signal can remove those routes only after it pins a
  Beacon that no longer calls them.

## Decisions

| # | Decision |
| --- | --- |
| DEC-128 | Beacon is a collector only. |
| DEC-129 | Assistants connect to Signal directly. |
| DEC-130 | The service and pairing serve only the collector. |
| DEC-131 | The person edits rules and applies them in a terminal. |
| DEC-132 | Personal restrictions are confirmed in a terminal. |
| DEC-133 | The collector asks no one. |
| DEC-134 | Contract format 4 is the collector boundary only. |
| DEC-135 | Retired approval state is archived by an explicit command. |
| DEC-136 | Beacon changes first, then the owner cuts over, then Signal pins format 4 and removes the rest. |
| DEC-137 | The last build with approvals is tagged; the removals land as they are ready. |
| DEC-138 | Phase 9, local agent sessions as a source, is dropped. |
| DEC-139 | What Beacon drops has no Beacon replacement. |
| DEC-140 | `beacon mcp` reads and records only, until slice 5 removes it. |
| DEC-141 | The web page stays, as the view of what leaves the Mac. |
| DEC-142 | The passkey stays, for sign-in and for anything that widens what leaves the Mac. |
| DEC-143 | The filter editor: drafts, diffs, widening warnings and a preview in the web page. |
| DEC-144 | The web view lands before the review pages go; the filter editor comes last. |
| DEC-145 | Everyone moves to the collector-only build; pilot participants upgrade by hand. |
| DEC-146 | Assistants read the person's standing instructions through `beacon mcp`, as preferences. |
| DEC-147 | `beacon mcp` passes Signal's server instructions through unchanged. |

The full text is in the [plan of plans](README.md#decisions).

## Scope

### Goes

| Area | Code | Docs |
| --- | --- | --- |
| Approvals, approve-all windows, the journal, record delivery to Signal | `internal/approval` (except shared helpers), most of `internal/approvalserve`, `internal/actsocket`, `beacon act`, `beacon lock` | `docs/approvals.md`, most of `docs/go-approvals.md` |
| Browser review of approvals | `internal/spike`, `internal/review` (after slice 4a moves what stays to `internal/web`), the passkey's PRF use and the write vault it unwraps, `beacon spike-passkey` | `docs/passkey-spike.md`, `docs/needs-you-screenshots.md`, `docs/review-screenshots/` |
| Provider writes | Most of `internal/actionexec` (GitHub merge and when-ready merge, `github.pr.create`, `github.review_thread.resolve`, `slack.post`, `gmail.send`, `hubspot.email.draft`, Google action grants, `beacon.rules`), `internal/prgates`, the write vault (`internal/vault/sealed.go`, `action_receipt.go`), action slots in `internal/keychain`, `beacon provider` | `docs/action-setup.md`, `examples/action-providers.json`, `docs/schema/action-providers.schema.json` |
| Agents | Agent runs, the run queue and resume offers, review loops, the work loop, `agent.work`, the login-shell environment, `internal/opencodeserver`, run preparation in `internal/supervisor`, `beacon check-opencode` and the installer's OpenCode check | `docs/work-loop.md`, the run sections of `docs/supervision.md` |
| The OpenCode gate | `integrations/opencode-gate`, `internal/commandgate`, `command.permit`, command rules | `docs/opencode-gate.md` |
| Questions and playbook review | The questions poller and answers, `question-asked` hints, playbook draft review, restores, owner changes and release FYIs, desktop notices (`internal/notice`) | The question and playbook sections of `docs/go-approvals.md` and `docs/protocol.md` |
| MCP | `beacon mcp` (including `start_session`, the session and playbook tools, the act, rules and Gmail tools), `beacon connect`, the assistant vault slot, `doctor` MCP checks | `docs/assistant-setup.md`, the `beacon mcp` and `beacon connect` sections of `docs/commands.md` |
| Old setup paths | `beacon setup apply-signal` and `verify-signal` (v1 two-key setup), `beacon setup --signal`, `beacon migrate-swift` and `internal/cutover` | The v1 and Swift cutover sections of `docs/install.md` |
| Asks in the collector | Rule keys `ask`, `priority`, `close_by_others`, `close_when_resolved`; body fields `to`, `priority`, `due_at`, `closes`; resolution events and the sweep; `close_only` and `close_siblings_before`; `beacon.lease_moved` | `docs/rules.md#close-resolved-asks`, `docs/events.md#resolution-events` |

### Stays

- Sources, rules, projection, sealing, `seal.owner`, the outbox, the hold queue, cursors, the lease, coverage,
  `beacon.status` snapshots, personal restrictions, thread retitles: `internal/runner`, `internal/rules`,
  `internal/project`, `internal/outbox`, `internal/lease`, `internal/coverage`, `internal/signal` and the source
  packages. The source packages contain no write code.
- `beacon serve` as the installed service (`dev.beacon.serve`, `beacon.service`), running the reaper and the
  collector job only. `internal/supervisor` keeps fixed jobs (the collector) and loses agent runs.
- Signal pairing (`beacon setup --pair`), for the collector role only. The unattended vault, for source credentials
  and the collector key.
- `init`, `key set`, `run`, `explain`, `outbox`, `cursor reset`, `egress`, `rules check`, `source add` and
  `source review`, `seed`, `accept-first`, `status`, `logs`, `doctor`, `vault`, `version`.
- The web page (DEC-141) in a new `internal/web` package, signed in with the passkey (DEC-142): `internal/passkey`
  (registration and sign-in, without PRF), `internal/webauthn`, `internal/testfixture/webauthntest`, browser
  sessions (`review-sessions.json`), `beacon open`, `beacon sign-out`, the review origin and its Tailscale Serve route
  (`internal/localstate/tailscale.go`), `beacon setup --origin` and the passkey setup flags, `beacon status --review`.
- `beacon rules apply` and `beacon restrictions` in a terminal, for changes that send less (DEC-142).
- `docs/audit.md`, rewritten as an audit of the collector and its web page.

## Design notes

### Where the shared code goes

The collector uses these from approval packages; each moves before its old home is deleted:

| Today | Used by the collector for | Moves to |
| --- | --- | --- |
| `internal/approval` `files.go`, `ids.go`, `Object`/`ParseObject`, `RecordEgress` | Private files, the instance and offline locks, the Signal origin check | `internal/statefile` (moved in slice 2a; the origin check is `signalpeer.OriginHost`) |
| `internal/approval` `origin.go` | The review origin, which the web page keeps | `internal/revieworigin` (slice 2a) |
| `internal/approval` `signal_peer.go` capability types, `CachedRecordedCapabilities` | Capability gating in `internal/signal`, `internal/coverage`, `cmd/beacon` | `internal/signalpeer` (slice 2a), a leaf package: `internal/signal` imports the credential packages, so the approval code could not import it |
| `internal/approvalserve` `Run`, `preparePairedCollector`, `signal_peer.go` | Starting the reaper and the collector; refreshing capabilities | `cmd/beacon/serve.go` and the collector job (below) |
| `internal/actionexec` `pair_signal.go`, `verify_signal.go` (`CollectorRelay`, `CheckSignalPair`), `RecoverCollector`, Signal settings and egress in `record_settings.go` and `settings.go` | Pairing, collector key checks, rules stage recovery | `internal/pairing` (the exchange and key checks, slice 2b). The Signal settings and `RecoverCollector` carry the record, question and playbook connections too, so they move when slices 6 to 8 remove those, not before. |
| `internal/actionexec` `rules_diff.go`, `rules_policy.go` | Explaining what a rules change sends more or protects less | `internal/rules` |
| `internal/review` sign-in, sessions, `personal.go`, `sent.go` | Restriction confirmation; the Sent to Signal view | `internal/web` (slice 4a, DEC-141); `beacon restrictions remove` in the terminal (DEC-142) |
| `internal/actsocket` `signal-peer-404`, `types` readiness call | The collector reporting an unexpected 404; the installer and pairing checking the service | The collector owns discovery itself; readiness reads the service's own status (slice 2) |

### The collector stands alone (DEC-130)

- **Discovery.** The collector job reads `GET /api/capabilities` with the collector key, at start and hourly with
  the existing backoff, and records `signal-peer.json` itself. The service no longer talks to Signal. A
  `404` on an advertised route is recorded by the collector directly, not through the socket.
- **Verification.** Collector key checks stop requiring `actor.approval_app` to be present (they keep requiring the
  collector's exact scopes and relay identities), and the person confirmation at pairing reads
  `GET /api/actors/{person}` with the collector key, not the approval-app key.
- **Readiness.** `serve` writes a private `service.json` (boot ID, process ID, start time, reaper session) after
  the reaper handoff and removes it on confirmed stop. `beacon status --service` exits 0 only when the instance lock
  is held and `service.json` names that holder. The installer and `setup --pair` use it instead of `act types`.
- **The config seal.** The paired collector's seal (an HMAC under the unattended vault key, DEC-66) binds the
  approval journal's ID in its context. The journal goes, so slice 2 copies that ID once into the private pairing
  record as the installation's ID, under the setup lock, and the seal reads it from there. A new pairing makes a
  random one. If neither the record nor a readable journal header gives the ID, Beacon refuses with
  `installation_id_unknown` and never reseals under a guessed ID. Existing seals stay valid, so no install needs
  repairing.
- **The pairing fingerprint.** `setup --pair` stops hashing the review origin, provider settings, journal history and
  passkey state into its base. The base is the Signal origin, the person pin and the installation ID.

### Rules (DEC-131, DEC-142)

Today the paired collector refuses to run if `rules.yaml` differs from the pinned hash, and only a passkey-approved
`beacon.rules` proposal can change the pin. With approvals gone, the person edits rules directly:

1. The person edits copies: `beacon rules edit` writes `signal-collector/edit/rules.yaml` and, for the private list,
   an owner-only `signal-collector/edit/private.yaml` (the applied list lives only inside the sealed config).
2. The collector always runs the **last applied** policy, the pinned `signal-collector/rules.yaml` and sealed config.
   An edit never stops collection, and never takes effect until it is applied.
3. `beacon rules apply` takes the setup lock, parses and checks the edited files (the same checks as today: rule
   grammar, sources, Gmail body rules need a nonempty private list), and prints what changed: rules that start
   sending, fields and state added, seals lowered, exceptions made plain, private entries added or removed. These
   are the same warnings `beacon.rules` review shows today.
4. It needs an interactive terminal. A change that only narrows asks `Apply? [y/N]`. A change that may send more or
   protect less is not applied from the terminal: it prints the change and the web page's link, where the person
   applies it with the passkey (DEC-142). Until slice 4a adds that page, it proposes the change as a `beacon.rules`
   action for passkey review instead, as a rules change is approved today, and the approved proposal publishes to
   the applied copy. There is no flag to skip either.
5. It publishes with the existing stage, commit, rename, and the supervised collector reloads on its next pass
   (exit code 3), as an approved change does today.
6. `beacon status` and `beacon doctor` report `rules_not_applied` while the edited files differ from the applied ones.
   `beacon rules show` prints the applied rules; `--private` also prints the private list, in the terminal only.

The seal and pin stay. They catch accidental edits, copies from another pairing, and a collector config edited
outside Beacon's commands. They were never a defence against a same-user process: the key is in a `0600` file that
process can read (trust model, paired config). The passkey's **presence check** stays for widening (DEC-142, Winton,
22 Dec 2026, replacing the terminal-only check decided on 20 Dec). A steered agent with a shell can edit the files
and narrow the filter, since `beacon rules apply` runs in a pseudo-terminal, but a change that may send more or
protect less waits for the person's passkey in the browser. The same holds for restriction confirmations. A
same-user process that reads the vault key can still forge a sealed config; the trust model says so.

### Personal restrictions (DEC-132)

`beacon restrictions` lists reported personal stems and their confirmation state, using the same rule as today's
Needs you card: a prefix is offered only if it was the longest matching restriction for a locally known personal
send candidate and named the person right after the stem. A confirmation lets personal items leave, so it widens:
the person confirms on the web page with the passkey, as on the review page today (DEC-142; slice 4a moves the
page). `beacon restrictions remove PREFIX` only narrows, so it stays in the terminal; it needs an interactive
terminal and the person typing the exact prefix. Both write `personal-confirmations.json` as the review page does
now, bound to the Signal origin and paired person. Existing confirmations carry over unchanged. A confirmation is
still consent, not proof of who can read the data.

### The web page (DEC-141 to DEC-143)

- **Where it runs.** `beacon serve` keeps the loopback listeners (`127.0.0.1:7317` and `[::1]:7317`), the review
  origin and the optional Tailscale Serve route. The page moves into a new `internal/web` package: slice 4a moves
  sign-in, browser sessions, sign-out, the Sent to Signal view and the restriction page there from `internal/review`,
  and slice 8 deletes the rest of `internal/review`.
- **Sign-in.** The passkey, as today. `beacon open` stays as the fallback link for browsers without WebAuthn. A
  session it opens can view the page but cannot see the private list or apply a widening change. After slice 8 the
  local socket keeps only the operations the page needs, `open` and `sign-out`.
- **What it shows.** What leaves the Mac, first: what was sent (the outbox history, with the stored body, state and
  Signal's event ID or refusal); what is held and why (the hold queue, grouped by reason, each item in full); what
  was dropped and by which rule (`dropped.jsonl`, key and time only, since it holds no content); each source's
  coverage; and, for any item, what `beacon explain` prints. The page reads only local state and calls no Signal
  route. Releasing a held item stays Phase 5.
- **Applying a change (DEC-142).** An apply is identified by a SHA-256 over the applied rules and private list, the
  edited files, the Signal origin and the person. The page shows the change for one apply ID. A widening apply needs a
  passkey assertion, with user verification, whose challenge commits to that ID. Under the setup lock the service
  reads the edited files again and applies only if they still give the same ID, then publishes with slice 1's stage,
  commit and rename, writing the apply ID into the stage record. Asking again with the same ID, including after a
  crash, finishes or reports that one publish; it never publishes twice. A change that only narrows needs a signed-in
  session and the same check, without an assertion. A restriction confirmation binds the prefix, origin and person
  the same way.
- **The editor (DEC-143).** The drafts are the edited files of slice 1. Saving writes one by atomic rename only if it
  still matches the version the page loaded, so a terminal edit is never overwritten unseen. The page shows
  `rules check` errors, the diff against the applied policy, and a warning for each change that may send more or
  protect less (the `rules_diff` and `rules_policy` checks). **Preview** runs the applied and draft policies over the
  held items and one bounded dry-run read of each source, without advancing cursors or writing collector state, and
  lists the items whose tier, level or fields would change.
- **What an agent can do.** Nothing that widens. No socket operation, MCP tool, command or flag applies a widening
  change or confirms a restriction, and a `beacon open` session cannot. Only an assertion from the enrolled passkey,
  made in the browser for the exact change shown, can.

### The collector asks no one (DEC-133)

- The projection stops writing `to`, `priority`, `due_at` and `closes`. The outbox stops computing open asks.
  Resolution events, the resolution sweep and its budget file, `close_only`, `close_siblings_before` and
  `beacon.lease_moved` (the only collector event with `outcome`) go.
- Nothing replaces `ask: me` (Winton, 20 Dec 2026). The collector sends no field saying an item is for the person,
  and Signal adds no attention section for it.
- The lease's keyed claim events stay. Signal keeps claims without asks: a `claim:` key that one holder records on a
  thread, with `metadata.run`, no `to`, no closing and no release (Signal DEC-172, 13.10-D18). Beacon's claims already
  have that shape: since DEC-39 a claim asks no one and closes nothing, and Signal requires only `metadata.run` on a
  `claim:` key. The fallback is unchanged, used as today when a compatible server does not advertise
  `collector.leases` or answers its route with `404`. Only the `beacon.lease_moved` clean-up of claims an older
  version wrote as self-asks goes; the one-time `thread.archived` of their thread stays, no longer waiting for it.
- The rule keys `ask`, `priority`, `close_by_others` and `close_when_resolved` are **accepted and ignored** for now,
  with a `rules check` warning (`ask_keys_ignored`). Paired rules files are pinned and contain `ask: me`; refusing
  the keys would stop every paired collector until the person edits and applies, and ignoring them can only send
  less. A later change can refuse them. The starter rules drop them; the old starter bytes stay recognised for
  the unchanged-starter check (DEC-63).
- `outbox retry --rejected` never adds the removed fields to a rebuilt body. A pending entry's stored bytes are sent
  as stored (DEC-8); entries stored before the upgrade can still carry `to` or `closes`. See the cross-repo order.
- Due dates and priorities a source reports can still leave as ordinary fields or state when a rule lists them.

### The service after the change

`beacon serve` takes the instance lock, starts the reaper, sweeps the previous session, supervises one fixed job,
the collector (paired, or the configured legacy collector), and serves the web page (DEC-141). It binds only the web
page's loopback listeners and a socket with `open` and `sign-out`. `beacon logs --service` reads its log. The
installer keeps `--origin`, Tailscale Serve, passkey registration and `--reissue-code` (a new passkey setup code
when the first one expired or was used and no passkey is enrolled), and checks readiness with
`beacon status --service`.

### Journal entries of removed types (slices 4 to 7)

Until slice 8 the journal still exists, and a live journal holds frames for the types each slice removes. Replay
must not refuse them, and must not act on them. A removed type's proposal that has not ended is ended locally with
the fixed outcome `retired` when the service starts; it is never dispatched, retried, read back or delivered. A
provider write whose outcome was unknown stays unknown: Beacon says so in `beacon status` and keeps the record in the
journal, and the person checks the provider. This is why the cutover drains approval records on the checkpoint
build, before installing a build that no longer calls `/api/app-records`.

### Retired state (DEC-135)

From slice 8, approval files are no longer read: the journal, the write vault files, `action-providers.json`, `agent-runs.json`, `command-rules.json`, `work-loop/`, the gate's files, and
the approval-app, assistant and action entries in `unattended.kdbx`. `beacon doctor` reports them as
`retired_state`. `beacon setup --retire-approvals`, run by the person with the service stopped, under the instance
lock:

- moves non-secret history (the journal, run outputs, transcripts, settings files) into a private `retired/`
  directory, kept;
- deletes secrets: the write vault files and, in one vault generation, the approval-app, assistant and action
  entries;
- prints the Signal steps that remain: revoke the approval-app and assistant keys.

Browser sessions, the passkey enrollment and the review origin are not retired; the web page uses them (DEC-141).

It deletes nothing it does not recognise and is safe to run again. Records the journal never delivered stay in the
archived journal and are not sent.

## Slices

Each slice is one pull request. It removes the code, docs and tests of what it removes, changes the docs of what
it changes (docs describe the code as it is), and leaves `scripts/gates.sh` passing. Contract fixture files do not
change until slice 10: a test that only checked removed code goes with it, and `internal/contracttest` keeps checking
the manifest.

### Slice 0 — `beacon mcp` reads and records only (DEC-140)

Built. Slice 5 waits on Signal, and assistants should stop being taught Beacon's approval and agent tools now.
`beacon mcp` keeps forwarding to Signal and verifying the assistant, and drops everything it added: `start_session`,
the **Start Signal** prompt and instruction, the session and playbook cache, the routine, action, pull request
status, Gmail, playbook and rules tools, Beacon's appended instructions, and the `question-asked` hint. It hides and
refuses Signal's question, playbook, instruction history and runner tools. It replaced Signal's server instructions
with a record-only text of its own until Signal's became record-only; since DEC-147 it passes Signal's through
unchanged. It offers `get_instructions` for the person's own standing
instructions only, without shared scopes (DEC-146). `beacon connect` no longer prints a **Start Signal** line. The
review service, its socket operations and `beacon act` are unchanged; the slices below remove them. The work loop
can no longer propose through MCP, and slice 4 removes it. Contract fixtures do not change: the session read
entries in `signal-calls.json` and `playbook-slot-bytes.json` stay until slice 10 and are no longer checked by
Beacon code.

Tests: initialize carries Signal's instructions unchanged online (DEC-147), and Beacon's fallback only without them; catalogs drop the hidden tools
on first and continuation pages and in batches; a hidden call, or a batch containing one, is refused without a Signal
request; Signal's prompts pass through unchanged; hostile instructions and tool names from Signal reach neither the
app nor the socket. `TestE2E`'s last case checks the same against the disposable Signal, online, then offline after
the stop marker, so Signal's harness, which requires the marker and an offline phase, keeps passing when it moves its
pin.

### Slice 1 — Terminal rules and restrictions (DEC-131, DEC-132)

Built. The replacements land first, while approvals still work, so the owner can switch before anything is removed.
`rules_diff` moved to `internal/rules` as `rules.Describe` and `rules.Summarize`; the `rules_policy` handler methods
stay with the socket's `rules-show` and `rules-propose` until slice 7. Two choices made while building it: removing
or reordering a rule, and a rule newly asking you (which sends the item's due date and priority), count as possibly
sending more, so the terminal applies neither; and a test fails when a rules or private-list field is added until
`rules.Describe` classifies it. A widening proposal is recorded in `signal-collector/edit/proposal.json` before it
is made, so running apply again finds it, and a stop before its reply is recorded is reported as unknown.

- `beacon rules apply` (narrowing in the terminal; widening proposed as `beacon.rules` for passkey review until slice
  4a), `beacon rules show`, the applied copy, the editable private list, `rules_not_applied`.
- `beacon restrictions` and `remove`. Confirmation stays on the review page.
- Move `rules_diff` and `rules_policy` into `internal/rules`.
- Docs: `docs/rules.md` (a new "Change rules on a paired collector"), `docs/commands.md`, `docs/install.md`
  ("Start collecting after pairing"), `docs/trust-model.md` (property 9, the paired config, local rules changes).

Tests: an edit leaves the collector on the applied policy, including across a restart; apply refuses without a
terminal, on a parse or source error, and on an empty private list with Gmail body rules; narrowing needs `y`;
widening is never applied from the terminal and makes one `beacon.rules` proposal, which publishes to the applied copy
when approved; a crash between stage and commit and between commit and rename recovers exactly as
today; a hand edit to the applied copy is still refused. Restrictions: only offered prefixes are listed; the
typed prefix must match to remove; there is no terminal confirmation; existing confirmations load unchanged.

Exit gate: in a fixture paired collector, narrow a rule and the private list with `rules apply` and see the collector
reload and send under the new rule; widen one and see it wait for passkey review, then apply when approved.

### Slice 2 — The collector stands alone (DEC-130, first part)

Built as four pull requests, so each stays small enough to review: 2a moves the shared helpers out of
`internal/approval`; 2b moves the pairing exchange and key checks to `internal/pairing` and changes verification;
2c the installation ID and the fingerprint; 2d moves discovery into the collector and adds `service.json` and
readiness. Slice 2a is built: a test fails when a collector package imports approval code, with exceptions that
name the slice that ends each one. Slice 2b is built: the collector's and assistant's checks accept an actor reply
without `approval_app` (the approval app must still say `true`), and the collector's key reads the person, except
when a pairing keeps an existing collector and so has only the new approval-app key.

- Move the shared helpers out of `internal/approval` and `internal/actionexec` (table above).
- Collector-owned discovery with the collector key; the `signal-peer-404` socket call goes.
- Collector verification without `actor.approval_app`; person confirmation with the collector key.
- The installation ID and the new pairing fingerprint.
- `service.json` and `beacon status --service`; the installer and `setup --pair` use them.

Tests: discovery and its backoff in the collector; an advertised-route 404 recorded without the service; key checks
pass with and without `approval_app` in the actor reply; the ID migration, including a crash before and after the
record is written and the `installation_id_unknown` refusal; existing seals verify unchanged; readiness is false
before the reaper handoff, true after, false after confirmed stop; installer fixtures.

Exit gate: with approvals still built, a fixture service runs the collector with the approval-app key removed from
the fixture vault, and pairing verifies against a fake Signal whose actor replies have no `approval_app` field.

### Slice 3 — The collector asks no one (DEC-133)

As in the design notes. The lease's keyed claim-event fallback stays, without `beacon.lease_moved`.

For the owner's cutover, this slice also adds two counts to `beacon status`, read from the service over the socket
as today:

- **Approval work in flight.** Nothing today shows, in one place, whether anything can still make an approval record:
  `beacon status` lists only proposals waiting on the passkey, and runs, loops, waiting merges and the work loop are
  each on their own page. A new line, `Approval work in flight: N (M with an unknown outcome)`, counts every proposal
  that has not ended, by the rule `beacon act wait --until ended` already uses (`actProposalEnded` in
  `cmd/beacon/act.go`: pending, needs reapproval, approved, started, waiting and queued proposals, running runs,
  active review loops, and outcomes still unknown), plus the work loop while it runs.
- **Records waiting.** Today it prints only `Record delivery: not blocked` or `Record delivery: blocked at …`, from
  the journal's blocked head, and nothing prints the journal's count of records waiting (`DeliveryStatus().Waiting`),
  so "not blocked" does not show that nothing is waiting. The line becomes `Record delivery: not blocked; N records
  waiting`, or the blocked text followed by the same count.

Tests: no body carries `to`, `priority`, `due_at` or `closes`, from rules with the old keys, own acts, Slack DMs and
`outbox retry --rejected`; old keys parse with a warning; the old starter bytes are still recognised; no resolution
event or sweep runs; the lease writes no `beacon.lease_moved`; a fallback claim still carries its `claim:` key and
`metadata.run`, and no `to`, `closes` or `outcome`; `beacon status` reports the waiting count for an empty queue,
for records waiting behind a Signal outage, and with a blocked head; the in-flight count includes each kind of
unended proposal and the running work loop, excludes every ended state, and counts unknown outcomes separately.

Exit gate: the end-to-end collector mode against a fixture Signal sends no ask fields, checked by the call
inventory's request checker.

**Checkpoint (DEC-137).** The commit after slice 3 is the last build with approvals and agents. It is tagged for one
purpose: the owner keeps using approvals and agent runs on it while Station takes over his daily use. Its lifetime ends
at the owner's cutover to the slice 10 build ([Cutover for the owner](#cutover-for-the-owner)), and that cutover comes
before Signal plan 13.10 slice 3 is deployed (step 7 of the [order](#order-across-beacon-and-signal-dec-136)). From
Signal's slice 3 on, Signal advertises only contract format 4's names, and the checkpoint build stops delivering
approval records locally, though the route still exists: `SignalRecords.PostRecord` in `internal/approval/delivery.go`
checks Signal's advertised capabilities before it sends each approval record and reports the record unavailable when
`app_records` (or the record type's own capability) is missing. From Signal's slice 4 on, a checkpoint install would
also call routes Signal has removed. So none may still be running when slice 3 deploys.
Slices 4 to 10 land on main as each is ready.

### Slice 4 — Remove agents and the OpenCode gate

Agent runs, the run queue, resume offers, review loops, the work loop, `agent.work`, the login shell, the gate,
command permits and command rules, `internal/opencodeserver`, `internal/commandgate`, `integrations/opencode-gate`,
run preparation in `internal/supervisor`, `beacon check-opencode` and the installer's OpenCode check, and the
gate's Node.js tests in `scripts/gates.sh`. Docs: `docs/work-loop.md`, `docs/opencode-gate.md`,
`docs/supervision.md`, `docs/go-approvals.md` (agent runs, review loops), `docs/configuration.md`, `docs/install.md`.
Phases 17 to 19 are marked superseded, and phase 20 as never built.

Tests: supervisor fixtures still cover the collector job, its restart policy, drain and sweep; a service whose
journal holds run, loop, work loop and permit frames replays and starts without them and starts no process for them;
a service with an old `agent-runs.json` or `command-rules.json` starts and ignores it.

Exit gate: a fixture service with the old agent settings in place supervises only the collector, and `act types`
lists no agent or permit type.

### Slice 4a — The web page shows what leaves the Mac (DEC-141, DEC-142, DEC-144)

Lands after slice 4, while slice 5 waits on Signal, and before slices 7 and 8 remove `beacon.rules` and the review
pages.

- `internal/web` with sign-in, sessions, sign-out and `beacon open`, moved from `internal/review`; the page's home is
  the outgoing view. The approval pages stay linked from it until their slices remove them.
- The Sent view moves; new Held, Dropped, Coverage and Explain views.
- The restriction page moves, with its passkey confirmation.
- Applying edited rules and the private list on the page, with the passkey for a widening change (DEC-142).
  `beacon rules apply` stops proposing `beacon.rules` and prints the page's link instead.
- Docs: a new `docs/web.md`, `docs/rules.md`, `docs/commands.md`, `docs/trust-model.md`.

Tests: every view reads only local state, and the request checker sees no Signal request from the page; dropped rows
carry no content; a `beacon open` session cannot see the private list or apply a widening change; a widening apply
without an assertion, with an assertion for another apply ID, or after an edited file changed, applies nothing; a
narrowing apply works from a signed-in session; a crash between stage, commit and rename recovers once, and asking
again with the same apply ID returns the same outcome; a confirmation is bound to the prefix, origin and person; no
socket operation or command widens the filter.

Exit gate: in a fixture paired collector, widen a rule by editing the file and applying it in a scripted browser with
the virtual authenticator, see the collector send under it and the item in the Sent view; narrow it again from the
terminal.

### Slice 5 — Remove `beacon mcp` and `beacon connect` (DEC-129)

Needs Signal plan 13.10 slice 1 (connect without Beacon) deployed and the owner's AI apps reconnected to Signal
directly.
Removes `beacon mcp` and all its tools, `beacon connect`, the session playbook cache, the assistant vault slot's
readers, the `doctor` MCP checks (moving `installedConnectBinary` where `doctor` still needs it). Docs:
`docs/assistant-setup.md`, `docs/commands.md`, `docs/install.md` ("Use Signal in your AI app"), `docs/trust-model.md`
(connecting an AI app). Phase 16 is marked superseded.

Tests: `doctor` on an install whose apps still name `beacon mcp` reports a fixed finding telling the person to
reconnect to Signal directly, and opens no credential; the binary has no `mcp` or `connect` command.

Exit gate: the call inventory's request checker sees no `POST /mcp` in any test.

### Slice 6 — Remove questions and playbook review

The questions poller and answers, `question-asked`, playbook drafts, batches, restores, owners, declines and release
FYIs, desktop notices (`internal/notice`). Beacon stops calling `/api/questions`, `/api/queue`, `/api/playbook`,
`/api/log`, `/api/instructions/history`, `/api/routine` and `/api/playbook/fyi`.

Tests: a journal with answer, FYI and playbook claim markers replays; the service starts no poller.

Exit gate: the request checker sees only collector, pairing and app-record calls.

### Slice 7 — Remove provider writes

`github.merge` (including `when_ready`), `github.pr.create`, `github.review_thread.resolve`, `slack.post`,
`gmail.send`, `hubspot.email.draft`, `beacon.rules` (replaced by the page's apply in slice 4a), Google action grants, `beacon provider`, `internal/prgates`, the
action read tokens and write slots. Docs: `docs/action-setup.md`, the provider sections of `docs/go-approvals.md`,
`docs/trust-model.md`. Phase 15 is marked superseded.

Tests: a journal with pending, approved, waiting (when-ready) and uncertain provider actions replays, and none of
them is dispatched, retried or read back; `beacon egress` lists no provider write hosts.

Exit gate: with every provider setting and write slot present in a fixture state directory, the service makes no
provider request and the vault is never opened for a write credential.

### Slice 8 — Remove approvals and review pages; pairing for the collector only

The rest of the approval service: the journal and record delivery (`POST /api/app-records`), windows, the socket's
other operations, `beacon act`, `lock`, `spike-passkey`, `migrate-swift`, `setup apply-signal`,
`setup verify-signal`, `setup --signal`, `egress --state-dir`, `internal/approval` (what is left),
`internal/approvalserve`, `internal/actsocket` (what `open` and `sign-out` do not use), `internal/review`,
`internal/spike`, `internal/cutover`, `internal/notice`, the write vault and the passkey's PRF. Passkey enrollment
moves off the journal into its own private record, with the reset path unchanged, and no longer needs PRF.
`beacon setup --check-stopped` stays. `beacon serve` becomes the collector service above, with the web page.
`setup --pair` requests `{"roles":["collector"]}` and stores only the collector key. Docs:
`docs/approvals.md` and `docs/go-approvals.md` are deleted, with their collector sections (paired collector rules,
the unattended vault) moved to `docs/rules.md` and `docs/configuration.md`; `docs/install.md`, `docs/supervision.md`,
`docs/architecture.md`, `docs/trust-model.md`, `docs/protocol.md`, `plans/signal-pairing.md`.

Tests: the service starts on a state directory with every retired file present and reads none of them; an enrolled
passkey and live browser sessions carry over; a new enrollment without PRF succeeds; `--reissue-code` still issues
a passkey setup code on an install with none enrolled and refuses an enrolled one; pairing fixtures request and
store one role; an upgrade from a three-role pairing keeps the collector key and seal; the egress list has no
provider-write hosts.

Exit gate: `scripts/install.sh --dry-run` builds and installs into a temporary prefix; a fixture install paired with
three roles upgrades, keeps collecting, binds only the web page's listeners, and its owner signs in with the same
passkey.

### Slice 9 — Retire approval state (DEC-135)

`beacon setup --retire-approvals` and the `retired_state` doctor finding, as in the design notes.

Tests: each recognised file is archived or deleted; an unrecognised file is left; secrets are gone from the vault
in one generation and the collector entries are unchanged; a crash part way and a second run finish the job; it
refuses while the service holds the lock.

Exit gate: on a fixture state directory copied from a slice 3 install with runs, windows, write slots and both extra
role keys, retirement leaves a collector that still verifies its seal and sends, a web page the owner signs in to
with the same passkey, and `doctor` reports no `retired_state`.

### Slice 10 — Contract format 4 and the final docs (DEC-134)

- `contracts/manifest.json` and `buildinfo.ContractFormat` go to 4.
- `capabilities.json` keeps `collector.events`, `collector.key_check`, `collector.leases`, `collector.relay_grant`,
  `collector.restrictions`, `collector.retitle`, `collector.sealed_events`, `collector.status_snapshot`,
  `identity.roles` and `pairing.v2`. `collector.events` and `identity.roles` lose the text and features about ask
  closures and the approval app. Every `app_records`, `records.*`, `questions.*`, `playbook.*`, `assistant.mcp`,
  `session.personal_reads`, `system.status`, `attention.*` and `story.get` name goes.
- `signal-calls.json` keeps the collector, collector-candidate and pairing-code bearers and their routes (table
  below), with the ask fields removed from the collector event's `send`.
- Every other fixture file goes: `canonical.json`, `claim-envelope.json`, `hashes.json`, `window-hashes.json`,
  `answer-hashes.json`, `decision-hashes.json`, `fyi-restore-binding.json`, `journal.json`, `records.schema.json`,
  `merge-when-ready-records.json`, `review-loop-*.json`, `playbook-*.json`.
- `TestE2E` has one mode, the collector, including collector-only pairing. Its file keys for questions, drafts,
  restores, FYIs and owners go; an unknown key still fails the test, so Signal's harness drops them when it moves its
  pin (Signal plan 13.10 slice 3).
- Rewrite `AGENTS.md`, `README.md`, `docs/audit.md`, `docs/development.md` and `contracts/README.md` as below.

Exit gate: `scripts/contract-order.sh` passes against main with the format increase, and the request checker
allows only the routes in the next section.

### Slice 11 — The filter editor (DEC-143)

- Pages that edit the rules and the private list as drafts, with the version check on save, `rules check` errors, the
  diff, the widening warnings and the preview. Applying uses slice 4a's apply.
- Only a passkey session sees or edits the private list. It never appears in logs, counts, the socket or MCP.
- Docs: `docs/web.md`, `docs/rules.md`, `docs/trust-model.md`.

Tests: a save against a stale version is refused and keeps the other edit; a check error blocks apply and keeps the
draft; each kind of widening change is warned; preview writes no cursor, outbox, queue or coverage file and sends
nothing; a `beacon open` session sees no private list entry; an apply applies exactly the draft the page showed.

Exit gate: in a fixture paired collector, edit a rule and the private list in a scripted browser, see the preview list
the items that change, apply with the virtual authenticator, and see the collector reload and send under the draft.

## Tests

Each slice lists its own tests. Across the phase:

- Every slice runs under `-race` with the synctest deadline tests, as `scripts/gates.sh` does today.
- The loopback end-to-end tests attach the call inventory's request checker, so a removed route that is still called
  fails a test, not a live install.
- Upgrade fixtures: a state directory as a slice 3 install leaves it (paired with three roles, a journal with runs,
  windows, merges waiting and uncertain writes, write slots, review sessions, passkeys, agent and command settings)
  is carried through each later slice. At every step the collector keeps its seal, its cursors and its outbox, and
  sends; nothing from the removed features starts, retries or reaches the network.
- Crash points: the installation ID copy (slice 2), `rules apply` between stage, commit and rename (slice 1), the
  page's apply at the same points (slice 4a), and retirement between the archive and the vault write (slice 9) each
  have a test that stops the process there and checks that the next run finishes exactly once.
- Widening: in every slice from 4a on, a test tries each path an agent has (the socket, `beacon mcp` until slice 5,
  `beacon rules apply` in a pseudo-terminal, a `beacon open` session) and checks that none widens the filter.

## Exit gate

After slice 11, `scripts/gates.sh` passes on macOS and Linux, and in a fixture environment: the installer's dry run
installs; `setup --pair` pairs only the collector against a fake Signal; `rules apply` narrows, and the web page's
editor, apply and restriction confirmation, with the virtual authenticator, change what the collector sends; the web
page shows each sent, held and dropped item; the collector end-to-end mode passes against a disposable
Signal with the request checker allowing only the collector and pairing routes; and the upgrade fixture, retired,
still collects and sends.

## Signal routes Beacon uses

| Route | Bearer today | After this phase |
| --- | --- | --- |
| `GET /api/capabilities` | pairing code; approval app (collector only without one) | Stays. The pairing code before the exchange; the collector key from slice 2 on (the approval-app key only before slice 2) |
| `POST /api/beacon/pair` | pairing code | Stays, requesting only `collector` (slice 8) |
| `GET /api/me`, `GET /api/actors/{id}`, `GET /api/api-keys?limit=100` | collector; approval app and assistant for their own roles; approval app for the person | Stays, with the collector key only from slice 2 on: pairing verification of the collector role, the person read and the relay grant check. The approval-app key reads the person only before slice 2; the approval-app and assistant role checks go with their roles (slice 8) |
| `POST /api/events` (collector events, `beacon.status`, fallback lease claims) | collector | Stays, without ask fields (slice 3) |
| `POST /api/leases` | collector | Stays |
| `GET /api/restrictions` | collector | Stays |
| `GET /api/events/{id}`, `GET /api/threads/{id}` (retitle) | collector | Stays |
| `POST /mcp` | assistant | Goes (slice 5) |
| `GET /api/questions`, `POST /api/questions/{id}`, `GET /api/queue`, `GET /api/threads/{id}?text=false` (question titles) | approval app | Goes (slice 6) |
| `GET /api/queue?…&person=`, `GET /api/playbook`, `GET /api/log`, `GET /api/actors/{id}` (owners), `GET /api/instructions/history`, `GET /api/routine`, `POST /api/playbook/fyi`, `POST /api/events` (playbook claims and decisions) | approval app | Goes (slice 6) |
| `POST /api/app-records` | approval app | Goes (slice 8) |
| The `reader` bearer's `attention …` calls | none (retired by DEC-87) | Removed from the inventory (slice 10) |

## Order across Beacon and Signal (DEC-136)

[Signal plan 13.10](https://github.com/CrossTerra/signal/blob/main/plans/phase-13/13.10-no-asks.md)
removes asks, agent questions and the approval app from Signal, in slices 1 to 8. Both plans describe this one order.
The order is technical: it keeps Signal's pinned tests and an upgraded Beacon working at every step. It does not wait
on other people's Beacons, which the owner upgrades (13.10-D22).

| Step | Repository | What | Needs |
| --- | --- | --- | --- |
| 1 | Beacon | Slices 1 to 4 and 4a, in parallel with steps 2 and 3. The collector-key reads slice 2 starts using (`GET /api/capabilities`, `GET /api/actors/{person}`) are collector routes in Signal plan 13.10's Beacon contract. | — |
| 2 | Signal | Slice 1, connect without Beacon: assistant keys made on the website, direct HTTP MCP, MCP text that names no Beacon tool or `start_session`. | — |
| 3 | Signal | Slice 2, stop teaching and offering asks and questions over MCP and the website. HTTP and the advertised capabilities are unchanged, because the pinned Beacon and the owner's checkpoint build still use them. | Step 2 |
| 4 | Owner | Reconnect AI apps to Signal directly with a website-made key. | Step 2 deployed |
| 5 | Beacon | Slice 5, remove `beacon mcp` and `beacon connect`. | Steps 2 and 4 |
| 6 | Beacon | Slices 6 to 10, then 11. Slice 8 pairs with `{"roles":["collector"]}`. Slice 10 publishes contract format 4 and a collector-only `TestE2E`. | Step 5 |
| 7 | Owner | The owner's cutover to the slice 10 build (below): on the checkpoint build, approval work settled or stopped and approval records delivered; then the slice 10 install, the collector outbox drained and approval state retired. This ends the checkpoint build. It must finish before Signal's slice 3 deploys, because the checkpoint build stops delivering approval records once Signal stops advertising `app_records`. Nothing in it needs Signal's slice 3: the slice 10 build uses only the collector capabilities, which Signal advertises throughout. Signal neither waits on nor checks it; it is the owner's own step before he deploys Signal's slice 3. | Step 6 |
| 8 | Signal | Slice 3, pin the collector-only Beacon: `beacon.lock` to Beacon's slice 10 commit, format 4, the format 4 capability names, and conformance and end-to-end reduced to pairing and collection. | Steps 6 and 7 |
| 9 | Signal | Slices 4 to 8: remove agent questions; remove the approval app (app records, approval-app routes, runners, `/api/actions`, the `approval_app` and `assistant` pairing roles, playbook writes that need the app); stop accepting asks (`to`, `priority`, `due_at`, `closes` and `outcome` refused as retired, claims kept without asks); the website and then Signal stop reading asks; drop the data. Beacon needs no further change. | Step 8 |

What makes each step safe:

- Until step 8, Signal's pin stays on an older Beacon commit, so Beacon's slices do not affect Signal's CI.
- The owner's cutover (step 7) comes before Signal's slice 3 because of the checkpoint build's capability check:
  `SignalRecords.PostRecord` in `internal/approval/delivery.go` checks Signal's advertised capabilities before it sends
  each approval record and reports the record unavailable when `app_records` (or the record type's own capability) is
  missing. Once slice 3 advertises only format 4's names, a checkpoint install stops delivering, though
  `POST /api/app-records` still exists, and the cutover's drain could never finish. The slice 10 build needs only the
  collector capabilities, which Signal advertises before and after slice 3.
- Beacon's slice 3 build already sends no ask fields, and the fallback claims it keeps carry no `to`, `closes` or
  `outcome`, so Signal's slice 6 refuses nothing an upgraded collector sends. Entries an older build stored in an
  outbox before slice 3 still carry ask fields and are resent as stored (DEC-8). Signal accepts them until its slice
  6, and the owner's cutover (step 7) checks that none is still pending before Signal's slice 3.
- The checkpoint build still calls the questions, playbook and app-record routes and still asks for three pairing
  roles. Step 7 retires the owner's checkpoint install before Signal's slice 3 stops advertising those capabilities
  and its slices 4 and 5 remove the routes and roles. Other people's installs are the owner's to handle (13.10-D22);
  neither plan waits on or checks them.
- Signal's slice 5 makes a pairing with no `roles` mean `collector` and refuses the other roles; Beacon's slice 8
  already asks only for `collector`. Beacon's slice 2 stops requiring the `approval_app` field in actor replies, so
  Signal's slices 5 and 8 can deactivate the app actors and drop the field.

## Cutover for the owner

The owner uses agent runs and approve-all windows every day. The replacement is Station, a separate product that is
not part of this plan's work: `station run start` starts runs, summons start agents, and Station's inbox holds the
approvals of their side effects and their questions. In the owner's own interactive OpenCode sessions, the agent runs
`gh`, `gog` and other provider CLIs directly in the owner's shell. Station has no integration with Beacon or Signal,
and Beacon's code and docs do not mention it; this plan names it only so the cutover is clear.

What the owner loses from Beacon, with no Beacon replacement:

- approve-all windows, passkey review of actions and the approval pages (Needs you, Incoming); the Sent to Signal view
  moves to the web page, and `beacon outbox`, `beacon explain` and `beacon status` remain;
- agent runs, queued and resumed runs, review loops, the work loop and its wake-ups, command permits;
- merges pinned to a reviewed head, deferred until ready with Bugbot and CI gates; pull request creation limited to
  listed repositories; Slack posts with visibility checks; Gmail sends with read-back; HubSpot drafts;
- answering agents' questions and reviewing playbook changes in Beacon;
- `beacon mcp`, `start_session` from Beacon and `beacon connect`;
- records of approvals, runs and windows in Signal.

Steps. The whole cutover happens after Beacon's slice 10 lands and before Signal plan 13.10 slice 3 is deployed
(step 7 of the [order](#order-across-beacon-and-signal-dec-136)), because the checkpoint build stops delivering
approval records once Signal stops advertising `app_records`:

1. Stay on the checkpoint build until Station covers the owner's daily use, and move off it before Signal's slice 3
   deploys.
2. When Signal plan 13.10 slice 1 is deployed, make an assistant key on Signal's website, reconnect each AI app to
   Signal directly, and remove its `signal` entry that runs `beacon mcp`.
3. On the checkpoint build, settle or stop everything that can still make an approval record:
   - end the approve-all window: `beacon lock`;
   - stop the work loop: **Stop the work loop** on its page;
   - end each review loop: **Cancel loop** on its review page;
   - clear the run queue: **Cancel queued run** on each queued run;
   - let running runs finish, or **Stop run** on each;
   - let each approved when-ready merge waiting on its gates merge, or **Cancel waiting merge** on its review page
     (`beacon act withdraw` does not apply to it: it withdraws only a pending proposal, or one that needs
     reapproval, made outside a run);
   - pending proposals: `beacon act withdraw ID` for those made outside a run, **Decline** on the review page for the
     rest;
   - let approved actions that have not started run or expire.
4. Check that nothing is still in flight: `beacon status` prints `Approval work in flight: 0`. An outcome still
   unknown is counted separately; if one cannot be confirmed, check the provider yourself, and accept that its later
   record will not reach Signal (it stays in the archived journal).
5. Still on the checkpoint build, with the service running and Signal reachable, wait until `beacon status` prints
   `Record delivery: not blocked; 0 records waiting`. With nothing in flight, this zero is final. If delivery is
   blocked, follow the guidance it prints (`beacon act resume-delivery` once the cause is understood) and wait
   again. Only then upgrade: the slice 10 build never calls `/api/app-records`, so an approval record still waiting
   at the install is never sent (it stays in the archived journal). Signal's slice 3 then stops advertising
   `app_records`, and its slice 5 removes the route and revokes the approval-app key.
6. Run `scripts/install.sh` at the slice 10 commit. The installer stops the service, installs and starts it again.
7. Let the collector outbox drain: `beacon outbox` lists no entry in state `pending`. This is different from
   approval records: the slice 10 build still sends stored outbox entries, so draining them after the install is
   fine. An entry stored before slice 3 still carries ask fields as stored (DEC-8); Signal accepts it until its
   slice 6, which comes after this cutover. Like the rest of the cutover, finish this before Signal's slice 3.
8. Stop the service. On macOS: `launchctl bootout "gui/$(id -u)/dev.beacon.serve"`. On Linux:
   `systemctl --user stop beacon`. `beacon setup --check-stopped` confirms the instance lock is free.
9. Run `beacon setup --retire-approvals`. It refuses while the service holds the instance lock.
10. Start the service again. On macOS:
    `launchctl bootstrap "gui/$(id -u)" "$HOME/Library/LaunchAgents/dev.beacon.serve.plist"`. On Linux:
    `systemctl --user start beacon`.
11. Verify: `beacon status --service` reports the service running, `beacon status` shows a new pass, and
    `beacon doctor` reports no `retired_state`.
12. Revoke the approval-app and assistant keys in Signal (Signal's slice 5 migration also revokes them). Keep the
    Tailscale Serve mapping if you use the web page through it.

Everyone moves to the collector-only build (DEC-145). Pilot participants upgrade by hand: each release notes what it
removes, and `docs/install.md` gets an "Upgrade from an approvals build" section with these steps, without the
owner-only parts. Other people's Beacons are the owner's to upgrade (Winton, 20 Dec 2026; 13.10-D22). Neither plan
waits on or checks them.

## How `AGENTS.md` will read

The intro:

> Beacon is a collector. It reads one person's accounts (GitHub, Jira, Slack, Gmail, Calendar, Drive and HubSpot),
> applies that person's rules, projection and sealing, and sends the resulting events to Signal. Its web page shows
> the person what leaves the Mac and lets them change the filter, with the passkey for anything that sends more. It
> does not act on those accounts, approve actions, run agents or serve MCP; assistants connect to Signal directly.

The bullets stay, without approvals (links below are relative to this plan): the trust model is the product; default deny; agents and CI never touch the
person's Keychain, vault, configuration or live service; an agent developing Beacon calls no tool of a `signal` MCP
server (DEC-81); all gates pass in CI; docs change with behaviour.

| Intent | File |
| --- | --- |
| Add or change a source | [Adapter guide](../docs/adapters.md), [source reference](../docs/sources.md) |
| Change rules, projection, or sealing | [Rules](../docs/rules.md), [request projection](../docs/events.md#the-request-body) |
| Change how a paired collector's rules or personal restrictions are applied | [Rules](../docs/rules.md), [web page](../docs/web.md), [trust model](../docs/trust-model.md#properties) |
| Change the web page, sign-in or the filter editor | [Web page](../docs/web.md), [trust model](../docs/trust-model.md#properties) |
| Change the outbox, retries, leases, coverage, or sending to Signal | [Collector outbox](../docs/events.md#the-outbox), [send path](../docs/architecture.md#the-path-of-an-item) |
| Change pairing | [Pairing](../docs/install.md), [protocol](../docs/protocol.md#setup-and-identity) |
| Change installation, the service, or supervision | [Install and service controls](../docs/install.md), [supervision](../docs/supervision.md) |
| Change configuration | [Configuration](../docs/configuration.md) |
| Change items or events | [Events](../docs/events.md) |
| Develop, test, or run gates | [Development](../docs/development.md) |
| Audit Beacon or find evidence for a guarantee | [Audit brief](../docs/audit.md), [trust model](../docs/trust-model.md), [fixture environments](../docs/development.md#fixture-environments) |
| Trace a flow or identify a component or trust boundary | [Architecture](../docs/architecture.md), [what crosses the boundary](../docs/trust-model.md#what-crosses-the-boundary) |
| Change or check compatibility for a Signal route, capability or event | [Beacon's protocol](../docs/protocol.md) and the [public contract fixtures](../contracts/), then the [trust model](../docs/trust-model.md#what-crosses-the-boundary) |

The rows for approvals, approval review pages, actions and runners, the work loop, the OpenCode gate, MCP tools
and what assistants can see or do are removed in the slices that remove those features.

## How the plan of plans marks what this replaces

The repository adds "Amended by DEC-NN." to a decision in the same pull request as the decision that amends it
(DEC-80), and marks a phase superseded once its replacement is built (phase 7a). This plan follows both:

- In this pull request, each decision DEC-128 to DEC-139 replaces ends with "Superseded by DEC-NN.", and each it
  changes ends with "Amended by DEC-NN.". The text is otherwise unchanged.
- In this pull request, the phase table rows for phases 15 to 20 note that phase 21 removes them. The slice that
  removes a phase's code changes its status to "superseded", saying what was built and what removed it, and changes
  the status line of its plan file, as phase 7a's does.
- Phase 9 (local agent sessions as a source, DEC-26) was pending and unbuilt. This pull request marks it dropped
  (DEC-138), with DEC-26 superseded and its change-marker row noted.

## Out of scope

- Station, which replaces approvals and runs, and anything in it. Nothing in Beacon refers to it.
- Signal's changes, beyond the order and requirements above.
- Phase 5 (releasing held items and rule proposals from dismissals), which stays pending. The web page shows held
  items but does not release them.
- Changing what any source reads or any rule sends, apart from the ask fields.

## Questions the owner decided

Winton answered the plan's open questions on 20 Dec 2026:

| Question | Decision |
| --- | --- |
| Keep the passkey on rules changes? | No. `beacon rules apply` in a terminal, with `y` or the typed `send more` (DEC-131), and the same for restriction confirmations (DEC-132). Changed on 22 Dec 2026: see below. |
| What replaces `ask: me`? | Nothing. The collector sends no field saying an item is for the person; Signal adds no attention section for it (DEC-133). |
| Old ask keys in rules? | Accepted and ignored, with a `rules check` warning (DEC-133). |
| The lease's keyed claim events? | Kept. Signal keeps `claim:` keys without asks, and Beacon's claims already ask no one (DEC-133). |
| Retiring local state? | An explicit command, `beacon setup --retire-approvals` (DEC-135). |
| The checkpoint build? | Tag the slice 3 build; land slices 4 to 10 as they are ready (DEC-137). |
| Playbook publishing, restores and owner changes? | Beacon drops them. Signal freezes releases at the current release until the playbook's own retirement; reads keep working (DEC-139, Signal 13.10-D19). |
| Phase 9? | Dropped (DEC-138). |
| Deferred merges, Gmail sends with read-back, HubSpot drafts? | The loss is accepted. Agents use `gh` and `gog` in their shell, and whatever runs agents holds those commands for the person's approval. Beacon provides none of it (DEC-139). |
| Other people's Beacons? | The owner handles their upgrades. No step waits on them (DEC-136). |

On 22 Dec 2026 Winton amended the plan:

| Question | Decision |
| --- | --- |
| Keep the web page? | Yes, as the view of what leaves the Mac: sent, held by reason, dropped by rule, coverage and an explanation for each item (DEC-141). |
| Keep the passkey? | Yes, for sign-in and for any change that may send more or protect less, applied in the browser. The terminal applies only changes that send less, and an agent cannot widen the filter through Beacon (DEC-142). |
| A filter editor? | Yes, in the web page, with drafts, diffs, widening warnings and a preview, after slice 10 (DEC-143, DEC-144). |
| `beacon mcp` before Signal's direct MCP? | Reads and records only, now (DEC-140). |
| Who moves? | Everyone. Pilot participants upgrade by hand, with release notes and the install guide (DEC-145). |
