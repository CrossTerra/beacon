# Phase 21 — Beacon is a collector only

**Status:** proposed. No code yet. DEC-128 to DEC-136. Coordinated with Signal's plan to remove asks, questions,
the approval app and app records. Done in ten slices, each one pull request with every gate passing.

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

1. Beacon reads the person's accounts, applies their rules, and sends events to Signal. Nothing else.
2. The collection rules still decide what is collected, projected, sealed and held. They are Beacon's own filter.
   The person changes them by editing them and applying the edit in a terminal, not through a passkey proposal.
3. Beacon calls only Signal's collector and pairing routes, with the collector key or a one-use pairing code.
4. Assistants connect to Signal directly. Beacon has no MCP server, no `beacon connect`, and no assistant role.
5. Beacon's events open and close no asks. Signal can remove asks, questions, the approval app role and app records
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
  Beacon that no longer calls them, and after every live Beacon has been upgraded to such a build.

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
| DEC-136 | Beacon changes first, then Signal. |

The full text is in the [plan of plans](README.md#decisions).

## Scope

### Goes

| Area | Code | Docs |
| --- | --- | --- |
| Approvals, approve-all windows, the journal, record delivery to Signal | `internal/approval` (except shared helpers), most of `internal/approvalserve`, `internal/actsocket`, `beacon act`, `beacon lock` | `docs/approvals.md`, most of `docs/go-approvals.md` |
| Passkeys and browser review | `internal/passkey`, `internal/webauthn`, `internal/spike`, `internal/review`, `internal/testfixture/webauthntest`, `beacon open`, `beacon sign-out`, `beacon spike-passkey`, the review origin and Tailscale Serve (`internal/localstate/tailscale.go`), `beacon setup` origin and passkey flags, `beacon status --review` | `docs/passkey-spike.md`, `docs/needs-you-screenshots.md`, `docs/review-screenshots/` |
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
- `docs/audit.md`, rewritten as an audit of the collector.

## Design notes

### Where the shared code goes

The collector uses these from approval packages; each moves before its old home is deleted:

| Today | Used by the collector for | Moves to |
| --- | --- | --- |
| `internal/approval` `files.go`, `ids.go`, `Object`/`ParseObject`, `RecordEgress` | Private files, the instance and offline locks, the Signal origin check | A new package for private state files (for example `internal/statefile`) |
| `internal/approval` `signal_peer.go` capability types, `CachedRecordedCapabilities` | Capability gating in `internal/signal`, `internal/coverage`, `cmd/beacon` | `internal/signal` |
| `internal/approvalserve` `Run`, `preparePairedCollector`, `signal_peer.go` | Starting the reaper and the collector; refreshing capabilities | `cmd/beacon/serve.go` and the collector job (below) |
| `internal/actionexec` `pair_signal.go`, `verify_signal.go` (`CollectorRelay`, `CheckSignalPair`), `RecoverCollector`, Signal settings and egress in `record_settings.go` and `settings.go` | Pairing, collector key checks, rules stage recovery | A new pairing package (for example `internal/pairing`) and `internal/localstate` |
| `internal/actionexec` `rules_diff.go`, `rules_policy.go` | Explaining what a rules change sends more or protects less | `internal/rules` |
| `internal/review` `personal.go`, `sent.go` | Restriction confirmation; the Sent to Signal view | `beacon restrictions` (DEC-132); `beacon outbox` and `beacon explain` already show what was sent |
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

### Rules (DEC-131)

Today the paired collector refuses to run if `rules.yaml` differs from the pinned hash, and only a passkey-approved
`beacon.rules` proposal can change the pin. With approvals gone, the person edits rules directly:

1. The person edits `signal-collector/rules.yaml` and, for the private list, an owner-only `private.yaml` beside it
   (today the list lives only inside the sealed config).
2. The collector always runs the **last applied** policy, kept as a separate pinned copy. An edit never stops
   collection, and never takes effect until it is applied.
3. `beacon rules apply` takes the setup lock, parses and checks the edited files (the same checks as today: rule
   grammar, sources, Gmail body rules need a nonempty private list), and prints what changed: rules that start
   sending, fields and state added, seals lowered, exceptions made plain, private entries added or removed. These
   are the same warnings `beacon.rules` review shows today.
4. It needs an interactive terminal. A change that only narrows asks `Apply? [y/N]`. A change that may send more or
   protect less asks the person to type `send more`. There is no flag to skip this.
5. It publishes with the existing stage, commit, rename, and the supervised collector reloads on its next pass
   (exit code 3), as an approved change does today.
6. `beacon status` and `beacon doctor` report `rules_not_applied` while the edited files differ from the applied ones.
   `beacon rules show` prints the applied rules; `--private` also prints the private list, in the terminal only.

The seal and pin stay. They catch accidental edits, copies from another pairing, and a collector config edited
outside Beacon's commands. They were never a defence against a same-user process: the key is in a `0600` file that
process can read (trust model, paired config). What goes is the passkey's **presence check**: a steered agent with
a shell can now edit the rules and run `beacon rules apply` in a pseudo-terminal. The terminal prompt is the same
strength the trust model already accepts for the Gmail email-text opt-in (DEC-63). See open question 1.

### Personal restrictions (DEC-132)

`beacon restrictions` lists reported personal stems and their confirmation state, using the same rule as today's
Needs you card: a prefix is offered only if it was the longest matching restriction for a locally known personal
send candidate and named the person right after the stem. `beacon restrictions confirm PREFIX` and
`beacon restrictions remove PREFIX` need an interactive terminal and the person typing the exact prefix. They write
`personal-confirmations.json` as the review page does now, bound to the Signal origin and paired person. Existing
confirmations carry over unchanged. A confirmation is still consent, not proof of who can read the data.

### The collector asks no one (DEC-133)

- The projection stops writing `to`, `priority`, `due_at` and `closes`. The outbox stops computing open asks.
  Resolution events, the resolution sweep and its budget file, `close_only`, `close_siblings_before` and
  `beacon.lease_moved` go.
- The rule keys `ask`, `priority`, `close_by_others` and `close_when_resolved` are **accepted and ignored** for now,
  with a `rules check` warning (`ask_keys_ignored`). Paired rules files are pinned and contain `ask: me`; refusing
  the keys would stop every paired collector until the person edits and applies, and ignoring them can only send
  less. A later change can refuse them. The starter rules drop them; the old starter bytes stay recognised for
  the unchanged-starter check (DEC-63).
- `outbox retry --rejected` never adds the removed fields to a rebuilt body. A pending entry's stored bytes are sent
  as stored (DEC-8); entries stored before the upgrade can still carry `to` or `closes`. See the cross-repo order.
- Due dates and priorities a source reports can still leave as ordinary fields or state when a rule lists them.

### The service after the change

`beacon serve` takes the instance lock, starts the reaper, sweeps the previous session, and supervises one fixed job:
the collector (paired, or the configured legacy collector). It binds no listener and opens no socket. It needs no
review origin. `beacon logs --service` reads its log. The installer drops `--origin`, Tailscale Serve, passkey
registration and `--reissue-code`, and checks readiness with `beacon status --service`.

### Journal entries of removed types (slices 4 to 7)

Until slice 8 the journal still exists, and a live journal holds frames for the types each slice removes. Replay
must not refuse them, and must not act on them. A removed type's proposal that has not ended is ended locally with
the fixed outcome `retired` when the service starts; it is never dispatched, retried, read back or delivered. A
provider write whose outcome was unknown stays unknown: Beacon says so in `beacon status` and keeps the record in the
journal, and the person checks the provider. This is why the cutover drains first.

### Retired state (DEC-135)

From slice 8, approval files are no longer read: the journal, review sessions, passkey enrollment, the write
vault files, `action-providers.json`, `agent-runs.json`, `command-rules.json`, `work-loop/`, the gate's files, and
the approval-app, assistant and action entries in `unattended.kdbx`. `beacon doctor` reports them as
`retired_state`. `beacon setup --retire-approvals`, run by the person with the service stopped, under the instance
lock:

- moves non-secret history (the journal, run outputs, transcripts, settings files) into a private `retired/`
  directory, kept;
- deletes secrets: the write vault files and, in one vault generation, the approval-app, assistant and action
  entries;
- prints the Signal steps that remain: revoke the approval-app and assistant keys, and remove Beacon's Tailscale
  Serve mapping if one was set up.

It deletes nothing it does not recognise and is safe to run again. Records the journal never delivered stay in the
archived journal and are not sent.

## Slices

Each slice is one pull request. It removes the code, docs and tests of what it removes, changes the docs of what
it changes (docs describe the code as it is), and leaves `scripts/gates.sh` passing. Contract fixture files do not
change until slice 10: a test that only checked removed code goes with it, and `internal/contracttest` keeps checking
the manifest.

### Slice 1 — Terminal rules and restrictions (DEC-131, DEC-132)

The replacements land first, while approvals still work, so the owner can switch before anything is removed.

- `beacon rules apply`, `beacon rules show`, the applied copy, the editable private list, `rules_not_applied`.
- `beacon restrictions`, `confirm`, `remove`.
- Move `rules_diff` and `rules_policy` into `internal/rules`.
- Docs: `docs/rules.md` (a new "Change rules on a paired collector"), `docs/commands.md`, `docs/install.md`
  ("Start collecting after pairing"), `docs/trust-model.md` (property 9, the paired config, local rules changes).

Tests: an edit leaves the collector on the applied policy, including across a restart; apply refuses without a
terminal, on a parse or source error, and on an empty private list with Gmail body rules; narrowing needs `y`,
widening needs the typed phrase; a crash between stage and commit and between commit and rename recovers exactly as
today; a hand edit to the applied copy is still refused. Restrictions: only offered prefixes can be confirmed; the
typed prefix must match; a confirmation is bound to the origin and person; existing confirmations load unchanged.

Exit gate: in a fixture paired collector, change a rule and the private list with `rules apply`, see the collector
reload and send under the new rule; confirm a restriction in the terminal and see a personal item sent.

### Slice 2 — The collector stands alone (DEC-130, first part)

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

As in the design notes. If Signal confirms it removes keyed claim events, the lease's event-claim fallback goes in
this slice too and `collector.leases` becomes required (open question 4).

Tests: no body carries `to`, `priority`, `due_at` or `closes`, from rules with the old keys, own acts, Slack DMs and
`outbox retry --rejected`; old keys parse with a warning; the old starter bytes are still recognised; no resolution
event or sweep runs; the lease writes no `beacon.lease_moved`.

Exit gate: the end-to-end collector mode against a fixture Signal sends no ask fields, checked by the call
inventory's request checker.

**Checkpoint.** The commit after slice 3 is the last build with approvals and agents. It is tagged so the owner
can stay on it until the cutover below (open question 6).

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

### Slice 5 — Remove `beacon mcp` and `beacon connect` (DEC-129)

Needs Signal's direct assistant connection to be live (cross-repo step S1) and the owner's apps reconnected.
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
`gmail.send`, `hubspot.email.draft`, `beacon.rules`, Google action grants, `beacon provider`, `internal/prgates`, the
action read tokens and write slots. Docs: `docs/action-setup.md`, the provider sections of `docs/go-approvals.md`,
`docs/trust-model.md`. Phase 15 is marked superseded.

Tests: a journal with pending, approved, waiting (when-ready) and uncertain provider actions replays, and none of
them is dispatched, retried or read back; `beacon egress` lists no provider write hosts.

Exit gate: with every provider setting and write slot present in a fixture state directory, the service makes no
provider request and the vault is never opened for a write credential.

### Slice 8 — Remove approvals, passkeys and review pages; pairing for the collector only

The rest of the approval service: the journal and record delivery (`POST /api/app-records`), windows, the socket,
`beacon act`, `open`, `sign-out`, `lock`, `spike-passkey`, `migrate-swift`, `setup apply-signal`,
`setup verify-signal`, `setup --signal`, the origin and passkey setup flags, `status --review`, `egress --state-dir`,
`internal/approval` (what is left), `internal/approvalserve`, `internal/actsocket`, `internal/review`,
`internal/passkey`, `internal/webauthn`, `internal/spike`, `internal/cutover`, `internal/notice`, the review origin,
the write vault. `beacon serve` becomes the collector service above. `setup --pair` requests `{"roles":["collector"]}`
and stores only the collector key. The installer drops `--origin` and passkey registration. Docs:
`docs/approvals.md` and `docs/go-approvals.md` are deleted, with their collector sections (paired collector rules,
the unattended vault) moved to `docs/rules.md` and `docs/configuration.md`; `docs/install.md`, `docs/supervision.md`,
`docs/architecture.md`, `docs/trust-model.md`, `docs/protocol.md`, `plans/signal-pairing.md`.

Tests: the service starts on a state directory with every retired file present and reads none of them; pairing
fixtures request and store one role; an upgrade from a three-role pairing keeps the collector key and seal; installer
fixtures without an origin; the egress list has no review, provider-write or Tailscale hosts.

Exit gate: `scripts/install.sh --dry-run` builds and installs into a temporary prefix with no origin; a fixture
install paired with three roles upgrades, keeps collecting, and binds no listener.

### Slice 9 — Retire approval state (DEC-135)

`beacon setup --retire-approvals` and the `retired_state` doctor finding, as in the design notes.

Tests: each recognised file is archived or deleted; an unrecognised file is left; secrets are gone from the vault
in one generation and the collector entries are unchanged; a crash part way and a second run finish the job; it
refuses while the service holds the lock.

Exit gate: on a fixture state directory copied from a slice 3 install with runs, windows, write slots and both extra
role keys, retirement leaves a collector that still verifies its seal and sends, and `doctor` reports no
`retired_state`.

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
  pin (step S4).
- Rewrite `AGENTS.md`, `README.md`, `docs/audit.md`, `docs/development.md` and `contracts/README.md` as below.

Exit gate: `scripts/contract-order.sh` passes against main with the format increase, and the request checker
allows only the routes in the next section.

## Tests

Each slice lists its own tests. Across the phase:

- Every slice runs under `-race` with the synctest deadline tests, as `scripts/gates.sh` does today.
- The loopback end-to-end tests attach the call inventory's request checker, so a removed route that is still called
  fails a test, not a live install.
- Upgrade fixtures: a state directory as a slice 3 install leaves it (paired with three roles, a journal with runs,
  windows, merges waiting and uncertain writes, write slots, review sessions, passkeys, agent and command settings)
  is carried through each later slice. At every step the collector keeps its seal, its cursors and its outbox, and
  sends; nothing from the removed features starts, retries or reaches the network.
- Crash points: the installation ID copy (slice 2), `rules apply` between stage, commit and rename (slice 1), and
  retirement between the archive and the vault write (slice 9) each have a test that stops the process there and
  checks that the next run finishes exactly once.

## Exit gate

After slice 10, `scripts/gates.sh` passes on macOS and Linux, and in a fixture environment: the installer's dry run
installs with no origin; `setup --pair` pairs only the collector against a fake Signal; `rules apply` and
`restrictions confirm` change what the collector sends; the collector end-to-end mode passes against a disposable
Signal with the request checker allowing only the collector and pairing routes; and the upgrade fixture, retired,
still collects and sends.

## Signal routes Beacon uses

| Route | Bearer | After this phase |
| --- | --- | --- |
| `GET /api/capabilities` | pairing code; approval app (collector only without one) | Stays, with the pairing code and the collector key (slice 2) |
| `POST /api/beacon/pair` | pairing code | Stays, requesting only `collector` (slice 8) |
| `GET /api/me`, `GET /api/actors/{id}`, `GET /api/api-keys?limit=100` | collector; approval app and assistant for their own roles; approval app for the person | Stays for the collector only, including the person read (slice 2) |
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

Signal's plan removes asks, the approval app role, app records, the questions inbox and Beacon approval text. The
order below keeps every live Beacon and every pinned test working at each step. "Live Beacons" are the owner's and
the pilot participants' installs.

| Step | Repository | What | Needs |
| --- | --- | --- | --- |
| S1 | Signal | Direct assistant connection: Signal issues an assistant key for the person's agent (and rotates and revokes it) without Beacon; its HTTP MCP endpoint accepts that key; its own MCP instructions and tools start a session (the playbook, standing instructions and current work `start_session` assembled in Beacon); setup docs per app (OpenCode, Claude Code, Claude Desktop, Codex). | — |
| S2 | Signal | Confirm `POST /api/beacon/pair` accepts `{"roles":["collector"]}`, the collector key can read `GET /api/actors/{person}` and `GET /api/capabilities`, and a role's keys can be revoked without disconnecting the collector. | — |
| B1 | Beacon | Slices 1 to 3. | S2 for slice 2's person read |
| C1 | Owner | Reconnect AI apps to Signal directly. | S1 |
| B2 | Beacon | Slices 4 to 10, in order. Slice 5 needs C1. | B1 |
| C2 | Owner, pilot participants | Cut over to the slice 10 build (below), run `--retire-approvals`, revoke the approval-app and assistant keys. | B2 |
| S3 | Signal | Drop the `approval_app` field from actor replies, and stop accepting `to` and `closes` from collectors, once every live Beacon runs slice 3 or later and its outbox has no pending entry carrying them. | B1 live everywhere |
| S4 | Signal | Move `beacon.lock` to the slice 10 commit (format 4) in one pull request that drops the fixture readers and capability decisions for removed names and the harness's removed e2e keys. | B2 |
| S5 | Signal | Remove the questions routes, the playbook claim routes Beacon used, `/api/app-records`, the approval-app and assistant pairing roles, and the ask and question parts of attention and the queue. | S4, C2 |

Until S4, Signal's pin stays on an older Beacon commit and its CI is unaffected by Beacon's slices. Until S5, an
un-upgraded Beacon keeps working. Before S3 stops accepting `to` and `closes`, check the live outboxes: pending
entries stored before slice 3 are resent as stored, and a refusal would drop them.

## Cutover for the owner

The owner uses agent runs and approve-all windows every day. The replacement is Station, a separate product that is
not part of this plan's work: `station run start` starts runs, summons start agents, and Station's inbox holds the
approvals of their side effects and their questions. In the owner's own interactive OpenCode sessions, the agent runs
`gh`, `gog` and other provider CLIs directly in the owner's shell. Station has no integration with Beacon or Signal,
and Beacon's code and docs do not mention it; this plan names it only so the cutover is clear.

What the owner loses from Beacon, with no Beacon replacement:

- approve-all windows, passkey review and the review pages (Needs you, Incoming, Sent to Signal; `beacon outbox`,
  `beacon explain` and `beacon status` remain);
- agent runs, queued and resumed runs, review loops, the work loop and its wake-ups, command permits;
- merges pinned to a reviewed head, deferred until ready with Bugbot and CI gates; pull request creation limited to
  listed repositories; Slack posts with visibility checks; Gmail sends with read-back; HubSpot drafts;
- answering agents' questions and reviewing playbook changes in Beacon;
- `beacon mcp`, `start_session` from Beacon and `beacon connect`;
- records of approvals, runs and windows in Signal.

Steps:

1. Stay on the checkpoint build until Station covers the owner's daily use.
2. When Signal ships S1, reconnect each AI app to Signal directly and remove its `signal` entry that runs
   `beacon mcp`.
3. Before upgrading: end any approve-all window, let runs finish or stop them, withdraw pending proposals, and check
   `beacon status` shows no blocked or pending record delivery. Records still in the journal are never delivered
   after the upgrade.
4. Run the installer at the slice 10 commit. Check `beacon doctor` and `beacon status`.
5. Run `beacon setup --retire-approvals`; revoke the approval-app and assistant keys in Signal; remove the Tailscale
   Serve mapping if one exists.

Pilot participants follow steps 3 to 5 and get a new pilot release (DEC-70).

## How `AGENTS.md` will read

The intro:

> Beacon is a collector. It reads one person's accounts (GitHub, Jira, Slack, Gmail, Calendar, Drive and HubSpot),
> applies that person's rules, projection and sealing, and sends the resulting events to Signal. It does not act on
> those accounts, approve anything, run agents or serve MCP; assistants connect to Signal directly.

The bullets stay, without approvals (links below are relative to this plan): the trust model is the product; default deny; agents and CI never touch the
person's Keychain, vault, configuration or live service; an agent developing Beacon calls no tool of a `signal` MCP
server (DEC-81); all gates pass in CI; docs change with behaviour.

| Intent | File |
| --- | --- |
| Add or change a source | [Adapter guide](../docs/adapters.md), [source reference](../docs/sources.md) |
| Change rules, projection, or sealing | [Rules](../docs/rules.md), [request projection](../docs/events.md#the-request-body) |
| Change how a paired collector's rules or personal restrictions are applied | [Rules](../docs/rules.md), [trust model](../docs/trust-model.md#properties) |
| Change the outbox, retries, leases, coverage, or sending to Signal | [Collector outbox](../docs/events.md#the-outbox), [send path](../docs/architecture.md#the-path-of-an-item) |
| Change pairing | [Pairing](../docs/install.md), [protocol](../docs/protocol.md#setup-and-identity) |
| Change installation, the service, or supervision | [Install and service controls](../docs/install.md), [supervision](../docs/supervision.md) |
| Change configuration | [Configuration](../docs/configuration.md) |
| Change items or events | [Events](../docs/events.md) |
| Develop, test, or run gates | [Development](../docs/development.md) |
| Audit Beacon or find evidence for a guarantee | [Audit brief](../docs/audit.md), [trust model](../docs/trust-model.md), [fixture environments](../docs/development.md#fixture-environments) |
| Trace a flow or identify a component or trust boundary | [Architecture](../docs/architecture.md), [what crosses the boundary](../docs/trust-model.md#what-crosses-the-boundary) |
| Change or check compatibility for a Signal route, capability or event | [Beacon's protocol](../docs/protocol.md) and the [public contract fixtures](../contracts/), then the [trust model](../docs/trust-model.md#what-crosses-the-boundary) |

The rows for approvals, passkeys, review pages, actions and runners, the work loop, the OpenCode gate, MCP tools
and what assistants can see or do are removed in the slices that remove those features.

## How the plan of plans marks what this replaces

The repository adds "Amended by DEC-NN." to a decision in the same pull request as the decision that amends it
(DEC-80), and marks a phase superseded once its replacement is built (phase 7a). This plan follows both:

- In this pull request, each decision DEC-128 to DEC-136 replaces ends with "Superseded by DEC-NN.", and each it
  changes ends with "Amended by DEC-NN.". The text is otherwise unchanged.
- In this pull request, the phase table rows for phases 15 to 20 note that phase 21 removes them. The slice that
  removes a phase's code changes its status to "superseded", saying what was built and what removed it, and changes
  the status line of its plan file, as phase 7a's does.
- Phase 9 (local agent sessions as a source, DEC-26) is pending and unbuilt; see open question 8.

## Out of scope

- Station, which replaces approvals and runs, and anything in it. Nothing in Beacon refers to it.
- Signal's changes, beyond the order and requirements above.
- Phase 5 (releasing held items and rule proposals from dismissals in the terminal), which stays pending.
- Changing what any source reads or any rule sends, apart from the ask fields.

## Open questions for the owner

1. **Passkey on rules changes.** Removing it removes the only presence check between a steered agent with a shell
   and a widening of what Beacon sends: the agent can edit the rules and run `beacon rules apply` in a
   pseudo-terminal. It was never a cryptographic boundary (a same-user process can already forge the seal), and the
   same terminal check already guards the Gmail email-text opt-in. Station's runs could hold
   `beacon rules apply` and `beacon restrictions confirm` for approval, but in the owner's own interactive sessions,
   where agents run commands directly, nothing would. Recommended: remove it, as planned, and accept that risk.
   Keeping it would keep a passkey ceremony, a browser page and WebAuthn in Beacon for this one purpose. The same
   applies to restriction confirmations.
2. **What replaces `ask: me`.** With asks gone from Signal, should the collector still tell Signal an item is for
   the person, for example as a plain field such as `addressed`, so Signal's attention can find it? This depends on
   what Signal's plan uses instead of `to`. Recommended: send nothing new in this phase; add a field later if Signal
   asks for one.
3. **Old ask keys in rules.** Accept and ignore with a warning (recommended, so no paired collector stops), or refuse
   them so the person removes them?
4. **Keyed claim events.** Signal's plan removes "claims". Does that include the keyed claim events the lease falls
   back to when a server lacks the lease API (Signal DEC-172)? If so, slice 3 removes the fallback and requires
   `collector.leases`.
5. **Retiring local state.** An explicit `--retire-approvals` that archives history and deletes secrets
   (recommended), automatic retirement at the first start of the new build, or only documenting the files?
6. **The checkpoint build.** Tag the commit after slice 3 so the owner can stay on it, and land slices 4 to 10 on main
   as they are ready (recommended), or hold them until the owner is ready to cut over?
7. **Playbook publishing.** Slice 6 removes the only passkey-confirmed way to publish, restore and change owners of
   the organization playbook through Beacon. Does Signal's plan provide it on Signal's website first, or is it
   dropped?
8. **Phase 9.** Keep local agent sessions as a planned source (DEC-26), or drop it, since agents are now entirely
   outside Beacon? Recommended: drop it.
9. **Writes without an equivalent.** Deferred merges gated on Bugbot and CI at a reviewed head, Gmail sends with
   read-back and HubSpot drafts have no equivalent in a shell command. Accept the loss, or have Station provide them
   before the owner cuts over?
10. **Pilot participants.** Who upgrades them, and by when? Signal's S5 waits for them.
