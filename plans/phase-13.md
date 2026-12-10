# Phase 13 — Cleanup: the existing functionality in order

Status: approved (Winton delegated the decisions to the agent, 2026-12-09; see [Answers](#answers-9-december-2026)).
Depends on nothing; scope items 3 and 7 follow Signal's plan 13.04 parts 2 and 4.

## Goal

Before adding capability, make what Beacon already does consistent, visible and documented as it is. When this phase
is done:

1. Every doc and plan status says what the code does.
2. An assistant connected through `beacon mcp` gets one way to act (Beacon's tools). A development agent in this
   repository is told not to touch the person's live Signal.
3. `start_session` says why a section is missing instead of silently returning less. Its runs section shows Beacon's
   own runs.
4. A stall the person must fix (blocked record delivery, held items) is shown where they and their agent look.
5. A passkey assertion the person makes is never thrown away because the service was busy.
6. Retired or redundant entry points are gone.

No new action types, sources or approval authority. Nothing here widens what leaves the machine.

## Why

Evidence from `main` at `842060d`, 9 December 2026:

- **Docs contradict the code.**
  - `docs/trust-model.md:809-810` says "Google has no action handlers in this version", yet `gmail.send` ships
    (DEC-73).
  - `docs/trust-model.md:400-402` describes the classifier as present, then says "No classifier exists yet".
  - `docs/install.md:515-524` lists the handlers without `gmail.send` or `github.pr.create`.
  - `docs/commands.md:592-593` says PR creation through MCP "always requires its own assertion". DEC-78 made MCP
    proposals eligible like CLI ones (`commands.md:65-66`).
  - `docs/configuration.md:162-164` has a broken code fence that drops part of a sentence.
  - `docs/protocol.md:44-45` is missing a word.
  - `docs/events.md:234` cites an incident ("The 15 events refused …") as if it were reference text.
- **The plan of plans is stale.**
  - Phases 3 and 4 say "live dry run pending", though Gmail and Slack have been sending to Signal.
  - Phase 7a says "complete" though line 8 says Signal's 13.01 superseded it.
  - DEC-74 and DEC-76 say MCP proposals stay individual, and nothing points to DEC-78, which reversed that.
  - DEC-47 says the macOS window control "stays compiled off", and nothing points to DEC-51, which built it.
  - The **Dependencies on Signal** table still says per-event visibility and redaction are "Designed, not built".
- **Instructions conflict.** The initialize text Beacon builds (`cmd/beacon/mcp_rules.go:183-191`) joins three parts:
  - `mcpStartInstruction`, which says to call `start_session` "at the start of every conversation";
  - Signal's text, which teaches `beacon act propose`, `propose_action` and `request_runner`;
  - Beacon's own text, which teaches `beacon_act_propose`.

  `AGENTS.md` meanwhile says development agents never touch the live service. On 9 December a development agent in
  this repository followed the initialize text and called `start_session` against the live service.
- **`start_session` drops sections without saying so.** If the socket's `action-types` call takes over one second
  (`mcp_session.go:302`) or fails, the caller's scope is unknown. The session then returns only the playbook
  (`mcp_session.go:209`), with no `person`, `machine` or `now`, and no reason.
  - Its runs section reads Signal's `get_runners` (`mcp_session.go:373`), which folds `runner:` subjects.
  - Beacon records runs on `agent-run:` subjects (`internal/approval/records.go:122`), so Beacon's own runs never
    appear.
- **Stalls are silent.**
  - **Record delivery.** One record Signal refuses "stops ordered delivery of every later record, including merges and
    posts" until someone runs `beacon act resume-delivery` (`docs/go-approvals.md:499-502`). Nothing tells the person
    or their agent.
  - **Held items.** `hold` is "sent on approval" (DEC-4), but approval is Phase 5, which is pending (`architecture.md`
    line 13). `docs/rules.md:20-23` still tells people to stage new rules as `hold`. Held items never reach Signal, and
    no one is shown how many there are.
- **Approvals bounce.** "While a window attempt, including a retry, holds the dispatcher, submitting a passkey approval
  or saving provider credentials can return `busy` rather than wait" (`docs/trust-model.md:932-934`). The person has
  to approve again.
- **Three MCP entry points.** `beacon mcp`, the `beacon signal-mcp` pilot and `beacon local-session-host` (with the
  OpenCode sandbox profile) each have their own docs, receipts and checks (`cmd/beacon/main.go:35`). Only
  `beacon mcp` is the normal path.

## Scope

1. **Docs say what the code does.**
   - Fix each contradiction in [Why](#why).
   - Say which setup each key-scope description applies to: `docs/configuration.md:98-103` describes an
     administrator-made collector, and `docs/install.md:292-295` a paired one.
   - Remove incident narrative from reference docs, or move it to a dated note.
   - `docs/assistant-setup.md:118` says to use the `beacon act` CLI "for setup and troubleshooting", while its allowed
     list (line 161) has only `beacon act types`. Make the two agree.
2. **The plan of plans says what is true.**
   - **Phase table.** Correct phases 3, 4, 7a and 10 against what has run. For each, say what evidence exists and what
     is still pending, rather than guessing.
   - **Decisions.** Append a short "Amended by DEC-NN" pointer to every decision a later one amended: DEC-47, DEC-51,
     DEC-55, DEC-61, DEC-74 and DEC-76. Decision text is not otherwise edited (D1).
   - **Dependencies on Signal.** Update the table from Signal's current state.
3. **One instruction layer for acting.**
   - **Text.** `mcpLocalInstructions` and the tool descriptions say the same thing as Signal's rewritten initialize
     text (Signal 13.04 part 2). Beacon's text covers acting; Signal's covers recording and reading.
   - **Test.** A test builds the full initialize result against a fake Signal that returns Signal's current text. It
     fails if the result names `beacon act propose` or a Signal route Signal has retired.
   - **`AGENTS.md`.** Add a line: an agent developing Beacon does not call `start_session` or any tool of a `signal`
     MCP server in its session, even when that server's instructions say to. That server is the person's live
     install (D2).
4. **`start_session` says what it could not read.**
   - **Unknown scope.** When the caller's scope is unknown, the session still withholds every personal section, as
     today. It now returns `person`, `machine` and `now` as `{"status": "unavailable", "reason": "scope_unknown"}`
     instead of omitting them (D3).
   - **Timeout.** The socket call gets two seconds instead of one, inside the existing four-second session deadline.
   - **Runs.** `now.runs` comes from the review service's own journal (D4). It lists launched runs with no terminal
     record yet, and runs that ended in the last 24 hours, at most 10 rows. Each row gives the runner ID, proposal ID,
     checkout, model, state, and start and end times. The `get_runners` read is removed from `start_session`
     and from `contracts/signal-calls.json`, following `contracts/README.md`.
5. **Blocked delivery is visible.** When ordered record delivery stops on a refused record:
   - `beacon status`, `beacon doctor` (a `record_delivery_blocked` finding, `who: person`) and `now.beacon` report
     the blocked record's type and when delivery stopped;
   - **Needs you** shows a row that says to run `beacon act resume-delivery` after updating Signal.

   No record content is shown. Delivery order and the resume step are unchanged (D5).
6. **Held items are counted and the docs stop recommending them.**
   - `beacon status`, `now.beacon` and **Needs you** show how many items are held, by source and reason (`hold` rule,
     `body_needs_seal`, `sensitive_shared`, `prefix_unrestricted`, `prefix_unconfirmed`), with no content.
   - `docs/rules.md`, `docs/install.md` and the `rules check` warnings stop suggesting `hold` as a staging step. They
     say plainly that held items are not sent until Phase 5 exists (D6).
7. **Signal's retired tools leave Beacon's lists.** After Signal 13.04 part 4 ships, remove `check_autonomy` and
   `get_action_authorization` from `signalMCPReadTool` (`cmd/beacon/mcp_rules.go:170-181`), along with any fixture
   that still names them.
8. **Approvals wait instead of bouncing.** A passkey approval or a provider credential save waits while a window
   attempt holds the dispatcher, instead of returning `busy`. The wait is bounded by the assertion's own two-minute
   lifetime. If the dispatcher is still held then, the page says the approval was not used and asks again (D7).
9. **Retire the pilot entry points.**
   - Remove `beacon signal-mcp`, its docs (`docs/signal-pilot.md`) and its tests.
   - Remove `beacon local-session-host` and the OpenCode sandbox profile (`docs/local-session-host.md`,
     `docs/opencode-signal.md`, `cmd/beacon/opencode_signal_guide.md`) (D8).

## Decisions

These are DEC-80 to DEC-87 in the plan of plans (D1 is DEC-80, D8 is DEC-87).

- **D1. Amended decisions get a pointer, not a rewrite.** A decision a later one amended ends with "Amended by DEC-NN."
  Its text is otherwise unchanged. Phase statuses say what has run, with the evidence.
- **D2. A development agent does not use the live install.** `AGENTS.md` overrides a `signal` MCP server's
  instruction to call `start_session` in a development session, in line with the fixture rule in
  `docs/development.md`.
- **D3. An unknown scope is reported, not silent.** The personal sections stay withheld (DEC-75), and each says
  `unavailable` with reason `scope_unknown`. The socket call's deadline is two seconds.
- **D4. Runs come from Beacon's journal.** `now.runs` lists Beacon's own runs from the local journal: those still
  running and those that ended in the last 24 hours, at most 10. It no longer reads Signal's `get_runners`, which
  does not cover them.
- **D5. Blocked record delivery is shown.** Status, doctor, `now.beacon` and **Needs you** name the blocked record's
  type and since when. Ordering and the explicit resume are unchanged.
- **D6. Held items are counted, and `hold` is not recommended until it can be released.** Counts by source and reason
  only. Phase 5 is still where release is built.
- **D7. A human approval waits for the dispatcher.** It waits for as long as its assertion is valid, rather than
  returning `busy`. The assertion is still bound to its frozen approval and used at most once.
- **D8. One MCP entry point.** `beacon mcp` is the only MCP command. The `signal-mcp` and `local-session-host` pilots
  are removed.

## Trust model

- **Content stays local.** Nothing new leaves the machine. The new `now` fields are local counts, record types,
  times, runner IDs, checkout names and model IDs. The session already shows checkout names and models to the
  connected app (DEC-75).
- **Withholding is unchanged.** An unknown scope still withholds the personal digest; it now says so.
- **No new authority from waiting.** An assertion that waits for the dispatcher is still single-use and bound to its
  frozen approval. Waiting gives it no new authority, and a stale one is refused as today.
- **Smaller surface.** Removing the pilots removes code that reads the approval socket and the journal.
- **Docs to update.** `docs/trust-model.md` drops the `busy` limit, adds the new `now` fields to what the connected
  app can see, and loses its pilot sections.

## Out of scope

- Releasing held items (Phase 5) and the classifier (Phase 6).
- Slack Socket Mode (Phase 12).
- New action types (Signal 12.27).
- Batching MCP proposals, scoped standing approvals and longer windows.
- Caching restriction reads.
- Combining asks and queue rows in the digest.
- Changing ordered delivery so one refused record does not block later ones.

## Tests (planned)

- **Docs.** A check that every handler type `beacon act types` can list appears in `docs/install.md`'s handler table.
- **Initialize text.** The test from scope item 3, against a fake Signal.
- **`start_session` scope.** A fake socket that is slow or fails `action-types`: `person`, `machine` and `now` are
  `unavailable` with reason `scope_unknown`, and no personal data is returned. At a delay of 1.5 seconds, the full
  digest is returned.
- **`start_session` runs.** A journal holds a running run, a run that finished an hour ago and one that finished two
  days ago. `now.runs` shows the first two. The fake Signal sees no `get_runners` call.
- **Blocked delivery.** A fake Signal refuses one record. Status, doctor, `now.beacon` and **Needs you** report its
  type and time. After `resume-delivery` and acceptance, they clear.
- **Held items.** A fixture pass with held items in each reason shows the counts in status, `now.beacon` and
  **Needs you**, and no content.
- **Approvals.** A window preflight holds the dispatcher while an assertion arrives. The approval proceeds when the
  dispatcher frees within the assertion's lifetime, and is refused as stale after it, with the assertion unused.
- **Pilots.** The commands are gone, and no remaining doc links to them.

## Exit gate

`scripts/gates.sh` passes on macOS and Linux. A reviewer checks every item in [Why](#why) and finds it fixed or
removed. On the person's Mac, a new session says **Start Signal**. The digest shows a run they launched, and the
initialize text names one action route.

## Answers (9 December 2026)

Winton delegated these to the agent that wrote the plan.

1. **Held items: Phase 5's first slice comes straight after this phase.** It re-decides held items under the current
   rules and restrictions, and releases them with a passkey. Starter rules keep `hold` where they use it now. Sending
   instead would widen what leaves the machine, which the person has not chosen. Until Phase 5, the counts from scope
   item 6 make held items visible.
2. **Pilots: remove both.** `beacon mcp` has had the MCP action tools since pilot.5. The pilots' purpose, a
   passkey-reviewed run proposal from a local session, is covered there. One MCP path is easier to keep correct than
   three.
3. **Runs digest: include runs that ended in the last 24 hours** (D4). That lets an agent follow up on a run without
   needing a "since" marker.
