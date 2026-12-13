# Phase 13 — Cleanup: the existing functionality in order

Status: approved (Winton delegated the decisions to the agent, 2026-12-09; see [Answers](#answers-9-december-2026)).
Depends on nothing in Beacon. Beacon appends its own text to the server's initialize text and passes the server's
part through unchanged, so scope item 3's one-route outcome holds only once the server's text names no shell route
and no server-side action route; that is observable in the initialize reply, and Beacon cannot enforce it. Scope
item 7 waits until the server's tool list no longer contains `check_autonomy` or `get_action_authorization`.

## Goal

Before adding capability, make what Beacon already does consistent, visible and documented as it is. When this phase
is done:

1. Every doc and plan status says what the code does.
2. An assistant connected through `beacon mcp` gets one way to act (Beacon's tools). A development agent in this
   repository is told not to touch the person's live Signal.
3. `start_session` says why a section is missing instead of silently returning less. Its runs section shows Beacon's
   own runs.
4. A stall the person must fix (blocked record delivery, held items) is shown where they and their agent look.
5. A passkey assertion the person makes is not spent when Beacon can already see that the service is busy. A
   rare race, where the service becomes busy just after that check, still returns `busy` after use (item 8).
6. Retired or redundant entry points are gone.
7. Runs Beacon's own shutdown stopped can be resumed with one passkey assertion (item 10).

No new action types, sources or approval authority. What the collector sends and what goes to Signal are unchanged.
The connected app sees the new local fields listed under [Trust model](#trust-model).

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
  - Phases 3 and 4 say "live dry run pending". Their statuses should cite public evidence (merged PRs and decisions)
    and mark what is not verified, rather than restate the plan.
  - Phase 7a says "complete" though line 8 says Signal's 13.01 superseded it.
  - DEC-74 and DEC-76 say MCP proposals stay individual, and nothing points to DEC-78, which reversed that.
  - DEC-47 says the macOS window control "stays compiled off", and nothing points to DEC-51, which built it.
  - The **Dependencies on Signal** table still says per-event visibility and redaction are "Designed, not built".
- **Instructions conflict.** The initialize text Beacon builds (`cmd/beacon/mcp_rules.go:183-191`) joins three parts:
  - `mcpStartInstruction`, which says to call `start_session` "at the start of every conversation";
  - Signal's text, which teaches `beacon act propose`, `propose_action` and `request_runner`;
  - Beacon's own text, which teaches `beacon_act_propose`.

  `AGENTS.md` meanwhile says development agents never touch the live service. An agent working in this repository
  whose app has the `signal` server connected follows the initialize text and calls `start_session` against the
  person's live install.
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
     administrator-made collector, and `docs/install.md:292-295` a separately provisioned collector checked with
     `beacon setup verify-signal` or a v1 code. Neither is offline pairing (DEC-44), which the same section should name
     separately.
   - Remove incident narrative from reference docs, or move it to a dated note.
   - `docs/assistant-setup.md:118` says to use the `beacon act` CLI "for setup and troubleshooting", while its allowed
     list (line 161) has only `beacon act types`. Make the two agree.
2. **The plan of plans says what is true.**
   - **Phase table.** Correct phases 3, 4, 7a and 10 against what has run. For each, say what evidence exists and what
     is still pending, rather than guessing.
   - **Decisions.** Append a short "Amended by DEC-NN" pointer to each decision that a later decision says it amends,
     refines, replaces, extends or narrows. This includes at least DEC-47, DEC-51, DEC-55, DEC-61, DEC-74 and DEC-76;
     inventory the rest from the later decisions' own wording. Decision text is not otherwise edited (D1).
   - **Dependencies on Signal.** Update the table from Signal's current state.
3. **One instruction layer for acting.**
   - **Text.** `mcpLocalInstructions` and the tool descriptions cover acting only, so they cannot contradict a server
     whose text covers recording and reading.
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
5. **Blocked delivery is visible.** When ordered record delivery stops:
   - `beacon status`, `beacon doctor` (a `record_delivery_blocked` finding, `who: person`) and `now.beacon` report
     the blocked record's type, how it stopped and when.
   - "How it stopped" is only what Beacon can observe: the server refused it (HTTP status class), Beacon stopped it
     locally before sending, or unknown. Beacon cannot tell an unsupported field from another validation refusal, so
     guidance recommends updating the server only when the refusal establishes an incompatibility. Otherwise it
     points to the troubleshooting section, and `beacon act resume-delivery` only after the cause is understood.
   - New stops record when delivery stopped. A stop already in the journal, which has no timestamp, shows the time as
     unknown rather than a guess.

   No record content or server error text is shown. Delivery order and the resume step are unchanged (D5).
6. **Held items are counted and the docs stop recommending them.**
   - `beacon status`, `now.beacon` and **Needs you** show how many items are held, by source and reason (`hold` rule,
     `body_needs_seal`, `sensitive_shared`, `prefix_unrestricted`, `prefix_unconfirmed`, `binding_missing`), with no
     content. Rows held by a projection failure, which carry no reason, are counted as `unlabelled`, never as a rule
     hold, and older rows whose reason cannot be told apart are labelled the same way.
   - `docs/rules.md`, `docs/install.md` and the `rules check` warnings stop suggesting `hold` as a staging step. They
     say plainly that held items are not sent until Phase 5 exists (D6).
7. **Signal's retired tools leave Beacon's lists.** Once the server's tool list no longer contains them, remove `check_autonomy` and
   `get_action_authorization` from `signalMCPReadTool` (`cmd/beacon/mcp_rules.go:170-181`), along with any fixture
   that still names them.
8. **A busy dispatcher is seen before the assertion is used.** Requests never wait server-side (D7).
   - A passkey approval or batch, an approve-all window opening or renewal, or a provider token save in Settings
     (`/settings/save`; Google grant saves do not use the dispatcher) peeks at whether the dispatcher is held,
     without taking it, before any session bookkeeping and before it takes its hold or looks at the assertion. If
     it is held, the request checks the session without recording use and returns `busy`. Nothing was used or
     recorded: no sign count, session change, Gmail quota reservation or journal write.
     The browser does not reuse the kept hold: the page says nothing was used and links to start the review again,
     with a fresh passkey prompt.
   - If it is free, the request proceeds exactly as before, with the same session handling and the same try-lock at
     the same point. If the dispatcher becomes busy between the peek and that try-lock, which is rare, the request
     returns `busy` after the assertion was used, as before; that refusal also links to start the review again.
   - A full review page rendered while the dispatcher is held says "Beacon is busy; try again in a moment", disables
     its passkey button and links to start the review again, without script. An inline Needs you review rendered
     while it is held, or refused as busy, is replaced by the row's **Review again** control.
9. **Retire the pilot entry points.**
   - Remove `beacon signal-mcp`, its docs (`docs/signal-pilot.md`) and its tests.
   - Remove `beacon local-session-host` and the OpenCode sandbox profile (`docs/local-session-host.md`,
     `docs/opencode-signal.md`, `cmd/beacon/opencode_signal_guide.md`) (D8).
10. **Resume interrupted runs in one tap.** A restart (an upgrade, an installer run, a crash) stops every active
    run, and picking each up again took a new `continue` proposal and its own approval. Runs are still stopped by a
    restart; this makes picking them up cheap (D9).
    - **Which runs.** Only runs the service stopped during its own graceful shutdown: the service records them
      as `stopped_at_quit`, with a local journal mark, because the reaper reported the leader still running when
      shutdown began stopping runs. No file a run could write counts, and shutdown timing is unchanged. Runs the
      startup sweep closes after a crash are never offered; an ordinary `continue` proposal can still pick one up.
      The journal must hold a captured OpenCode session ID, `continue` must be enabled, the model still listed,
      and the checkout and worktree must still pass DEC-59/DEC-60's identity checks.
    - **What Beacon proposes.** After the sweep and replay, and before the socket listens, one ordinary `agent.run`
      proposal per qualifying run, with the same checkout, worktree and model, `continue` naming the interrupted
      runner, a fixed prompt, agent `beacon` and a fixed reason naming the runner and when it stopped. A startup
      marker in the journal means each interrupted run is considered once and proposed at most once.
    - **Authority.** The proposals have no socket peer: no approve-all window covers them or lists them in its
      opening sheet. They never start without the person's passkey.
    - **One tap.** Needs you shows one **Resume interrupted runs** card. One assertion approves exactly the listed,
      still-pending proposals at the displayed versions through the ordinary batch path (at most ten, serial
      resolution ending on first failure). Ordinary batch eligibility is extended to these proposals only, with
      each other only. The card lists at most one proposal per recorded checkout identity, the oldest. Each can
      still be reviewed, declined or withdrawn on its own; individual review keeps the interrupted run's model.
    - **Records.** Proposals and runs are recorded and delivered like any other agent run. The record contract and
      `contracts/` are unchanged.

11. **Prove Bugbot with the write token on private repositories (DEC-90).** Fine-grained tokens have no Checks
    permission, so on a private repository the read token gets the personal-token 403 on check runs, the rollup
    hides them, and Bugbot does not always post a no-new-issues review: when-ready review ended with
    `bugbot_result_not_readable` and those pull requests could not be merged through Beacon.
    - **Deferred evidence.** Review freezes `write_token_check_runs` only for a repository the pull request read
      verifies as private, after the first-page DEC-43 403. A complete rollup showing a Bugbot result still wins,
      then a passing DEC-88 review on an absent or refused rollup. Otherwise, when the only obstacle is the rollup
      (absent, refused, check-run nodes null or refused with FORBIDDEN errors, or complete with no Bugbot run),
      review defers, whether or not the absence was explicit. Withheld nodes count only on a complete,
      consistent page set, and a visible pending or failed Bugbot run beside them decides. Deferral is decided
      after every review read finishes. A throttled, failed, inconsistent, non-GraphQL or deadline-cut read
      anywhere in that review never defers, and pending or failed Bugbot evidence in the rollup is used as read. The review page says
      Bugbot will be checked with the write token when the merge is started; every other gate is evaluated as
      before. The `review_preflight` line names the Bugbot evidence decision and rollup classification as fixed
      codes (`bugbot_evidence=`, `rollup=`).
    - **Checked in custody.** Each poll of an approved wait (individual, opening sheet or covered start) and the
      final reads before the `PUT` read the pinned head's check runs with that wait's write token, charged to the
      poll and final budgets. The latest Bugbot run per app must be completed with `success`, any non-success
      winning. A completed non-success stops with `bugbot_not_successful`; pending or absent returns to polling
      (`bugbot_pending`) until success, a stop or the deadline. The final preflight leaves Bugbot to this gate so
      it cannot mask the result. Final reads check Bugbot before the preflight classifies the merge state, save a
      pending or absent result as the waiting Bugbot gate, and still require a mergeable PR before the write. A
      poll and final reads are cancelled when the wait ends (not the send after the claim), and custody is
      confirmed again before the write-token read and before final reads. Unattended Bugbot evidence is discarded
      in this mode. A stop with a verified write-token Bugbot failure keeps that gate whatever the stop reason and
      marks unverified gates `not_evaluated`. The review fallback keeps its existing classification: withheld
      check-run nodes defer to the write token rather than selecting a review.
    - **Unchanged.** Threads, grace, other gates, head pin and destination rechecks, budgets, deadlines, the
      one-shot claim, the single `PUT`, hashes, ordinary merges and `beacon_pr_status`. Records map the stop to
      `gates_blocked` and name the mode only in the evidence note.
    - **Classic write token.** A classic token saved in `github-write` must list exactly `repo`; docs recommend a
      short expiry and state its account-wide reach, including allowlisted `github.pr.create` and approve-all.

## Decisions

D1 to D8 are DEC-80 to DEC-87 in the plan of plans (D1 is DEC-80, D8 is DEC-87); D9 is DEC-89. Scope item 11 is
DEC-90.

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
- **D7. A busy dispatcher is peeked at before the assertion is used.** Requests never wait server-side. A held
  dispatcher returns `busy` with the assertion unused. The rare race between the peek and the try-lock still returns
  `busy` after use, as before. The assertion is still bound to its frozen approval and used at most once.
- **D8. One MCP entry point.** `beacon mcp` is the only MCP command. The `signal-mcp` and `local-session-host` pilots
  are removed.
- **D9. Beacon proposes to resume the runs its graceful shutdown stopped.** The service marks them locally when it
  records them as stopped at quit, and runs a crash left are never offered. Each gets one Beacon-made `agent.run`
  proposal at the next startup, never covered by approve-all. Ordinary batches accept these proposals with each
  other only, so one assertion resumes them. No new approval authority, and no change to records or `contracts/`.

## Trust model

- **What the connected app sees.** The new `now` fields reach the connected app and, through it, its model provider:
  runner IDs, proposal IDs, checkout names, model IDs, states and times; counts of held items by source and reason;
  and a blocked record's type, how it stopped and when delivery stopped. This is accepted. The app already received checkout names and model IDs (DEC-75)
  and, before this phase, run subjects and titles through the server's `get_runners`. Counts reveal volume, never
  content, senders or subjects. The person's own assistant needs these facts to say what is stuck.

- **Nothing new goes to the server.** The new fields are computed locally and sent only to the connected app, as
  above. No content, sender, subject, prompt, report or server error text is included anywhere.
- **Withholding is unchanged.** An unknown scope still withholds the personal digest; it now says so.
- **No new authority from the busy check.** A busy refusal leaves the assertion unused, still single-use and bound to
  its frozen approval.
- **Smaller surface.** Removing the pilots removes code that reads the approval socket and the journal.
- **Resume proposals are not authority.** Beacon's own resume proposals have no socket peer, so no window covers
  them, and the shared assertion covers only the frozen, listed runs. Their records are ordinary agent-run records;
  the local mark that Beacon made them is never hashed or delivered.
- **Docs to update.** `docs/trust-model.md` replaces the `busy` limit, adds the new `now` fields to what the connected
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
- **Blocked delivery.** A fake Signal refuses one record; separately, Beacon stops one locally before sending; and a
  journal from before this change has a stop with no timestamp. Status, doctor, `now.beacon` and **Needs you** report
  the type, how it stopped and the time (unknown for the old stop), with guidance that recommends a server update only
  for an established incompatibility. After `resume-delivery` and acceptance, they clear.
- **Held items.** A fixture pass with held items in each reason shows the counts in status, `now.beacon` and
  **Needs you**, and no content.
- **Approvals.** With the dispatcher held before submission, individual and batch approval, window opening and
  renewal, and `/settings/save` each return `busy` with the assertion unused: sign count, session, hold, quota and
  journal unchanged. The same assertion succeeds once the dispatcher is free. Existing tests for `busy` after use
  still pass.
- **Pilots.** The commands are gone, and no remaining doc links to them.
- **Resume interrupted runs.** A run stopped by graceful shutdown produces exactly one resume proposal with the
  fixed prompt, the same checkout, worktree and model, and `continue` naming it; a second restart adds none. A run
  the startup sweep closes after a crash produces none, and an ordinary `continue` proposal can still resume it.
  Runs that finished, failed, exited 130, exceeded the output bound, were stopped by the person before shutdown,
  never launched, lack a captured session ID, use a model no longer listed, or whose worktree no longer verifies
  produce none, and nothing is proposed with `continue` disabled. Shutdown cleanup is unchanged. An open approve-all
  window neither covers nor lists them. One assertion on the card approves exactly the listed proposals; one
  withdrawn after the card rendered is not approved, and a refusal at the first proposal that fails to resolve
  approves nothing. Approved resume runs launch with `--session` from the journal. Individual review shows no model
  choice and refuses a model override. Two waiting resume proposals for one directory put only the oldest on the
  card, and the card's batch still launches.
- **Write-token Bugbot (item 11).** A fake GitHub with a private repository, a read token refused on check runs
  and a write token that reads them: Bugbot success merges once after individual approval and after a window
  start; neutral and failure stop with `bugbot_not_successful`; pending keeps polling, then merges; absent waits
  until the deadline without a write and without any other write-token read; pending at final reads returns to
  polling instead of failing the preflight; neutral at final reads stops; a throttled write-token read keeps
  polling; a write token that cannot read check runs stops. A public repository keeps direct evidence and uses
  the write token only for final reads; an unverified private repository, a throttled rollup and a partial
  rollup still refuse at review. Bugbot run selection (latest per app, any non-success winning, pinned head),
  the frozen mode's replay, hashes and records, status, proposal detail and **Needs you**, and the classic
  `repo` scope check at save (`TestDeferredMergeProvesBugbotWithTheWriteToken`,
  `TestBugbotCheckRunsJudgesOnlyThePinnedBugbotRuns`, `TestWriteTokenBugbotEvidenceIsLocalStrictAndWhenReadyOnly`,
  `TestStatusShowsWriteTokenBugbotEvidence`, `TestWriteTokenBugbotGateIsShown`,
  `TestMCPDeferredMergeWriteTokenBugbotStatus`, `TestClassicGitHubWriteTokenNeedsRepoScope`). Fix-round cases: Bugbot
  turning pending after a ready poll while GitHub reports the PR blocked keeps polling and shows `bugbot_pending`;
  an unavailable gate keeps a verified Bugbot failure; cancelling during the unattended reads prevents the
  write-token read (`TestWriteTokenWaitFindings`, `TestBugbotRollupAbsenceMustBeExplicit`,
  `TestDeferredStopKeepsAVerifiedBugbotFailure`). Second fix round: cancelling during final reads stops the
  write-token reads; unattended Bugbot evidence with an unavailable recheck cannot stop the wait; another stop
  keeps the verified Bugbot failure; an unrecognised rollup 403 is not deferred; a refused rollup with omitted
  data still allows the pinned review. Amended eligibility, with the read token refused on check runs: a private
  repository whose rollup has null check-run nodes with `FORBIDDEN` errors (with or without a passing review),
  only status contexts, a null or omitted rollup defers and merges once on the write token's read; a rollup
  showing Bugbot success chooses the rollup; a passing review on a refused rollup chooses the review; a 429, a
  throttled 403 or an unrecognised 404 rollup reply is not deferred; a public repository with withheld nodes and
  an ordinary merge are unchanged; each case's `review_preflight` codes are checked
  (`TestDeferredMergeProvesBugbotWithTheWriteToken`, `TestWriteTokenWaitFindings`,
  `TestBugbotRollupAbsenceMustBeExplicit`, `TestReviewTimingKeepsOnlyFixedBugbotCodes`). Amendment fix round: a
  visible failed or pending Bugbot run beside withheld nodes, on the same or a later page, decides the gate; a
  missing or repeated next cursor or an inconsistent count with withheld nodes is incomplete; a 200 reply that is
  not a GraphQL response is `unrecognised_reply`; a reviews transport error or a deadline during the final pull
  request recheck does not defer (`TestBugbotRollupWithheldNodesInspectEveryPage`).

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
