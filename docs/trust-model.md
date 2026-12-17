# Trust model

Beacon sits between accounts that belong to one person and a store that many people and agents read. This file
says what Beacon protects, from whom, and how. Code that changes any of these properties changes this file in the
same pull request.

The trust model is the product. A change that weakens one of its properties is wrong even if the tests pass.

`beacon serve` owns the approval journal, the same-user proposal socket, and the review pages on loopback
([approvals](approvals.md)). For provider action and run approvals, presence and verification on your passkey
bind the reviewed request or window grant and release the write-vault key. Configured providers get only their
own requests. When configured, Signal gets ordered journal records and, separately, confirmed question answers
and playbook claims and decisions with the approval app's key. `beacon egress` lists the hosts. The [supervisor](supervision.md)
starts the collector as the same user; its pass records carry names, times and fixed codes.

An approved `agent.run` uses the configured checkout, executable and model. A run inherits no service credentials,
but can use the person's files, OpenCode's own sign-in and its network destinations. `beacon egress` lists only
Beacon's hosts. OpenCode's `--auto` uses permissions configured for the checkout; the run is not a sandbox.

A [review loop](go-approvals.md#review-loops) approval delegates more than one run. It covers one frozen
statement: up to `caps.runs` unsandboxed OpenCode launches in one checkout and its two worktrees, with the two
approved models and templates and the released limits texts shown at review, plus the GitHub writes it lists
until its deadline. It runs only on an existing pull request: a loop never opens one, and a statement with
`create` is refused with `pr_required`. It needs one individual passkey assertion and never joins a batch, an
approve-all sheet or standing dispatch; no supervised run but the [work loop's](work-loop.md) job can propose one
(DEC-121), and proposals from a loop's runs stay
individual. The service runs loops when it has agent runs, supervision, GitHub actions and the paired playbook.
A loop prepares its worktrees, launches its build, runs fresh reviews, fix rounds and gate rounds, and reads its
gates with the GitHub read token; it makes no GitHub write
([Git, worktrees and restarts](#review-loops-git-worktrees-and-restarts),
[rounds](#review-loop-rounds), [merge coverage](#review-loop-merges)). Reviewing a loop starts
no OpenCode process: freeze checks only that both models are configured. A provider refusal is detected when the
affected model is first used (the builder's at the first build launch, the reviewer's at the first review launch)
and stops all subsequent launches; a builder may already have pushed before a reviewer-only refusal is found.

### What Beacon authorizes locally

Beacon does not accept a Signal response as approval. With a trusted local machine and review browser, each
write by a Beacon action handler or `agent.run` launch needs a passkey assertion covering that request unless
covered by [approve-all](go-approvals.md#approval-windows). Outside approve-all, reviewed GitHub merges and
Slack posts can share one batch assertion, unless a supervised run proposed them: each of those needs its own
(DEC-115). So can the runs Beacon itself proposes to
[resume after a restart](go-approvals.md#resume-interrupted-runs), with each other only: one assertion approves
exactly the listed, still-pending runs, each continuing its own earlier OpenCode session with a fixed prompt.
Applying a rules proposal or confirming a playbook claim always needs its own assertion. A
[command permit](opencode-gate.md#answering-a-permit) needs a presence assertion over its hash, alone or in a batch of
permits only, or an open approve-all window allows it without a click if it was proposed after the window opened
(DEC-124).

A restart stops every active run. On startup Beacon may propose to resume the runs its own graceful shutdown
recorded as stopped while still running (never runs a crash left, and nothing a run can write counts as evidence),
but a proposal is not authority: no approve-all window covers these proposals or lists them in its opening sheet, so each
needs the person's passkey, and a restart never restores approvals, windows or approved waits.

An approve-all window is deliberate delegation (Winton, 5 Dec 2026). On macOS, only a passkey assertion can
open a window, and each grant lasts at most three hours. While it is open, text from any source the assistant
reads can steer what it proposes through MCP or the shell. Eligible proposals, including `agent.run`, can
start without per-request review. Later covered starts are limited to five per rolling minute (soft) and 100
per rolling hour (hard) by default. At the soft limit the request waits, still subject to the same window and
proposal checks; at the hard limit the next otherwise eligible attempt ends the window without starting.
The individually reviewed opening sheet does not count toward the limits. Ending a window does not stop running jobs.
Gmail sends, local rules changes, playbook claims and draft decisions, restriction confirmations and
questions (`ask_question`, not a Beacon action proposal) are never covered.
Beacon has no Calendar invitation action; it refuses `calendar.invite` as an unknown type. Merges still pass
the [normal merge checks](../internal/actionexec/github.go), including the pinned head and GitHub's merge-state
verdict, before the write. Beacon durably records every start in the local journal before dispatch.
An eligible pending proposal can [retry transient preflight refusals](go-approvals.md#work-waiting-on-your-passkey)
for up to five minutes, only under the same live grant. These are bounded reads, not approvals or attempts
to write. A final refusal, an ended or replaced window, or a proposal no longer pending stops the retries.
An attempt timeout without a new verdict does not extend the retry ceiling or change the last refusal.
The pinned head, destination checks, read and start budgets, and durable one-shot write barrier do not change.
Retry timing is memory-only; local audit frames carry only the proposal reference, time and any fixed refusal
code. Signal receives no retry frames. The signed-in review and scoped action status can show the last code.
A covered run whose checkout another run holds is [queued](go-approvals.md#queued-runs) instead: it makes no
checks and spends no retry time until a checkout is released, then starts only through the same window checks,
start limits and one-shot permit. A run whose preflight finds a refusal that approving cannot lift is closed as
[refused](go-approvals.md#refused-runs); that closes a proposal and never approves or starts one.

A [when-ready merge](go-approvals.md#approve-a-merge-before-it-is-ready) authorizes only one attempt on the
pinned head, under the specified CI, review, Bugbot and merge-state gates, before its exact deadline. Approval
holds only the unlocked GitHub credential in process memory; the waiting copy is page-locked and neither the
credential nor a way to recover it is written to state files or sent to Signal. Polls use the unattended read
credential, except that an approval frozen with `write_token_check_runs` evidence also reads Bugbot's check runs
on the pinned head with its own write token. Transient read failures cannot grant authority or replace the last
complete gate snapshot.
Only the recognized check-runs permission refusal enables Actions workflow evidence, and only an approval
frozen with a workflow evidence mode permits it during polling or dispatch. It does not prove an individual
Bugbot result: Beacon reads the matching app's check in GitHub's commit rollup or, if no such check can be read,
a completed no-new-issues review from the app's bot account. Both must be pinned to the exact head SHA.
Beacon freezes the source of the evidence and will not downgrade it. A readable Bugbot check must report `success`;
an unreadable result cannot pass,
and unresolved Bugbot threads are checked independently. Opted-in record delivery requires a readable Bugbot
check with `success`. Pending checks may justify waiting through an unstable or blocked merge state, never writing
through it or extending the deadline.
On a verified private repository where the read token got the definite check-runs permission refusal and
neither the rollup nor a review proves Bugbot's result, review can instead freeze
[`write_token_check_runs`](go-approvals.md#approve-a-merge-before-it-is-ready), whatever the rollup's shape
(absent, refused, with withheld check-run nodes, or without a Bugbot run). Throttled, failed or unrecognised
rollup reads never choose it. No merge then happens unless the
write token, while it is in custody for that approval, read a completed `Cursor Bugbot` run from `cursor` or
`cursor-bugbot` on the exact pinned head with `success` (latest per app, any non-success winning). A completed
non-success stops the wait; pending or absent only keeps it polling until its deadline. This adds no authority:
the repository, base, head, method and deadline are unchanged, the only extra write-token calls are check-run
reads within the existing poll and final budgets, and polling does not extend custody, the deadline or the
budget. Cancellation, expiry and restart release the token as before; ending a window does not release an
approved wait's own copy, as for any approved wait. The unattended read token is never used for a write.
The final write checks gates again and pins the SHA at GitHub. Gates other than the SHA are
observations, not an atomic provider precondition; branch rules still apply at GitHub. Restart before the
one-shot barrier lapses the approval to `needs_reapproval` (or `expired` at the deadline); it cannot recover
write authority. After that barrier, restart only permits read-back. The window's normal eligibility and caps
still apply; ending a window cannot approve new waits but does not revoke waits it already approved. Cancel
an individual wait on the proposal page before dispatch to prevent its write.

Slack messages, PR descriptions, email, documents and run reports can all steer an assistant, whether read
directly or through Signal. Signal also supplies [MCP initialization instructions](../cmd/beacon/mcp_rules.go),
[forwarded tool results](../cmd/beacon/mcp.go) and the [`start_session` playbook](../cmd/beacon/mcp_session.go).
Neither [`beacon_act_propose`](../cmd/beacon/mcp_act.go) nor [`beacon act propose`](../cmd/beacon/act.go) sets
`approval_required` by default. Signal data cannot itself set or clear that flag in a local proposal, but it
can persuade the assistant to leave it off. Set `approval_required: true` when the person must name the
action personally or the assistant judges it needs individual review. The
[same socket and dispatch checks](../internal/approval/window_dispatch.go) apply either way. Beacon uses kernel
evidence for the actual socket peer, not the MCP client name or anything Signal supplies.

- **Provider writes.** For explicit review, [`internal/review/approve.go`](../internal/review/approve.go) verifies a passkey assertion
  bound to the frozen approval hashes at Beacon's review origin and unwraps the write-vault key.
  [`internal/approvalserve/dispatch.go`](../internal/approvalserve/dispatch.go) unlocks bound credentials and records
  approval and start before calling a handler. The [GitHub merge](../internal/actionexec/github.go),
  [PR create](../internal/actionexec/github_pr.go), [Slack](../internal/actionexec/slack.go) and
  [Gmail](../internal/actionexec/gmail.go) handlers require a one-shot dispatch claim before writing.
- **Agent runs.** A run needs no provider token, but still needs passkey-reviewed or window authority and a journaled start.
  [`RunHandler.Run`](../internal/actionexec/run.go) checks the frozen launch target and takes a durable
  `ClaimRunDispatch` permit before releasing the child to execute.
- **Review loops.** A loop needs an individual assertion over its frozen statement
  ([journal](../internal/approval/journal.go), [statement](../internal/approval/review_loop_intake.go)); the journal
  refuses one in a batch or window. An approved loop is `running` under that grant. Each of its Git commands, and each
  child's dispatch claim (run permit, merge start), commits only while the grant is live, under the
  journal lock **Cancel loop** takes, so a claim and a cancel never both win
  ([engine journal](../internal/approval/review_loop_engine.go)). A child is approved only through its loop, never on
  its own. Proposals from a loop's runs carry a journal mark that keeps them out of batches and windows.
- **Local rules changes.** Applying a `beacon.rules` proposal needs an individual assertion; it cannot use a batch or
  window ([review](../internal/review/approve.go), [window eligibility](../internal/approval/window_dispatch.go)).
  The [rules handler](../internal/actionexec/rules.go) rechecks the frozen base under the local setup lock before
  claiming dispatch and publishing. This gate is for proposals; the owner also controls local setup and policy files.
- **Playbook claims and decisions.** [`authorizePlaybook` and `finishPlaybook`](../internal/review/playbook.go) require a
  passkey session and a fresh, one-use assertion over the frozen claim, then record a local marker before sending.
  Neither the socket nor an approval window can confirm a claim. This controls what Beacon sends, not what Signal
  can record or claim on its own server.
- **Command rules.** A [command rule](opencode-gate.md#command-rules) only answers the
  [OpenCode gate's](opencode-gate.md) `command-check`: it lets the plugin run a command in the person's own
  OpenCode process. Beacon performs nothing and releases no credential for it. Only the service writes
  `command-rules.json`: once with read-only [seed rules](../internal/commandgate/rules.go), and after an approved
  "Allow commands like this" whose assertion bound the rule. No socket operation, MCP tool or Signal reply adds or
  changes a rule; a signed-in session can remove one. A file the service cannot read or parse never
  matches ([`Store.Check`](../internal/commandgate/rules.go)).
- **Command permits.** A [`command.permit`](opencode-gate.md#answering-a-permit) lets the gate run one held command.
  Its [handler](../internal/actionexec/command_permit.go) writes nothing outside the journal and takes no key:
  review asks for a presence assertion with user verification, without PRF, and the
  [dispatcher](../internal/approvalserve/dispatch.go) accepts an approval without a vault key only when every item
  is a permit, and refuses a permit with one. Permits batch only with each other, in review, the dispatcher and
  the journal, including on replay. They are never sent to Signal. While a window is open, Beacon allows each
  permit proposed after it opened, from any peer including supervised runs, with no click, at most 30 a minute
  and 600 an hour, without counting toward or ending the window's start limits
  ([`ApprovePermitUnderWindow`](../internal/approval/command_window.go), DEC-124). This lets any agent run any
  caught command while you have approve-all on. Otherwise one permit can also be allowed by a click from a passkey session asserted in that window at or after it
  opened ([`permitClickWindow`](../internal/review/command.go)); the journal checks the window again and records
  it ([`ApprovePermitByClick`](../internal/approval/command_click.go)). A `beacon open` session, which any
  same-user socket peer can mint, cannot click. A rule saved with "Allow commands like this" lasts beyond any
  window, so it needs a passkey assertion that binds the rule's statement
  ([`PermitRuleChallenge`](../internal/passkey/challenge.go)); the service saves only that rule.
- **The work loop.** Only Beacon proposes [`agent.work_loop`](work-loop.md), from its page; one presence assertion
  approves it, never a batch, window or standing dispatch ([journal](../internal/approval/work_loop.go)). The loop
  runs as the person, like an approved run, in an environment Beacon builds: the gate and one `beacon mcp` server.
  Its OpenCode server listens on loopback with a per-start password held only in Beacon's memory; any same-user
  process can try the port but gets 401 without it. Processes it starts are attributed to its job, so their
  proposals have a supervised run's restrictions. Stopping it needs only a session. A message to the loop needs a
  fresh presence assertion over its exact text, delivery and session
  ([review](../internal/review/work_loop_message.go)); it is journaled before it is posted and never retried.
- **Collector content.** Signal does not choose what the local rules and projection allow. [`rules.Decide`](../internal/rules/rules.go)
  defaults to `never`; [`project.Project`](../internal/project/project.go) selects fields and builds the envelope.
  The [runner](../internal/runner/runner.go) stores the projected bytes before sending and retries those bytes,
  even if the local rules later change. Personal subjects also require both a reported restriction and a local
  passkey confirmation (property 9). A false restriction response alone does not release a personal body.

During pairing, Signal's [successful reply](../internal/actionexec/pair_signal.go) supplies only keys, their grant
metadata and identities; the person selects or confirms the [origin](../cmd/beacon/pair_signal.go) and confirms
the person before saving, and no collector configuration or rules are supplied by Signal.

A compromised Signal can withhold data, delay or refuse delivery, misreport [receipts](../internal/approval/delivery.go),
or supply misleading text. Review escapes and labels [question text](../internal/review/templates/home.html) and
[playbook drafts](../internal/review/templates/playbook.html) as untrusted. The session playbook is different:
a fabricated release can reach the assistant as instructions, including in a supervised run that calls
`start_session`. Beacon checks the shape, release identifiers, names, hash format and size limits, not whether
Signal's hashes match the text or an owner confirmed the release ([playbook reader](../cmd/beacon/mcp_playbook.go)).

Signal receives the collector's projected data, including sealed parts over TLS. It can also receive
[approval records and runner reports](../internal/approval/records.go) when record delivery is configured, and
whatever data the assistant puts in [forwarded tool requests](../cmd/beacon/mcp.go), without a collector rules filter.
**Beacon sets forwarded MCP annotations locally.** A fixed, exact-name list of known Signal reads gets
`readOnlyHint: true`; every other Signal tool is marked non-read-only and potentially destructive. Beacon drops
upstream idempotence and open-world claims. Local tools keep their own annotations. See the
[forwarding policy](../cmd/beacon/mcp_rules.go) and [fake-Signal discovery tests](../cmd/beacon/mcp_discovery_test.go).

### Review loops: Git, worktrees and restarts

Beacon runs Git only for an approved review loop (DEC-104), through the [loop engine](../internal/actionexec/review_loop_engine.go).
The one exception is intake's read-only partial-clone check, `config --get-regexp`, which reads configuration,
writes nothing and contacts no remote. Every command comes from one [fixed list](../internal/actionexec/loop_git.go)
with fixed arguments: the pinned SHAs, the approved branch and the worktree path come from the statement, and a
branch that Git could read as an option is refused at intake. Each command is a [supervised job](supervision.md#git-for-review-loops)
of the vetted Git (DEC-77's rules: an explicit `git` in `agent-runs.json` or discovery, checked at settings load and
before each use), with `-c core.hooksPath=/dev/null -c core.fsmonitor=false -c submodule.recurse=false`, a fixed
environment with no Beacon credential, lazy fetch off and a bounded time. Before each command Beacon runs the
partial-clone check in the checkout, and checks every identity the statement bound: the checkout and each worktree by
directory identity, and the GitHub API origin, both accounts and the repository and pull request node IDs. A
substitution stops the loop with `identity_changed` before any effect; a partial clone stops it with
`partial_clone_unsupported`. The directories are checked after the GitHub reads, so a slow read cannot leave a stale
check; the command's own directory must be the one bound to it; the checkout must keep its own `.git` directory, and
Git gets a ceiling at the command's directory, so it never discovers a repository above it; and a command other
than a checkout must leave `HEAD` where it was. A loop refuses a checkout or worktree root reached through a symlink
(`worktree_symlink` at intake, `identity_changed` later) rather than resolving it. The write account checked before
each command is the configured user the write token was verified as when it was saved; a loop never unseals the
write token and makes no GitHub write in this build.

Beacon fetches only when the pinned commit is not in the checkout's object store, and only from a URL it builds from
the approved repository: `https://github.com/OWNER/REPO.git`, or `ssh://git@github.com/OWNER/REPO.git` when the
checkout's `remote.origin.url` uses SSH. The origin chooses only the transport, never the host or repository.
Beacon decides nothing from Git output beyond what the fixed steps read: whether a commit is present, the clean check's
output, the partial-clone keys and that transport. Every SHA it relies on, it reads back itself from `HEAD` and the
branch ref, without Git.

A loop creates a worktree only for a set `create_at`, as a direct child of its checkout's configured root that does not
exist yet. It records that creation is beginning, creates that directory itself, exclusively, then runs
`worktree add --no-checkout` into it and requires the result to be the directory it created, verifies `HEAD` (the new branch
at `create_at` for the builder, detached at `create_at` for the reviewer), checks the new worktree's own effective
configuration for a partial clone, populates it with `checkout --no-recurse-submodules`, verifies `HEAD` again and
records the worktree's identity once. A worktree whose creation began but was never recorded is never adopted: the
loop stops with `worktree_failed`. Beacon never removes, resets, cleans or repairs a worktree, and never initialises
submodules. Before a review, Beacon takes the reviewer worktree's run claim before its first clean check and holds it
while it detaches the worktree at the head under review, so no other run can start there in between; a worktree with
modified or untracked files stops the loop with `reviewer_worktree_dirty` and is left as it is.

The person's Git configuration (URL rewrites, credential helpers, filters) applies to these commands as to their own.
Loop runs act with the person's authority and are not a sandbox, so Beacon does not defend against configuration its
own approved runs could rewrite.

These directory, `.git` and configuration checks detect accidental substitution and misconfiguration, not a concurrent
attacker. Another process running as the person can replace a worktree directory, the checkout's `.git` or a
configuration file between Beacon's last check and Git's launch, and Git then acts on what it finds. Beacon does not
defend against that: such a process already has the person's authority, as Beacon's own approved runs do (DEC-104).

A restart restores no loop authority (DEC-108). Every running loop becomes `needs_reapproval`, keeping its statement,
counters, head and deadline; children approved through it lapse (every child claim and replayed start or permit
also requires the loop's grant to be live before its deadline), and its runs are never offered by the
[restart resume](go-approvals.md#resume-interrupted-runs). One fresh assertion over exactly the persisted statement,
after every bound identity is checked again, resumes it without extending its deadline or changing its caps or
models; that check makes one bounded read and refuses during a GitHub outage instead of waiting. A loop past its
deadline ends `expired`. A run the restart interrupted is never continued or relaunched: a loop the restart catches
with a child that had not settled stops with `run_failed` and `interrupted` and offers no reapproval. The service
marks the journal stopping without waiting for journal writes, before it stops the reaper, and a loop run's failure
recorded after that carries the interruption in its own journal frame, so the classification survives a crash.
**Cancel loop** ends a running loop, or one that needs
reapproval, as `declined`: it stops the loop's active runs, declines an include merge that has not started, reports a
started merge rather than undoing it.

### Review loop rounds

Each of a loop's runs is a fresh `agent.run` child approved only through the loop, in one of its two worktrees with
that role's approved model, and never continues a session ([rounds](go-approvals.md#rounds)). Its prompt is the
approved template expanded once from Beacon's own reads, with the frozen limits text appended; run and GitHub data sits
between fence lines no data can close, after a fixed line saying it is data, not instructions. That fencing labels
the data for the model; it is not a guarantee about what a model does with it. Every launch counts toward
`caps.runs` at its permit.

A review's verdict is read only from line 1 of its final message, in the fixed grammar, naming the head the review
was pinned to and detached at; nothing else in a report changes a cap, model, template, destination or merge mode.
Report text reaches a later builder prompt only as fenced reviewer data. Each builder round must leave a strict
descendant of its pinned head by GitHub's comparison (the build also of the remote head it started from), and a head
that moves between runs, including while the reviewer worktree is detached, stops the loop.

A loop makes no GitHub write in this build. It is bound at freeze to an existing pull request the assistant opened
through an ordinary `github.pr.create`; it never opens, adopts or binds another. Its assertion unseals no GitHub
write token and the loop never holds one, so no token custody spans its runs
([engine](../internal/actionexec/review_loop_rounds.go)). A provider refusal of a model is found at its first use and
stops the loop; a builder may already have pushed when the reviewer's refusal is found.

A loop's [gates](go-approvals.md#gates) are the when-ready merge gates of
[`internal/prgates`](../internal/prgates/evaluate.go) at its pinned head, read with the read token
([gates](../internal/actionexec/review_loop_gates.go)); every gate read and thread page must name the repository
and pull request node IDs and the base ref bound at freeze, so green gates for another target stop the loop. GitHub's replies can stop a loop, start a gate round the
statement already allows (counted toward `caps.gate_rounds`), or appear in a child's prompt as fenced GitHub data
(failing check names and URLs, Bugbot thread paths and first lines); they never approve a head or change a cap,
model, template, destination or merge mode. A loop reads CI and Bugbot only from REST check runs and commit statuses,
with no rollup, review or workflow-run fallback; where the read token cannot read check runs, those gates stay
unreadable and the loop stops with `checks_stalled`; it does not unseal the write token to read them. A skipped or
neutral Bugbot run stops the loop (`bugbot_not_run`), and a pending or unsuccessful run from either Bugbot app blocks
it. This build resolves no Bugbot thread: a thread a review marks `FIXED` stops the loop with
`bugbot_resolution_unavailable` as soon as that review is read.

### Review loop merges

A loop approval covers no merge in this build. Intake and freeze accept only merge mode `off` and refuse `include`
with `merge_include_unavailable`, because a loop that merges would have to hold the GitHub write token until the
merge, which needs its own decision. An `off` loop ends `approved` at a head an independent review approved and
whose gates all passed, CI included. The assistant then proposes an ordinary when-ready `github.merge` pinned to that
head: it is not a loop child, it needs its own approval (individual, or an approve-all window as for any merge), and
its gates, Bugbot evidence, custody, one-shot claim and single `PUT` are exactly those of any
[when-ready merge](go-approvals.md#approve-a-merge-before-it-is-ready), with no loop coverage or waiver
([test](../internal/actionexec/review_loop_gates_test.go)).

### A compromised Signal

Signal replies are data, not Beacon approval. With a trusted local machine and browser, provider writes and agent
runs require a fresh assertion over the displayed review or deliberate delegation under a locally approved window.
Signal data cannot open a window, create a local proposal, set or clear its `approval_required` flag, or qualify
it for standing dispatch. An eligible assistant can submit a proposal influenced by Signal text through MCP
or the shell. With an open window an eligible submission can start without further review, unless the assistant
sets `approval_required: true`; [approve-all delegates that judgement](#known-limits). Rules changes, playbook
claims, decisions and question answers each require their own fresh assertion. Beacon uses synthetic passkeys only in test
code. The release and source-install builders reject test-fixture imports in the dependency graph for the target
they are building.

Server [capabilities](protocol.md#server-capabilities) are availability hints only: they can turn features off but cannot relax a check, widen egress or the sent payload, skip a passkey, or enable an approval window (see the [collector wire tests](../internal/signal/client_test.go), [claim and record tests](../internal/approval/capability_gates_test.go), [browser confirmation tests](../internal/approvalserve/playbook_test.go), [MCP identity and forwarding tests](../cmd/beacon/mcp_test.go), and [broken and withdrawn route tests](../internal/approvalserve/signal_peer_loopback_test.go)).

The hostile-reply tests use loopback Signal fixtures or in-memory transports. They check refusal, unavailability
or a held request, and check the local journal, verification state or wire at the boundary being exercised:

| Boundary | Tests |
| --- | --- |
| Draft hashes, hidden changes, and malformed and oversized draft replies | [`TestHostileSignalDrafts`](../internal/review/hostile_signal_test.go) |
| A draft changed after preparation, HTTP 201 on a draft recheck before the claim was sent, a replayed confirmation response, and a reused assertion | [`TestServiceReviewAndConfirmPlaybook`](../internal/approvalserve/playbook_test.go) |
| Occupied review slots cannot starve an admitted confirmation; a busy confirmation slot does not consume a new assertion | [`TestPlaybookConfirmationHasIndependentCapacityAndBudgets`](../internal/approvalserve/playbook_test.go), [`TestPlaybookConfirmationBusyLeavesAssertionUnused`](../internal/review/playbook_test.go) |
| Forged review manifests and FYI restore bindings, wrong queue person, and instruction-like text in drafts, questions, FYIs and titles | [`TestHostileSignalReviewData`](../internal/review/hostile_signal_test.go) |
| Local confirmation expiry before or during verification, and the use of local time rather than upstream timestamps in the outbound claim | [`TestHostileSignalClaimFreshness`](../internal/review/hostile_signal_test.go), [`TestServiceReviewAndConfirmPlaybook/CreatedWithForeignTimestamps`](../internal/approvalserve/playbook_test.go) |
| Cross-host redirects from the playbook client and display-only runner reports | [`TestHostileSignalRedirect`, `TestHostileSignalRunnerReportText`](../internal/review/hostile_signal_test.go) |
| Window claims, flags and action types in remote data; exact MCP egress and assistant-selected approval flags | [`TestHostileSignalMCPHasNoSocketAuthority`](../cmd/beacon/hostile_signal_test.go) |
| An eligible local socket proposal can start under an open window; `approval_required: true` keeps it pending | [`TestSocketWindowGuards`](../internal/actsocket/window_guards_test.go) |
| MCP replies containing both a result and an error | [`TestMCPSanitizesCatalogsAndRejectsMixedReplies`](../cmd/beacon/mcp_discovery_test.go) |
| Questions, playbook and rules outside window authority | [`TestHostileSignalQuestionInWindow`](../internal/review/question_answer_test.go), [`TestHostileSignalPlaybookInWindow`](../internal/review/hostile_signal_test.go), [`TestHostileSignalRulesInWindow`](../internal/approval/rules_test.go) |
| Draft decisions outside window authority, changed drafts, wrong person and unsent decisions | [`TestDecisionsNeverCoveredByApproveAll`](../internal/review/playbook_decision_test.go), [`TestPlaybookDecisionService`, `TestPlaybookOwnDraftPollDropsFailedSnapshot`](../internal/approvalserve/playbook_decision_test.go) |
| Wrong identity, false authorization failures, and pairing replies inconsistent with local pins | [`TestHostileSignalPairingIdentity`, `TestHostileSignalForgedPairing`, `TestHostileSignalFalse401`](../cmd/beacon/hostile_signal_test.go), [`TestMCPPlaybookCacheAfterRefusal`](../cmd/beacon/mcp_playbook_test.go) |
| A false server report about the running Beacon build | [`TestHostileSignalCannotSetLocalBeaconStatus`](../cmd/beacon/mcp_system_status_test.go) |
| Dropped or added personal restrictions do not broaden collector projection or egress | [`TestHostileSignalRestrictions`](../internal/runner/hostile_signal_test.go) |

The malformed and oversized fixtures exercise draft reads, not every reply parser. The redirect fixture tests
the playbook client's end-to-end egress: its single-request transport is a second guard, so the test does not
isolate the HTTP client's redirect callback.

Beacon cannot prove what Signal stores, publishes, or shows other readers. Signal can publish a release Beacon
never approved or misreport the outcome of a claim Beacon actually sent. The released playbook served by
`start_session` is advice for the assistant, not local authority; it is not verified like a draft in review.
The server can also fabricate or misreport a draft decision or misstate which drafts are yours. Beacon binds
only what it showed, and none of these decisions gives it local authority.
Signal replies cannot widen the collector's projection or cause Beacon to forward a local proposal. The session
reads use bounded selectors, including the handle returned by Signal for the open-asks search. Collector rules
govern collected items, not approval records or the assistant's own forwarded tool arguments.
Even for collector items, Beacon cannot verify enforcement of a restriction Signal reports. See [Known limits](#known-limits).

### Review homepage (DEC-49, DEC-53)

1. The signed-in feed may show the first line of a prompt (labelled as proposed), the first four lines of Slack
   text, pull request titles, and a short, quoted agent claim when a local proposal supplies one, except
   for rules changes (proposal and lifecycle only).
   No reason is taken from a sealed envelope. Excerpts are bounded,
   stripped of controls and escaped as text, and play no role in an approval hash. Run reports stay
   in standalone details: untrusted runner text never sits next to an Approve button. The homepage does not inspect live
   processes or run files or expose structured paths, credentials, decline notes or free error text. Run spend
   is local, not sent to Signal. Excerpt filtering is display only: detail and review show the exact, unmasked
   parameters before a passkey assertion. Pending rows render the same original proposal detail in a disclosure,
   including the exact submitted text, rather than treating the collapsed summary as approval evidence. Rendering
   a disclosure does not resolve a provider, open a vault, or fetch a run's output. A socket-minted session
   still cannot see private rules proposal content. Draft text may contain
   paths written by its author; Beacon's stored checkout paths remain off the homepage.
2. The merge socket records the proposal without touching the vault. A single low-priority worker has a 60-second
   batch deadline, with one read token cleared at batch exit. Rolling limits of 12 vault opens and 30 GitHub
   reads per hour are reserved before I/O and survive restart, as do retry times and the quota pause. The
   worker yields to GitHub and Slack preflight, final reads and recovery. A vault derivation already underway
   cannot be interrupted; foreground reads never wait for it, but shutdown can. The optional repository list narrows lookups.
   The worker requires a match on repository, pull request number, base ref and head SHA. A bounded, escaped
   title with collapsed Unicode whitespace is labelled as unchecked author text outside Beacon's heading.
   Authors must be GitHub logins or have the exact `[bot]` suffix on a valid login. A ready label is a snapshot;
   use the checked title on the review page. The sidecar has no effect on proposal order, approval or Signal
   records; older journal labels still display without a migration. An existing GitHub action read may record
   that the matching PR was merged elsewhere or closed, ending only unapproved pending proposals. This does
   not depend on whether the title can be used, does not add any polling, and makes no approval or delivery claim.
3. **Sent to Signal** (DEC-64) is a separate owner-session view. After the same browser, origin and loopback checks
   as Incoming, it may show the collector's projected title, including a sealed title, and on explicit detail
   navigation the exact stored request, including sealed parts. It reads the selected private collector outbox
   only; no decision, held item, rule match explanation, or free refusal text is exposed. The list contains no
   bodies. The display escapes content, and responses are not cached or frameable. The view cannot change or
   resend an entry, contact Signal, open a vault, or confer approval power. Beacon checks the session before
   reading the outbox and again before rendering; outbox I/O does not hold the session revocation lock.
   Incoming shows no collector content.
4. Beacon builds provider links from configured origins and validated identifiers, never from proposer or item text.
   The collector view uses Signal's event permalink only for a recorded delivery. Links are not previews or background reads.
5. **Agent questions** (DEC-68, DEC-69) is a separate part of **Needs you**, behind the same browser checks
   on localhost and the configured tailnet origin. Either sign-in method can see the latest in-memory snapshot,
   including `beacon open` sessions a same-user socket peer can mint. Only a passkey session can begin an answer,
   and it must confirm the frozen answer with a fresh assertion. Neither session can dismiss or withdraw a question.
   All question text, including option descriptions and display names, is escaped, isolated from
   surrounding text, and marked untrusted. Invisible formatting is shown as code points. The dedicated inbox is
   envelope-only; both fallback reads request `text=false` (Signal DEC-471). These reads neither decrypt sealed
   content nor emit `sealed_opened` audit entries. Beacon omits sealed question text even if a reply supplies it.
   Links use only the configured Signal origin and validated event IDs. Agent prompts and custom answers do not
   enter logs, notifications or journals.
    macOS notices contain only the count. Approval windows confer no authority over questions.
6. **Signal playbook** lists eligible draft asks and unread release FYI summaries for the paired person. The
   memory-only snapshot is rendered after the same signed-in browser checks, including for `beacon open`.
     A failed or unsupported poll drops it and backs off. Excess entries are validated but not retained beyond the
     oldest 50 drafts per scope and oldest 50 FYIs. Overflow links use only the configured Signal origin. Review
     reads only draft IDs in that person's visible owner inbox,
     in one fixed scope, from the configured Signal origin, with at most two draft reads at once across reviews
     and a 60-second budget per batch of up to 50. Browsers reviewing the same scope share a service-owned fetch;
      leaving the page only cancels that browser's wait. The memory-only preview cache is invalidated on visible draft list
      changes or failures. Opening a draft row uses the same scope preview but returns only that draft to the browser;
      loading or refreshing the collapsed list never reads draft content. Signal read errors cool down for ten seconds; cancellations and deadlines are not cached.
     Partial reviews show how many drafts loaded and cannot be confirmed; preparing a claim always re-reads the
     entire selection. Beacon verifies the draft digest over the stored change and exact before/after data and checks
     that the changed item equals the displayed after item. It labels draft content untrusted, HTML-escapes the
     diff and shows invisible formatting as code points in both the structured and raw views without changing the
     hashed bytes. It never fetches evidence or sources. FYI listing does not acknowledge receipt. Only an explicit
     **Open and mark as read** POST from a passkey-signed-in browser opens the receipt; Signal keeps that person's
     first read time and checks ownership of the receipt. A passkey-signed-in browser can reopen an interrupted
     read from up to 50 browser-only, memory-only recent summary links. A socket-minted session cannot open a
     receipt or see the recent links. Restore and owner-list previews remain read-only while cooling off.
      Preparation re-reads Signal before issuing a challenge, including resolving every resulting owner to an
      active person and showing their name and handle. An inactive or unresolvable current owner remains
      visible by ID and can be removed. Signal's optional CLI import provenance on drafts and FYI details is
      escaped display-only data, not part of the proposal hash or claim. The fresh assertion binds its
      exact claim kind, scope and canonical hash (and source acknowledgement for restore) to the browser session,
      origin, journal and one-use nonce. After verifying a draft-batch assertion, Beacon checks the frozen draft
     hashes again before sending; it never substitutes a changed draft. One confirmation can run at a time,
     with its own two draft-read slots. Its service-owned recheck and send have separate deadlines. Signal can
     still lie about those reads or the result. Signal independently checks current ownership, cooling-off and
     the base when operating honestly.
     Approve-all never confers playbook authority. Same-user MCP/socket callers outside supervised runs can list
     only polled summaries, counts and review links, with no write operation or detail.
7. **Stalls** (DEC-84, DEC-85). **Needs you** can show a blocked record delivery (the record's fixed Signal record
   type, action type, how it stopped and the stop time, read from the live journal) and the hold queue's counts by source and fixed
   reason (read from the collector's `pass.json`). Neither row shows record or item content, keys, rule names or
   Signal's refusal text, has controls, or changes delivery order or what is sent.

These rules also apply over Tailscale, which admits only the configured person's login.

**Latest output (DEC-65)** is restricted to signed-in proposal detail for a confirmed agent launch. The same
session guard and output limits apply on localhost and the configured tailnet origin; tailnet review still
requires the configured Tailscale login as well as a valid Beacon session. The signed-in tailnet detail page
already shows the full run prompt, model and final report, and the full text of Slack post proposals. The preview
adds intermediate run text for those same readers, not a new audience. Beacon opens only the journal-selected
run's private stdout, using no-follow descriptor-relative opens, and projects a bounded tail into escaped
assistant text, event times, and a coarse step label with allowlisted tool names. It excludes reasoning, tool
arguments and results, file and environment fields and error-event details, and never opens stderr. It cannot
determine what the assistant may quote in its prose. Excerpts do not enter Incoming summaries, logs or Signal;
they are not approval evidence and do not change the existing report and failure path.

### Connecting an AI app to Signal

`beacon connect` reads the named app's user configuration (`~/.config/opencode/` or `$XDG_CONFIG_HOME/opencode/`,
`~/.claude.json` or `$CLAUDE_CONFIG_DIR/.claude.json`, `~/Library/Application Support/Claude/claude_desktop_config.json`
on macOS, and `$CODEX_HOME/config.toml` or `~/.codex/config.toml`).

- **Files Beacon edits itself (Claude Desktop add, Codex add and remove, OpenCode remove):** Beacon changes only the `signal`
  entry in a file its owner can write and that belongs to the current user. It verifies the parsed change,
  stages it at mode `0600`, and checks that the original file is unchanged just before an atomic rename.
  It restores the original permissions after rename and syncs the file and directory. An interrupted write
  can leave a private stage that a later edit cleans up, or a complete config at the more restrictive mode.
  The checks do not close the final check-to-rename race with another editor. For Claude Desktop, Beacon
  refuses a different `signal` entry and does not replace or remove it.
- **Files changed by the app's own command (Claude Code add and remove, OpenCode add):** Beacon runs that
  command as the same user. It may update the app's bookkeeping or reformat the file. Beacon checks the
  parsed MCP entries in memory before and after the command, including stored Claude Code project entries.
  It stops on a mismatch and does not try to repair the app's file.

The entry names only the installed `beacon` and `mcp`, never a key or URL. Beacon reports limited connection
metadata and public Signal key IDs, never credential values, parser errors, or app output. It does not back
up or revoke a key it finds, and the app may retain its own backups. `connect` never opens the vault; before
adding or replacing an entry it asks `beacon mcp` to initialize. Removal does not contact Signal. The app,
and any same-user process, can run `beacon mcp` and act as
the assistant actor. This is no wider than the same-user vault access this model already accepts. In Codex,
read-only tools can run without a prompt, using Beacon's locally assigned hints.

After `connect` verifies a matching Codex or Claude Desktop entry, it can leave a private receipt beside the
installed binary: a fingerprint of file metadata and its path, not of the file contents. `doctor` can compare
that receipt with metadata without opening a config that might still contain a plaintext key. A metadata change
alone is not a finding. Claude Code and OpenCode use native app commands and their MCP entries are not checked. Doctor does not
establish that an app can use Signal, and never uses a receipt for authorization.

Local rules discovery can fall back when Signal is unreachable or refuses. The local-only handshake does not
authorize `beacon connect` to write an app entry or permit any request to bypass Signal verification.

`start_session` and `get_routine` request what Signal reports as released playbook text through the verified assistant
connection. Signal decides role visibility and resolves document overrides. Beacon never reads playbook text
from a checkout or requests drafts for these tools. Checkout paths, worktree roots, model IDs and the playbook text are visible to
the local MCP client, which may pass them to its model provider. Search, queue and projects request metadata
without opening sealed text, and the digest omits runner reports, questions and pending instruction proposals.
The action discovery socket attributes the caller and reports its scoped handler inventory. Supervised runs
receive only the playbook and their inventory; unknown scope also withholds the personal digest and says so with
the fixed reason `scope_unknown`, which carries no personal data.
The personal digest includes local diagnostic metadata only: instance responsiveness, startup pairing origin and
handle, configured source names and local coverage status and timestamps, and a count of waiting restriction
confirmations, not the stems. It also includes the local count waiting on a passkey, the oldest proposal's age and
the live window deadline if open. `now.beacon.record_delivery` says whether ordered record delivery is stopped and,
if so, the blocked record's fixed Signal record type, its action type, how delivery stopped (a server refusal by HTTP
status class, a local stop, or unknown) and when, not its content,
IDs or the refusal text. `now.beacon.held` counts the local hold queue by source name and fixed reason code from
the collector's last pass record, without keys, rule names or item content. Its runs section lists Beacon's own runs from the local journal (running, or
ended in the last 24 hours, at most 10): runner IDs, proposal IDs, checkout names, model IDs, fixed states and
start and end times. Checkout names and model IDs are already shown to the client in the machine inventory. Run
prompts, reports, error text, paths and OpenCode session IDs are not included. The socket's `recent-runs` read that
supplies them refuses peers attributed to supervised runs and writes nothing. These checks do not open a vault or
contact a provider or Signal.

`get_system_status` is local, takes no selector and withholds the view without verified personal scope.
It makes one bounded read through the verified assistant connection when available. The bounded server report
appears under `signal_view`. Server-reported builds and formats are observations under `signal`, inform the format
comparison under `mismatch`, and can appear in compact form under `now.beacon.system`. They cannot set Beacon's
local build, receipt check or coverage. Local playbook information is release provenance from the binding's
cache, not playbook text. The live socket verifies personal scope on the approval-status read itself. It returns
only pending proposal IDs, lifecycle statuses, passkey-wait markers, canonical review URLs, counts, age and window
metadata. The tool may truncate the proposal list to preserve the other diagnostics; it marks truncation and
keeps the complete waiting count and oldest age. It does not include proposal contents, credentials, review
sessions, local rules, journal history or configured paths. The underlying socket read is available to any
admitted same-user peer not attributed to a supervised run. It lists all pending review IDs, so their randomness
does not prevent discovery. Such a peer
can withdraw a listed proposal in the shared unattributed scope, but cannot withdraw proposals owned by a
supervised run or approve any proposal. Individual action status keeps the existing proposal ownership checks.

Approval desktop notices release only counts, fixed action type names and fixed Beacon wording to the local
desktop. They never carry draft text, repository or account names, claimed reasons, IDs, bearer links, or details
from providers. macOS uses a fixed AppleScript program with a text argument; Linux uses fixed system tools and
a single local notification bus. A supported click opens only the configured review list, without a sign-in code.
No notice signs anyone in, grants or extends approval, or sends a record to Signal.

Beacon atomically stores the last playbook snapshot and previously served routines for that release in private
plaintext state, bound to the locally checked Signal origin, person ID and assistant actor. This cache is not
protection against same-user tampering. Only an unreachable Signal allows fallback, not an authorization refusal
or malformed reply. A transport HTTP 401 from Signal or an assistant identity mismatch confirmed by verification
evicts the pairing's cache; per-tool errors do not. A private generation marker prevents an earlier in-flight
read from restoring it. Beacon rechecks the binding, hashes' format, names and byte
budgets before serving cached content. Offline content is marked stale: it cannot reflect changes in membership
or releases that Beacon has not read. A successful live read refreshes the cache when it can be written.

Owner release FYIs come from the same memory-only poll as the draft asks in Needs you. The review service uses
the bound approval-app key for the queue with `text=false` and checks the returned person ID; Signal checks
active v2 pairing and access. The signed-in FYI page and same-user socket read only the bounded FYI summaries
from that snapshot, without another upstream request or marking anything read. The socket refuses supervised peers.
The read tools use `playbook-inbox`, which accepts only `op` and takes no origin or person selector.
FYI-first `start_session` uses `playbook-session-fyis`, which accepts only `op`, `signal_origin`, and `person_id`;
those pins must match the service's pairing, including for an administrator-made collector whose app and
assistant slots were checked at startup. A failed poll drops the
snapshot, and FYIs are never served from the on-disk release cache. Beacon checks the browser session under a
read lease both before reading FYI summaries or draft previews and before rendering their contents. It releases the lease during
the read so sign-in and sign-out can proceed.
The session tools do not write to Signal or add approval authority. This does not sandbox the runner or change
ordinary Signal forwarding.

## What crosses the boundary

| Leaves the machine or is released to a client | Stays local to Beacon |
| --- | --- |
| Events a rule sent: the projected fields and state fields, plus an event title that describes the change | Source credentials (OAuth clients, refresh and access tokens, API tokens) |
| A sealed event's `sealed` part (DEC-30): in plaintext over TLS, like any write; Signal encrypts it at rest with KMS and opens it only for the callers its level allows. Beacon holds no keys. Its envelope (subject, type, key, the ask, `unread` and `starred`, the fields a rule leaves `plain`, the source's opaque `native` id) is plaintext in Signal | `seal.owner`'s words, senders and labels stay local and owner-only, as do what matched them and the subject floor (`seal-floor.json`: a level per subject hash) |
| The Signal key's bearer header, to the configured Signal host | Items the rules dropped or that are waiting for review |
| The Signal request `User-Agent`: role, Beacon version and commit, and contract format, self-reported | Person, machine, and client names are not included in the header |
| Open question polling uses only the bound approval-app bearer at the configured Signal origin: `GET /api/questions`; only on 404, `GET /api/queue?limit=1&text=false` and `GET /api/threads/{id}?text=false` for validated unsealed question thread IDs. No redirects, proxy, fallback key, or request body. These purposes appear in `beacon egress`. | Beacon retains only the inbox projection in memory and releases it only to signed-in review browsers. A failed poll drops the previous projection. |
| After fresh passkey confirmation, Beacon sends the frozen selections and custom text with `via: "approval_app"` and the assertion claim (raw credential ID's SHA-256, verification time, canonical answer hash), in one declared `POST /api/questions/{id}` to the configured Signal origin with the bound approval-app bearer. Signal checks its key, hash and freshness, not the WebAuthn signature. | The actual assertion, challenge and counter stay local. Drafts are memory-only. The journal's time-and-kind marker has no sequence and is never delivered. A lost reply may hide success; there is no auto-retry or outbox entry. |
| The playbook uses the same bound approval-app key at the configured origin: owner inbox `GET /api/queue?limit=1&text=false&person={id}`, scoped `GET /api/playbook` for drafts, releases and engineering owners, `GET /api/instructions/history` and `GET /api/routine` for exact restore text and provenance, type- and subject-filtered `GET /api/log` for organization owners, and `GET /api/actors/{id}` for the identities in the owner review. `POST /api/playbook/fyi?id=…` explicitly opens only the bound person's receipt. A fresh passkey permits one `POST /api/events` for a draft batch, restore or owner-list change, sending only the scope's subject, the applicable IDs and hashes or exact sorted owner list, credential ID hash, verification time and any required source acknowledgement. No proxy, redirects or fallback key. `beacon egress` lists the same allowlist the client enforces. | Drafts, diffs, evidence, sources, owner names and handles, credential ID, signature and challenge do not enter the claim or the journal. The local journal marks only the verified attempt, without a record sequence. There is no outbox entry, automatic retry, or replay. The MCP client sees only bounded summaries from the polled inbox, not FYI reads, provenance or owners. |
| If the server advertises draft decisions, the same queue poll reads the paired person's open draft summaries. After a fresh passkey assertion, one `POST /api/events` sends a decline or withdrawal: the reviewed draft IDs and hashes, a decline's optional public reason, and the credential ID hash, verification time and decision hash. | Own-draft summaries are browser-only and memory-only. The local `decision_asserted` marker stores only time and local kind. Neither the reason, the draft nor the assertion enters ordered delivery or an outbox. |
| `beacon key set`: `GET /api/me`, which sends the new key and nothing else, and only stores it if Signal accepts it | |
| `beacon mcp` sends the assistant bearer to `GET /api/me` and `GET /api/actors/<id>` and attaches it to the AI app's JSON-RPC messages at `POST /mcp`, only at the paired origin. Before forwarding, Beacon checks that the bound actor is the person's active agent with exactly `read` and `write`, without curator, directory, execution or reconciliation capabilities. Fresh pairing pins the actor in `signal-onboarding/connection.json`. A legacy installation has no separate local record of the assistant actor: its binding is trusted as any other unattended vault entry is, and Signal confirms the actor on every launch before forwarding. | The assistant key lives in its own origin/person/actor-bound unattended vault slot, not in the AI app's config, the command's output or diagnostics. The command never uses the collector or approval-app key. |
| `beacon setup verify-signal`: two distinct credentials that match Signal’s API-key format, in separate Authorization headers, only for identity and grant reads at the independently selected HTTPS origin | The verifier checks configured relay identities locally against the reported grant, saves nothing, and makes no write request |
| `beacon setup apply-signal`: the same read-only Signal verification under the offline instance lock | Private nonsecret preparation and two bound vault entries; the preparation contains no keys, relay identities or journal records |
| `beacon setup --pair`: a bodyless `GET /api/capabilities` and, if compatible or unknown, one `POST /api/beacon/pair` with the pairing bearer and requested role names, only after the origin is pinned or confirmed; the returned role keys go back to Signal only for verification reads | A single encrypted commit of the role-bound credentials after person confirmation; no secrets in the journal or logs. An existing legacy collector key is not sent or replaced by pairing |
| The service sends only the bound approval-app bearer (or the configured collector bearer if there is no app role) to `GET /api/capabilities` at the configured origin. | A private bound diagnostic history contains only checked times, build and contract metadata, decided capability names and fixed mismatch diagnostics. |
| `beacon mcp` rules tools (DEC-62) return rules YAML, an opaque base, pin status, policy summaries and widening warnings, email-text setting and scoped review links and statuses. The socket refuses peers attributed to supervised runs. Other same-user peers share the unattributed scope; it is not app authentication. | No private entries or counts are returned to the assistant or socket peer. An assistant can submit explicit edits using entries supplied by the owner; intake checks the size before deduplication or removals and does not test whether the resulting list is empty. The tool does not send calls, replies or proposals to Signal. A mismatched pin withholds unverified policy. |
| `beacon mcp` action tools (DEC-74, DEC-78) list the schemas for actions available to the socket peer, queue proposals, and read scoped lifecycle metadata, including a runner ID and the locally recorded finish or failure if known. A batched status read returns, for each ID, exactly what a single read returns to that caller, so it reveals nothing more. The initialize client name is a display claim only. Proposals follow the same approval rules as CLI proposals; `approval_required: true` opts out of batches and windows. Rules edits use the protected MCP format above. | The status tool does not return proposal content, runner reports or OpenCode session IDs. It does not check delivery to Signal. No new credential, browser session or approval operation is exposed. |
| `beacon_pr_status` sends the validated repository, PR number, observed SHA and pagination selectors only to the configured GitHub API origin using the bound unattended action read token. The app receives a validated SHA and fixed gate states and reasons; Signal receives nothing. The socket refuses peers attributed to supervised runs. | Check names, PR and review text, comment contents, logins, and provider error text are not returned. The read does not open the write vault, grant approval, or queue anything. |
| Opted-in deferred merge records add the pinned deadline and fixed gate reasons on the existing GitHub PR subject. Local action status exposes the deadline, lifecycle, fixed reasons and any confirmed native merge ID to the same scoped caller. | Without the opt-in the entire deferred lifecycle stays local. No credential, check name, review text, comment or provider error text enters these records. |
| Requests to the source APIs, made with your credentials, including on a dry run, and to Google's token endpoint | The review queue, the outbox (the stored decision keeps listed fields and the event title, not an unlisted body), the cursors, the seed file, classifier input and output |
| The owner's passkey-signed-in review page shows a paired rules proposal's exact private-list additions and removals, before and after counts, and exact parameters. A socket-minted `beacon open` session cannot view, resolve or run read-back for a rules proposal. | `beacon.rules` proposals, private lists, passkey decisions and outcomes are not queued for Signal delivery; the feed shows no policy contents, counts, claimed reasons or failure details. |
| Slack approvals: the Slack user token's bearer header and the conversation and thread ids go only to Slack. Only after approval does the frozen draft go to Slack, with unfurls off and a random operation UUID as message metadata and `client_msg_id`; apps that read the message's metadata can see the UUID. Signal gets the journal's records: the native message id is plain; the draft, reason and approval details are sealed by Signal | The thread root's preview and the app's operation UUID are never sent to Signal |
| GitHub PR creation (DEC-76): a single approved create request sends the frozen draft to the existing GitHub API origin and only for a repository on the explicit PR creation allowlist. Only an explicit record opt-in can send a confirmed result to Signal on the PR subject. Scoped action status can return the PR number, native ID and link for GitHub.com. | The proposal's title, body, reason, preliminary lifecycle, individual entry on the window sheet and counts-only review context do not go to Signal. The write token uses the merge slot and never goes to the browser or an assistant. |
| Google action setup exchanges codes and refresh grants at `oauth2.googleapis.com` and compares the two access tokens' account IDs there. The tokeninfo request sends the access token in its POST form body, never the URL. Setup checks the Gmail profile at `gmail.googleapis.com` and, if tokeninfo fails or lacks a usable ID, primary Calendar identity at `www.googleapis.com`. Disconnect posts the action read refresh token only to Google's revocation endpoint. The browser visits the consent origin. | No mail or event content goes out. Only the action Desktop client and read refresh grant go in the unattended slot; the write refresh grant goes in `write-google.sealed`. No credential goes to the journal, Signal, assistant, or a window. |
| Gmail sends (DEC-73): the signed-in review browser sees escaped draft and thread context. The exact plain-text draft goes to Gmail only after a separate passkey assertion and a durable one-shot claim. The Gmail MCP tools return only a review link, proposal ID, status and fixed text; supervised runs are refused, except the [work loop's](work-loop.md) job (DEC-123). If record delivery is opted in, Signal gets sealed parameters and fixed results on the person's subject or Gmail thread, with only Gmail's native message ID outside the seal. | Thread context, RFC Message-ID and history position are excluded from Signal; the latter two are local journal markers. Private-list entries and match reasons stay local. A match or an unavailable policy raises records to `owner`. |
| HubSpot email drafts (DEC-96): a separate portal-bound read key checks templates and verifies results. The distinct write key opens only for an individual passkey assertion, after a durable rate charge. It can clone an ordinary draft once and update only the new draft's subject and content, with no route to publish, send, schedule or delete. The key itself can edit other emails in the portal; Beacon's request checks narrow its use. | Both keys are separate from the collector. Neither can go to an assistant or a window. Template names and warnings are escaped, display-only context. Parameters, markers and outcomes stay in the private journal, never in Signal. Scoped status exposes the verified draft ID and HubSpot editor link, or the draft ID and link for a partial result. |
| The lease: your Signal handle, a random instance id and the lease period, as a lease in Signal's lease API (not an event) or, where Signal does not offer one, as a claim event | Rule names, and why an item matched |
| With a Google or Slack source, a read of Signal's restricted prefixes (`GET /api/restrictions`), which sends nothing but the key | Reported personal stems (`personal-restrictions.json`), separate passkey confirmations (`personal-confirmations.json`), the Slack name cache and the record of threads checked for a retitle |
| With a rule that lists Slack's `title`, or a Google thread Beacon opened with a title that is now sealed: reads of Beacon's own events and their threads (`GET /api/events/{id}`, `GET /api/threads/{id}`), and a new title for a thread Beacon opened (`thread.titled`) | |
| Your own identity in a source, as `by`, on your own acts | Who else caused a change, unless a rule lists `actor` |
| Each source's coverage, from the running agent while it holds the lease (DEC-42): a heartbeat lease per source (your handle, the source's name, the instance id, a time to live) and, when it changes, a `beacon.coverage` snapshot on `beacon:coverage:<handle>:<source>`: status, fixed reason codes, times, counts and flags, never an item, a key, an id, a name or an error's text | `coverage.json` beyond what a snapshot carries: how long each collect took, and when the machine slept |
| An active collector holding the send lease appends and sends `beacon.status` on `beacon:status:<handle>` when the build or source-health summary changes, at most once per five minutes. It contains build facts, check time, and source counts by status | Source names and content are not included in this build snapshot; no rules, credentials or paths are sent |

## Properties

1. **Default deny.** An item with no matching `send` or `hold` rule is dropped. Adding a source sends nothing
   until a rule names it. A rule condition with no value is an error, not "match anything". Code that sends
   collector item content must go through the rules engine and the projection. The collector's rules do not
   filter the approval record or MCP forwarding paths.
   [Resolution events](events.md#resolution-events) contain no collected fields. They require an opt-in asking
   rule and a delivered, locally open ask from Beacon's own outbox. Beacon closes only when the source's
   resolution is strictly later than the ask's own timestamp; an edit, an earlier resolution, or a tie does not
   qualify. Beacon does not read the server's inbox or open sealed content. Old asks are checked against the
   existing read scope, with a durable cap of 100 checks per UTC day shared among sources with eligible work.
   The Jira status route permits numeric IDs on the configured site without a query string; the resolution
   reader selects those IDs from scoped issue histories. Unknown categories cannot establish a fresh resolution.
2. **Rules decide; the classifier only narrows.** There is no classifier in this version: rules alone decide.
   The classifier is planned for Phase 6, and this property constrains it: it will see only items the rules
   already allowed and may hold or drop them. It will not be able to send an item the rules denied or add fields.
3. **Projection is explicit.** Each source has a fixed list of fields, and an item with any other field is refused.
   A rule lists the fields it sends. Message bodies, attachments and file contents leave only when a rule lists
   them. Attachments and file contents are out of scope for the first release. A state snapshot carries only the
   state fields a rule lists (DEC-28). Who caused a change leaves only when a rule lists `actor`; your own identity
   leaves as `by` on your own acts (DEC-27). An event's title is a description of that change, not a source field
   and not the object's title. It leaves with the event so a thread's events do not all read as the pull request,
   issue, mail or file title. It is built only from the change the source already recorded (who was requested when
   it is not you, the review state, a short commit sha, the check conclusion, a pull request's state (merged or closed), the assignee's display name when it is not you, the status names, the due
   date; for Google, the item type, the person's calendar response and whether the event is cancelled; for Slack, the item type) and it never includes
   comment, review, mail or message text, a mail subject, an event summary, a file name or a channel name. The object's title leaves only when a rule lists
   `title`, `summary` or `subject`, as the thread title. Slack's `title` is the conversation's: who and where, built
   only from display names, the channel's name and, for a direct message's day, that day ("DM with Dana Scully · Thu
   12 Nov", "#eng: Bob Ross mentioned you"), never
   message text. Display names (`channel_name`, `author_name`) are fields like any other and leave only when a rule
   lists them. Slack names are read only when a rule lists one of those three fields. A thread Beacon opened before
   its rule listed `title` is renamed (`thread.titled`) only when the current rule for the stored item still sends it
   and lists `title`, Signal shows that Beacon's own event opened that thread, and nobody renamed or merged it since.
   A thread title is plain, so a stored event that was sealed, a sealed rule that does not leave `title` plain, or a
   subject Beacon has sent sealed is never retitled from names. The reverse holds for a Google thread Beacon opened with
   a plain object title that is now sealed (its current rule seals it, or Beacon has since sent the subject with its
   title sealed): it is renamed, under the same checks, to a fixed neutral title that names only the kind of thing
   ("Mail from a colleague", "Meeting", "Document"), never its subject, summary or file name.
   A thread someone else opened or renamed is not touched. A Google source does not even read a mail body, an event
   description, comment text, meeting notes or a transcript unless a sealed rule that can match it lists `body`.
   Slack returns a message's text with the message, so the Slack source reads it on the machine to find mentions,
   review wording and links, and to match `seal.owner`; it leaves only as `body`, when a rule lists it. **A body from a
   personal subject leaves only sealed (DEC-32)**: `beacon rules check` refuses a rule that would send one plain, and
   at run time such an item is held as `body_needs_seal`. On a sealed event the envelope is fixed in code (DEC-31):
   the event title, the thread title when its field is not plain (`sealed.open.title`, Signal DEC-281), the body, who
   caused it (`actor`), and every field, state field and `references` the rule does
   not leave `plain` go in `sealed` (references are subjects; left plain, Signal relates threads through them, Signal
   DEC-284); `metadata.native` is the source's opaque id, never a Message-ID, message text, or anything
   with `@`. An observation of an act carries that id namespaced; sealing does not cover it (DEC-29). The local check (`seal.owner`, DEC-33), a meeting's level (DEC-35) and the subject floor (DEC-34) can
   only raise a level: they never lower or unseal one, add a field, or send an item a rule dropped. The log counts
   raises and never says why. DEC-64 changes who can see the already-projected request in Beacon, not what Beacon
   sends: the owner's signed-in review session can see the projected title even if sealed, and can explicitly open
   detail for the exact local request, including any body and sealed parts. No unprojected fields, stored decision,
   or reason a seal was raised are shown. This local display neither unseals anything at Signal nor changes Signal's
   visibility or sealing policy.
   HubSpot subjects are shared (DEC-92). HubSpot reads customer record titles only for items that could match a
   `send` or `hold` rule listing `title` (DEC-94). A rule that sends such a title can name a customer to Signal's
   readers. The event title describes only the change, not the record name or task subject. HubSpot note bodies
   are read in memory within the modified window solely to detect exact owner IDs in mention markup (DEC-93).
    They never enter items, `Local`, logs, the queue, the outbox or Signal. Other associated records can leave only
    as subjects when the rule lists `references`.
    Tracked contact and company properties (DEC-95) are checked against their definitions before any values are
    read, and are limited to enumeration and date/datetime. Property and option labels are portal configuration
    and may leave in fields, state or event titles. Values matching no option never leave: the source uses
    `(unknown option)` instead. Tracked dates may appear in event titles and as ask due times. Fields and state
    leave only when listed. Marketing email reads are opt-in and portal-wide. HubSpot
    includes bodies, subjects and sender details in the reply; Beacon does not decode those fields into its data
    structures or store, log or project them. The internal email name can name a customer and is only added to an
    item through the same `title` gate. The cursor contains only numeric IDs, schedule/publication times and
    checkpoint flags, plus its portal ID, time watermark and first-run cutoff. It stays local.
4. **Local classifier by default.** There is no classifier in this version (planned for Phase 6). When it exists,
   it will run on the machine. Using a hosted model will be an explicit setting, shown by `beacon egress`, because
   it sends item content to that model's vendor before the filter decides.
5. **The collector outbox is the record.** Every collector request body, lease claims included, is appended to the outbox and synced
   to disk before it is sent. A pending retry resends those exact bytes, which is what Signal requires of a key it
   already holds. A body Signal accepted (`sent`, `replayed`) is never resent or rewritten. The only retryable
   `409` is `conflict` with `details.field` equal to `/by/identity`: the identity moved between Signal resolving
   `by` and writing the event, so Signal asks for the same request again. Beacon retries the stored bytes with
   backoff and leaves the body pending for the next pass if attempts run out. A recorded `409` is final and never
   decided again. A `400` with no stored item is not a decision: `beacon run` may decide that key
   again when a source yields it, append a new attempt, and send it. The refused lines stay in the file. Any other
   refusal is not sent again by `beacon run`. `beacon outbox retry --rejected` runs the current rules on the stored
   item. It sends only when they still send, and only fields both the stored decision and the current rule list. If
   they hold or drop it, the entry is recorded superseded and not sent. A rule above that match that could still
   apply, and that needs a field or actor the stored item does not have, cannot be proved, so the entry is
   superseded as never and not sent. A condition the item does have that already fails that rule does not block
   the send. The command logs counts only. The stored
   decision keeps listed fields and the event title. An unlisted field, including a body, is not written and does not leave.
6. **Fixed egress.** Every host Beacon contacts is declared where `beacon egress` reads it. Adding a host
   without adding it there is a bug. The collector connects only to the source APIs (and Google's token endpoint),
   the configured Signal host and, once Phase 6 adds a classifier and only if one is configured, a hosted
   classifier (none exists today). The approval service also contacts the configured approval provider hosts from
   `action-providers.json` and the approval service's Signal origin from its Signal binding (the pairing preparation
   record, or the legacy `signal.origin` binding in `action-providers.json`, which an administrator-made collector
   keeps after pairing), even with no collector source configured; `beacon egress` merges both sources ([inventory](commands.md#beacon-egress)). `beacon egress` rejects positional arguments before selecting
   configuration or printing the list. Every HTTP request goes through a transport that refuses any other host
   before connecting. Proxy settings from the environment are ignored and redirects are not followed. GitHub
   checks every request, including pagination, against its configured scheme,
   hostname and port before attaching the token. Each Google source also refuses any URL outside the API paths it uses, because
   `www.googleapis.com` serves other APIs too. The Slack source refuses any method but `auth.test`,
   `search.messages`, `conversations.replies`, `conversations.history`, `conversations.info`, `conversations.members`,
   `users.info`, `users.conversations` (group direct messages, and with `channels: member` the public and private
   channels the person is in) and `usergroups.list`, any query key those calls do not use, a search that is not one of
   its three, the history of a channel the config does not name (with `member`, one the person is not a member of) or
   a group direct message the person is not in, and `conversations.info` or `conversations.members` on a conversation
   the pass neither reads nor made an item from, so its token cannot post, mark read or list the workspace's people or
   the channels the person is not in through Beacon. `beacon source add google` listens on `127.0.0.1` for one OAuth
    redirect; the person's browser, not Beacon, opens Google's consent page. Google action setup also uses two
    one-use loopback redirects with PKCE and independent state. Its only outbound paths are Google's token and
     revocation and tokeninfo endpoints, the Gmail profile and the primary Calendar events identity projection. Gmail
     execution uses fixed paths on `gmail.googleapis.com`: profile, reply thread metadata and labels, one approved
      `messages/send`, and Sent history and candidate reads after an unclear reply.
   The HubSpot collector attaches its read-only service key only at `api.hubapi.com:443` to fixed `2026-09`
   routes after checking the origin, method, path and query. The only POST routes are search and batch read;
   their property lists are fixed in code except for the explicitly configured, type-checked property trackers.
   Schema reads have no query and are limited to configured names. The collector uses its existing object read
   scopes or the corresponding property-definition scopes (`crm.schemas.contacts.read` and
   `crm.schemas.companies.read`) as needed. Opt-in marketing email status requires `marketing.email.read` on
   the collector key. The list and detail reads use fixed query keys; detail is limited to due numeric IDs from
   the cursor. Provider paging tokens are data, not URLs to follow. HubSpot UI links are data and add no egress hosts.
   The HubSpot draft client uses the same fixed API origin but never uses the collector key. It has a separate
   read key (`marketing.email.read`) and a sealed write key (`marketing.email.read` and `marketing.email.write`).
   It allows only the account-details read, email list and numeric-ID reads, one clone request and one PATCH to
   the new draft. It does not follow redirects or call any publish, unpublish, single-send or transactional route.
   No telemetry, update checks or crash reporting.
7. **Unattended credentials are bound in KDBX.** Read tokens, Google OAuth clients and refresh tokens, and the
   collector and app Signal keys are in `unattended.kdbx`, not plaintext configuration. The key is a private
   file on macOS, and on Linux is in Secret Service on a local Unix socket when setup finds it, otherwise a
   private file. First setup does not fall back when the caller cancels or its deadline expires during Linux
   key-store selection. With a file key, setup checks the caller's context after syncing the staged key and
   immediately before linking it. If that check fails, setup removes the staged file and publishes neither the
   key nor the database. Once the key is linked or Secret Service confirms storage, cancellation no longer stops
   publication of the matching vault. The vault does not use network buses, address fallback lists or autolaunch.
   An existing vault never switches key stores or receives a replacement key.
   Same-user processes can read this vault. KeePassXC edits are picked up without a restart; writes sync a
   candidate first, then check the prior file hash immediately before rename.
   That does not close the last check-to-rename race against KeePassXC. Partial setup fails rather than replacing
   the key or silently using an incomplete vault.
   Generic vault reads return no credential if more than one entry matches or the matched entry repeats a field.
   Credential values stay behind redacting secrets and bound vault APIs. Do not pass credentials to children.
   Credentials redact in output and are not stored in the journal, passed to an agent, or logged. The only
   OS Keychain access is the person's explicit one-time collector import; it copies only configured collector
   items, without updating or deleting them. GitHub and Slack imports refuse grants not reported to be read-only.
   GitHub fine-grained tokens without a reported grant must be newly issued read-only tokens entered directly by
   the operator, who checks those permissions at issuance. Google tokens are exchanged using PKCE and checked `state`; access
   tokens are kept only in memory. Signal must use HTTPS except for a loopback test endpoint. No daemon runs as root.
    New paired Signal setup is an explicit offline operation for an initialized, unbound instance on localhost
    or its configured private Tailscale origin (DEC-71). Any existing enrollment must match that review origin and RP ID.
   It refuses action or delivery history rather than assigning it to a person, and checks the journal
   without replay or repair. Private nonsecret configuration is inert until one vault replacement
    commits the role-bound keys for the same person and journal. V2 adds a separately bound assistant slot;
    the readers fail closed on an incomplete commit. Rotation keeps the local actor and journal pins.
    The starter has no sources or send rules and is not started by the service.
     Legacy collector init and paired apply exclude each other per state directory. A prepared or complete
     pair refuses legacy init. A review origin switch requires a verified vault commit for the pair. An incomplete
      pair keeps its original review origin and passkey state for retry; even a same-origin passkey reset would
      change the journal it must match. A switch uses the existing offline instance lock and explicit
     confirmation, revokes sessions, destroys passkeys and the write vault, and records `origin_changed` in the same
     journal. The unattended vault and Signal origin, person and actor pins do not change. The loopback listener,
     canonical Host/Origin and Tailscale login checks, exclusive Serve without Funnel, and no localhost passkey
     fallback still apply; Beacon gets the Tailscale origin from `tailscale status`, not user input.
     Source enrollment refuses the paired starter before opening a provider connection (DEC-44).
    DEC-58 uses a distinct private collector directory. Its config seal uses the existing unattended vault key,
    which is stored in a private key file (or Linux Secret Service), not a separate trust boundary. A same-user
    process can read that key material and forge the seal. The checks catch hand edits, symlinks and configs
    copied from other pairings or opened from another path; they do not defend against a same-user process.
    Beacon verifies the active pair and journal, including origin, handle, collector slot and paths. If the
    collector config cannot be verified after the approval binding checks pass, only the collector is skipped.
    Source credentials remain read-only and bound in KDBX; enrollment cannot replace the paired Signal slot or
    change the pairing record. It requires an exact relay identity and a confirmed open-state dry run before
    saving the source and activating send mode. Rules still default-deny, and each source needs its own acceptance.
    Paired Google verifies the Gmail profile against the relay email before collecting mail or Calendar. By default,
    Gmail uses the metadata scope and rejects body rules. Terminal opt-in records consent in the authenticated
    config and requests `gmail.readonly` instead; Calendar's event read scope is unchanged. Opt-in adds a body only
    to the starter colleague rule, sealed at `owner+agents` by default. Consent and reconsent's refresh check require
    every requested Google scope and refuse extra scopes except the [listed identity scopes](sources.md#google).
    Google's fresh browser consent is the human gate for reconsent. Terminal detection is a heuristic, not a
    human-presence check. Beacon verifies the refresh grant and enrolled Gmail profile without collecting mail,
    and asks for typed local confirmation before replacing the refresh token and updating the unchanged starter rule. It leaves
    existing decisions and cursors alone.
    The first paired enrollment and both email-text opt-in paths seed an empty local private list, offering optional
    private domains in the terminal (DEC-63). A nonempty list is preserved. Paired Gmail body rules require both
    opt-in and a nonempty private list, including when reviewing a rules proposal. Text attachments are not
    projected as the body. Private-list matches can raise items to `owner`; neither the list nor what matched it
    is sent. Confirmation checks the required restricted prefixes; the runner independently enforces property 9 on every send.
    DEC-66 authenticates the exact rules bytes with a digest inside the existing seal. Older sealed configs
    without that digest remain compatible until the next consented publication. Publication requires source
    enrollment consent, typed reconsent for the unchanged starter policy, or an individual `beacon.rules`
    assertion. Reconsent commits the opt-in, private list and rules pin in the same sealed config.
    A staged file cannot authorize a change: service
    startup and collector startup in send mode verify the seal and roll forward only a private stage whose bytes
    match the committed digest, under the setup lock. Read-back also requires the sealed rules digest and private
    list to match that approval before finishing a staged write. A passkey-approved rules change can retry lock
    acquisition only when the journal proves no write was attempted; it consumes that retry durably and rechecks
    the base before writing. It never retries a write that may have begun. Service startup waits for the lock without
    blocking approvals and attempts obsolete-stage cleanup after recovery. Unresolved
    mismatches stop the collector, not approvals. The hash is not a defense against same-user state or vault tampering.
    The collector uses the exact verified rules bytes and checks the seal header before passes and again after
    concurrent collection, before deciding or sending. A pass already processing may finish under its loaded policy;
     existing pending sends retain their stored bytes. The supervisor reloads the collector, not the review service.
     DEC-72 uses a separate Desktop client and Cloud project for Google actions. The action vault entry contains
     the client and only the exact read grant, not the write refresh or either access token. Setup verifies the
     enrolled mailbox via Gmail and verifies the independent write consent by matching Google account IDs, or by
     primary Calendar `self` if a tokeninfo check fails or cannot establish a usable ID. Unknown identity,
     extra scopes at consent or refresh, shared projects and merged grants fail closed. Google Disconnect does not revise or use the
      collector grants and does not unseal the write grant.
     DEC-73 verifies the enrolled sender with the action read grant at intake, review and before sending; it
     never uses the collector or action write grant for Gmail reads. The individual assertion is charged against a
     durable rolling hourly cap before anything is unsealed. The write grant is not available to approve-all or
     any batch. Draft addresses cannot use encoded words. Differing Reply-To addresses are flagged in review,
     not counted as participants or used to route the draft. The private list also checks reply-thread participants.
     Token refresh and final reads have a shared deadline; the one send has its own bound and cannot outlast
     service cancellation. Restart marks a Gmail send that never crossed the durable dispatch barrier as failed;
     a marker without a result only permits read-back. Gmail may rewrite the RFC Message-ID, and the metadata
     grant may withhold the body needed to verify an exact-content match. Insufficient evidence stays unknown
     and never permits another send. The journal is local plaintext; Signal drafts are sealed.
8. **Logs carry no content.** Log lines have fixed event names and carry counts, source names, outcomes, statuses,
   fixed Signal error codes and fixed reason codes. An unrecognized Signal error code becomes `other`. The
   supervised collector writes pass summaries to `collector.log` in the service state directory (`~/Library/Application Support/beacon/collector.log` on macOS), rotated by size with
   one previous file kept. The retired LaunchAgent's logs are readable for migration. Logs never contain item
   content, rule matches (including matches on content), keys, tokens, bodies (including request bodies),
   or error text. `beacon run` prints a fixed message for each reason. The gate's `command-matches.jsonl` is not a
   log: like the journal, it is a private (`0600`) local record of what ran, holding each parsed command a rule
   allowed, and it is never sent. Passkey registration
   diagnostics log only allow-listed reason codes, with a rate limit; browser error text, PRF values, and user
   agent strings never enter the log. The browser's detailed diagnostics are shown locally, not sent to Signal.
   `review_preflight` is local service stderr only. A caller must pass peer, Host, login, form token, session,
   selection and passkey-list checks to cause it via `/freeze`; a same-user socket peer can obtain a
   `beacon open` session. Eligible standing window attempts, including retries, also produce this diagnostic,
   as does preparing the approve-all sheet (`/window/prepare`) after the same request checks.
   Any admitted same-user socket peer, including a supervised run, can also cause it with a parsed proposal
   of a provider-checked type that intake refuses; such lines end with the fixed proposal type.
   The service admits at most ten review lines per rolling minute, drops excess, and reports the
   count on the next admitted line. Intake lines have a separate limit of ten per minute, so they cannot
   crowd out review lines, and identical intake lines are coalesced to one a minute with a repeat count. It carries
   only durations, counts and fixed step, outcome, refusal, Bugbot evidence, rollup classification and proposal
   type tokens, never identifiers or content. The cap does not limit review itself.
   `beacon logs --service` reads a bounded snapshot of the designated private service log or the installed
    user unit's journal, not run output. By default `doctor` reports local diagnostics only. Its OpenCode check
    calls `--version` on the selected executable with a disposable home and no inherited credentials or project
    directory. It does not check provider sign-in or MCP registration. The person's explicit
   `doctor --google-actions` checks the action read grant's exact scopes and Gmail profile with Google, reporting
   fixed codes only. It never opens the action write slot. The same-user proposal socket can report the origin
   and handle of a pair verified locally at service startup, without another vault open or network request. For
   an administrator-made install, startup checks the assistant and approval-app bindings in one unattended
   vault snapshot, without modifying collector behavior. If the check is inconclusive, doctor does not report
   that pairing is absent. This is a diagnostic, not proof of current access or approval authority.
9. **Personal subjects require a reported and locally confirmed restriction.** Subjects under `gmail:`, `calendar:`, `drive:` and `slack:dm:` carry the
   person's handle (`gmail:<handle>:…`, DEC-10). `slack:dm:` holds Slack direct messages, group direct messages and
   private channels; a Slack channel is public only when Slack says so (`is_private: false`), and any other is
   treated as private. Bodies from these subjects leave only sealed (property 3). Signal seals only a person's own
   subjects, so an item on a shared subject that would be sealed (a public channel message matching `seal.owner`) is
   held as `sensitive_shared`, not sent plain. Those stems are fixed, not taken from the enabled sources, so a body
   already in the outbox stays personal after its source is removed. A send pass reads Signal's restricted prefixes
   when a personal source is enabled or the outbox holds a pending or rejected event under one of those stems, and
   again immediately before pending bodies are sent. It sends such a subject only when the longest matching
   `stem*` restriction Signal reports names the same person immediately after that stem **and** a local
   confirmation matches that exact stem, Signal origin and person. A shorter confirmation cannot cover an
   unconfirmed longer match, and a longer confirmation cannot cover a shorter match. If the winning stem
   moves the owner to someone else, neither confirmation permits the send. Once the collector reads that the restriction is absent, the confirmation
   alone cannot authorize another send. Removing a local confirmation takes effect at the next send check;
   neither change recalls a request already in flight. Beacon cannot verify Signal's actual enforcement.
   Otherwise the source's send items are held locally; if the restrictions cannot be read, they
   are not recorded and the cursor stays. A pending body, or a refusal `beacon outbox retry --rejected` would resend,
   waits the same way, including after the source is gone. **Needs you** uses the same selection rule over
   locally known send candidates (including earlier restriction holds) to show only governing stems.
   Its separate snapshot is display-only. Adding or removing a confirmation requires a passkey session and its
   own fresh, one-use assertion. There is no socket operation for this, and no action approval itself confirms
   a restriction. An unsandboxed run can still modify `personal-confirmations.json`; see
   [“An agent run is not a sandbox”](#known-limits).
   Upgrades start with no confirmations.
   See [browser review](go-approvals.md#confirm-personal-restrictions), [collector tests](../cmd/beacon/personal_restrictions_test.go),
   [pending-send tests](../internal/runner/runner_test.go), [binding tests](../internal/personal/restrictions_test.go)
   and [passkey tests](../internal/review/personal_test.go). Your own acts are recorded from the source's own record only: a Gmail message is
   yours only with the `SENT` label, never because its From header names you, and a calendar change is yours only when
   it is your response or an event your account created, and a Slack message is yours only when Slack's `user` is the
   token's user and it has no `bot_id`. A Slack direct or group direct message has one subject per conversation per
   day (DEC-38), so your own message there closes only the asks it answers on that day's subject: a top-level message,
   the top-level messages before it; a reply in a thread, that thread. Never a question inside another thread, a
   message after it, or an ask in another day or conversation.
10. **One sender per person.** Only the instance holding the lease sends (DEC-25), and no write outlasts the lease.
    Another instance collects and keeps its bodies pending.
11. **Reproducible, not signed.** The [installer](install.md) builds from the audited `git archive`, refuses
    tracked edits and checks the commit in the executable. User service managers start it at login. The exact
    commit and the person's supply chain are trusted, not a code signature. Cutover archives a fully drained
    Swift SQLite journal, never replays it, and starts a strictly newer journal with Signal sequence 1. A retry
    rechecks both the archive checksum and the closed source, including committed WAL, before handing off.
    The [invited pilot](install.md#install-from-a-release-pilot) uses a rendered installer that verifies embedded
    SHA-256 pins for the release binary and tagged service installer before executing either. A release asset
    replacement alone cannot pass that check. The preferred path (DEC-70) trusts the exact GitHub repository
    URL in the guide and its protected `release` branch. Cloning and fetching the named branch, rather than
    trusting a raw SHA URL, keeps a compromised fork from supplying the publication. Only admins may advance
    `release`, with deletion and force pushes blocked without bypass. When run directly from its documented path
    in a clean release clone, the installer ignores inherited Git repository overrides, requires the exact stored
    and effective origin, and only accepts the fetched tip by fast-forward (or if already at that tip). It refuses
    diverged and locally ahead histories and will not advance to a publication with a symlinked installer. This
    does not protect someone who runs a command from a lookalike URL, or protect against a compromised maintainer
    account with publication access. It trusts local Git and the checkout; it does not verify a publication signature.
    The Git-free one-liner still trusts a direct message from a known maintainer, not the raw URL: a commit from
    any public fork can be served under `raw.githubusercontent.com/CrossTerra/beacon/<sha>`. A compromised GitHub
    or messaging account can supply a replacement pin and matching binary. The binaries are not independently
    signed or notarized. There is no background update check. A pilot upgrade uses the same service transaction
    without redoing initial setup. Either installer reissues a code only for an unenrolled instance, using the
    offline instance lock, and prints it only after confirming the service is ready.
     The person installs and updates OpenCode. Beacon's installers only check for a supported local copy and
     warn without blocking installation. They never download OpenCode or write a path record. Discovery and
     explicit run settings resolve and check the executable and each directory (including those used to resolve
     links) for user or root ownership and no world writes. Group writes are refused except for user-owned
     directories with group `admin` (GID 80) on macOS, the same exception as for owner-listed run PATH entries.
     On standard macOS those group members already have `sudo` access. The gated run bootstrap rechecks the
     resolved path and any implicit user bin before exec. These are checks of local paths, not protection
     against same-user tampering.
12. **Services end with the service.** The [Go reaper](supervision.md) cancels restarts and stops each process
    group and tracked descendant even after a service crash. It retains the instance lock through cleanup;
    an unconfirmed sweep must be recovered before accepting proposals. A copied session cannot sweep the
    original jobs. A missed reply deadline alone fails that call, not the service or its other jobs; true loss
    of supervision still fails closed. Linux's user unit adds a cgroup boundary. Supervision is not isolation.
13. **The socket cannot grant or extend approval authority.** Kernel user IDs and private paths admit only the
    same user. A browser session begins with a distinct `sign_in` assertion or a single-use `beacon open` code.
    Sign-in requires user verification with the enrolled passkey but does not request PRF or open the write vault.
    Either session can read, decline, stop a run, end a window, request read-back where available, or sign out
    browsers. **Try again** on a covered proposal requires a passkey session whose latest verified assertion was
    at or after the current window opened. An approve-all assertion that opened or renewed it counts, as do
    passkey sign-in and later approvals in that session. A `beacon open` session can end a window but cannot retry.
    A fresh PRF-capable assertion over the frozen request approves it individually. Otherwise, only an open window can authorize a verified local-session proposal from
    a caller outside Beacon's coalitions. Opening or renewing a window and saving credentials each require a
    separate assertion; the same passkey can make both assertions. The socket can lock the window, not open or
    extend it. Only later covered starts count against rolling limits. The owner can configure the soft minute
    limit (1–5) and hard hourly cap (1–200) in private `action-providers.json` at startup. Waiting requests are
    reconsidered in proposal order, only while covered by the same window. Ending or renewing a window does
    not reset the counts. Loopback, Host, Tailscale login and form checks are not process
    identity. Restart closes the window, expires approvals without starts, and never redispatches an uncertain
    start. Beacon's own proposals to resume runs its shutdown stopped come from no socket peer, so no window covers
    them; they need an assertion like any other review. The journal is private plaintext.

    Agent question answers are separate from approvals, grants and collector projections. Beacon freezes only an
    unsealed question from the dedicated inbox of the configured person. Its two-minute challenge binds a separate
    purpose, the normalized answer hash, browser session, origin, journal and nonce. Verification uses the same
    enrolled credential, origin/RP, user verification and durable count checks as sign-in, without PRF or the write
     vault. Sign-out invalidates outstanding challenges, not a send already authorized by a durable marker. The intake
     socket, approval windows and cached assertions have no answer authority. Only Signal can confirm closure.

     Playbook batches are likewise not action proposals, window grants or collector projections. A passkey-signed-in
     session must review one scope, with a separate source acknowledgement for every selected outside-derived draft.
     A fresh, user-verified assertion binds the frozen canonical batch hash, acknowledgement and scope to a two-minute,
     one-use challenge for this browser session, origin and journal. The two minutes start when Beacon serves the
     passkey page, after the draft re-read. The socket, MCP and both paths through approve-all have no confirmation
     authority. This ceremony does not unseal the write vault or update window
      retry eligibility. Once verified and marked durably, sending is bounded by the service, not the browser
      connection. Only Signal can accept the claim, and Signal rechecks current authorization and bases.

     Draft decisions are also not action proposals, window grants or collector projections. A passkey session can
     prepare a decline only from the owner inbox and a withdrawal only from the paired person's own-draft list.
     The one-use challenge binds a separate purpose for each, plus the exact IDs, stored hashes (including base
     versions), scope and any public decline reason. The socket, MCP and approve-all cannot prepare or confirm
     either decision, and the MCP forwarder refuses playbook declines and withdrawal claims. An author can still
     forward a plain withdrawal with only the proposal ID in metadata, under the assistant's own credential.
     The receiving server checks authorization and state; Beacon's passkey does not confer any local action authority.

    Review resolution itself does not grant approval. A valid session and form token, including a session
    minted by a same-user socket peer, can request provider preflight, as can a covered socket proposal while
    a window is open. Each `/freeze` checks one action at a time within the shared two-slot, 120-read hourly budget.
    A timed-out `/freeze` credential wait does not release the slot until the unattended vault returns and the
    token is cleared. See [Go approvals](go-approvals.md#provider-credentials-and-github) for the separate vault,
    provider and selection deadlines.

    Review in an expanded row and review on a standalone page use the same guarded handlers, frozen data,
    one-use holds, challenge construction and passkey checks. The row response changes only presentation.
    The collapsed summary is never approval evidence. One row can decide only one item and cannot grant or
    use an approve-all window.

    PR status has a separate single slot and 120 charges per rolling hour in service memory, counting each
    vault open and each provider request. It waits at most 30 seconds for the read token, with 12 seconds total
    for provider reads and 4 MiB per reply. A late vault open retains the slot until the token is cleared. The
    read uses fixed REST paths and a read-only `POST /graphql`, with at most ten pages per list and no redirects.
    A `ready` snapshot is not an approval or extra merge authority; review, CI and thread state can change
    without a change to the head SHA. Ordinary merge dispatch does not consume this snapshot.

    On macOS, the service reads `LOCAL_PEERTOKEN` after the complete frame and confirms it again before recording
    the proposal. This only nominates a process: XNU `bsd/kern/uipc_usrreq.c` (`uipc_ctloutput`) resolves the
    socket's last PID live. Beacon verifies that process holds the peer endpoint: `bsd/kern/socket_info.c`
    (`fill_common_sockinfo`, `fill_socketinfo`) reports matching, boot-keyed opaque socket identifiers in both
    directions while connected, not per-message sender identity. `osfmk/vm/vm_kern.c` (`vm_kernel_addrhash_internal`)
    describes the salted address hash. `bsd/kern/proc_info.c` (`proc_pidinfo`, `proc_pidfdinfo`, `proc_security_policy`,
    `proc_pidcoalitioninfo`) supplies the descriptor and coalition reads. Descriptor listing and coalition reads bind
    PID version with `PIF_COMPARE_IDVERSION`; the per-FD query cannot, so the sequence is bracketed by both PID
    version and 64-bit unique ID. A changed token, closed socket, unreadable or oversized listing cannot authorize.

    The peer must share the service's audit session and match neither coalition of any Beacon instance in this boot.
    An attributed run is also refused, regardless of how it was approved. Apple's XNU `bsd/kern/kern_fork.c`
    (`fork1`, `cloneproc`) and `osfmk/kern/task.c` (`task_create_internal`) inherit membership; `bsd/kern/kern_exec.c`
    (`posix_spawn`) requires a privileged coalition or the coalition-spawn entitlement to select another.
    `bsd/kern/sys_coalition.c` (`coalition`) restricts creating, reaping and terminating coalitions; the development
    override is not an ordinary user permission. `osfmk/kern/coalition.c` (`coalition_adopt_task_internal`) refuses
    an existing membership; Apple's [Coalitions notes](https://github.com/apple-oss-distributions/xnu/blob/main/doc/observability/coalitions.md)
    state membership cannot change after creation. These source names refer to [XNU 11417.121.6](https://github.com/apple-oss-distributions/xnu/tree/xnu-11417.121.6).
    Inheritance was observed on macOS 15.7.7 after `setsid` and detachment. The private 40-byte coalition query
    is not in the public SDK. Beacon checks its own and a spawned child's IDs before enabling windows. It keeps
    owner-only `window-coalitions.json` keyed by `kern.bootsessionuuid`; unreadable queries or history disable
    authority. A missing file is safe to initialize only if the journal shows no run start this boot, including
    starts within ten minutes before the reported boot time or starts without a usable timestamp. If an instance
    cannot register its coalition, a local marker blocks coverage for that boot. An unreadable boot ID blocks
    windows until it can be read; then the journal checks for possible starts during that gap. The first upgrade
    from a build that did not record coalition history requires a Mac restart if that build already started a run
    this boot and history is missing. A recorded per-boot block also requires a Mac restart. Later upgrades reuse
    the same boot's history if the startup checks pass and no per-boot block is recorded.
    This comparison uses wall time: the kernel moves `kern.boottime` when the clock is set, so a forward correction
    of more than ten minutes after a run starts can make it look older than the boot; this matters only when
    the history file is missing, such as on the first upgrade from a build that did not record it or after tampering
    with service state.
    Starting Beacon from a terminal records that terminal's coalition, excluding its agents for the rest of the boot.
    `beacon act window-peer` identifies the current service or the earlier history entry that matched.

    A desktop terminal and `gui/<uid>` were checked locally and shared the audit session. `launchctl(1)`
    (`login/<asid>`, `gui/<uid>`) identifies GUI login domains by ASID; an SSH login is expected to have a separate
    ASID. Test it with `beacon act window-peer` on a Mac with Remote Login enabled; it was not enabled on the test
    Mac. The check does not identify a program or who is steering a process left running in the desktop session.
14. **Provider writes use a different vault.** The encrypted write credentials are bound to HTTPS origin,
    account and, for Slack, workspace. The data key comes from a verified passkey's PRF and is not passed to
    children. A token shared with the unattended vault is refused. Clients disallow redirects and proxy
    overrides; fresh provider checks run after the durable start, and lost replies permit only read-back.
     Google action setup requires a passkey-signed-in browser at the configured review origin (localhost or
     validated tailnet). For tailnet review, a short-lived, one-use check tied to that session must reach a
     dedicated route directly on `127.0.0.1`; it takes no cookies and serves no review data. This proves loopback
     reachability, not device identity or approval authority. Beacon does not infer browser location from proxy
     headers. Both Google consents must finish on the Mac running Beacon because they redirect to its loopback.
     The pending grants expire together within five minutes, or are discarded on cancellation, sign-out,
    a replacement selection in that browser, or shutdown. Their separate one-use settings assertion binds the
    session and setup generation; its data key seals the write grant to the client, account, scope and matching
     read generation. Disconnect at either configured origin requires its own fresh, one-use, user-verified
     passkey assertion, without PRF or access to the write vault. Preparing one does not discard pending setup.
     Google's only action handler is `gmail.send` (DEC-73). Each send needs its own passkey assertion; it never
     joins an ordinary batch or an approve-all window, and Google tokens are never held in window custody. Of
     supervised runs, only the work loop's job can propose one (DEC-123). There
     is no Calendar action.
15. **Slack approval records use trusted visibility.** Beacon verifies the Slack user, workspace and visibility before
     writing `proposed`. Only a conversation Slack confirms as public gets a conversation subject; private channels,
     DMs and group DMs use the person's own Signal subject. Agent-supplied context cannot route records. The subject
     stays fixed because Signal requires exact equality throughout the proposal. Beacon checks visibility, membership
     and the thread root before it enables Approve and again at the write. Beacon sends the exact frozen text.
     An unclear or lost receipt only permits read-back, never another post. Without one message carrying the
     operation UUID (as readable `beacon_post` metadata or `client_msg_id`), with the exact text (allowing
     Slack's equivalent `&amp;` escape), approved user and destination in the bounded time window, the outcome
     stays unknown. Text alone never confirms delivery.
     Intake lookups, window preflights and read-back each have their own read budget and their own 429 deadlines,
     so a proposer cannot spend the window's reads. The window's names (the workspace from `auth.test`, a channel's
     name, a direct message's other person, a group direct message's members) are display. They are resolved at
     intake, cached for ten minutes, and kept in the local journal. They are not a record field, not part of a hash,
     and not sent to Signal. A failed name lookup is shown as `unknown channel <id>` and does not change visibility,
     membership, or whether the proposal can be approved. The raw ids stay under Show exact parameters. A missing
     Slack scope is a scope name (`chat:write`), recorded in the result and shown in the window; the token and
     Slack's `provided` list are not. Saving the token checks `X-OAuth-Scopes` against the scopes Beacon needs.
16. **Enrollment does not grant a usable write key to an edited credential list.** The HTTP listeners stay on
     loopback. They enforce the canonical Host and, behind a private Tailscale proxy, the configured login header.
     Setup verifies that the canonical origin serves only Beacon, with no other Serve handlers on that origin.
     A browser needs a session to see proposals. Sessions survive restarts: the private `review-sessions.json`
     holds SHA-256 hashes, not cookie values or form tokens. A passkey session expires 30 days after the last
     verified passkey assertion in that session, and never more than 90 days after sign-in. Each approval in that
     session extends it within that limit. A `beacon open` session expires 12 hours after sign-in, without renewal. Sessions
     are bound to their origin and, for passkey sign-in, the enrolled credential. Settings can revoke this browser,
     another browser or all other browsers without an assertion. `beacon sign-out --all`, changing origin and
     resetting passkeys revoke every session. The login header does not identify local processes; cookies can be
     received by another port on the same host. `beacon setup` prints a one-time passkey code and
     refuses while the service is running. The installer can briefly restart an existing service to reissue a
     code in the operator's terminal under the exclusive instance lock. A socket peer is not operator authority.
     `/passkeys/new` registers one passkey from that code. It stores
    a public key and a data key wrapped under a PRF output, not the output, plus a key-check sealed under
     that data key. The live journal refuses a second active enrollment and records the hash of the bytes
     sealed by the first. A later assertion can record an approval only
     for a resolved binding, and only if the PRF output unwraps that key and it opens the same vault bytes
     the service verified against its live enrollment hash. A swapped file is a journalled reset and approves nothing. This holds even
     for `agent.run`, which has no provider write credential and joins a batch only as one of Beacon's own
     resume proposals, with other such proposals. Write
     credentials are sealed under the real data key, so a replacement key cannot open them. An unseal failure
     prevents approval and dispatch. A separate settings assertion is required to save tokens, and Beacon
      verifies the configured identity for both. The unattended KDBX vault holds a distinct read token for
      intake, preflight and recovery. GitHub's binding includes the configured HTTPS origin and user ID.
      The fallback requires all Actions runs on the pinned head to be complete, the most recently started run
      per workflow to pass, and commit statuses to pass. Beacon does not verify individual Actions jobs or
      check runs from other apps; for those it relies on GitHub's merge-state verdict.
      Beacon records fallback evidence mode in the frozen journal approval. An absent mode means check runs.
      Final reads with the write token may upgrade to check runs, but may not downgrade; the workflow-run mode
      cannot satisfy a legacy jobs-mode approval, and only the write token's own check-run read can satisfy
      `write_token_check_runs`. The mode is not part of `approved_hash`, which Signal
      recomputes from the fields it receives. Beacon describes fallback
      review in the executed or failed record's sealed evidence note.
      Slack's is the fixed `https://slack.com` origin, user ID and workspace; the unattended token can hold
      only the allowed read scopes. Slack placement and the operation UUID stay on the machine, except that
      the UUID goes to Slack with the post. The single approval window can retain only its configured GitHub and
      Slack write tokens, each in an anonymous page locked in memory. It retains neither PRF result nor vault data
      key. Ending it zeroes and unmaps every page. Runs contribute no credential. No window token is written to
      disk or recovered from the journal. A started dispatch copies its token for the existing client. The HTTP header
      copy can remain in ordinary process memory, including after it is freed, just as for individual approval. Only merges
      and posts not proposed by a supervised run, or Beacon's own resume runs among themselves, share an ordinary
      batch assertion (up to ten). Rules
      changes always need their own assertion.
      The separate approve-all assertion can also cover runs at their proposed models, each with a distinct pinned
      checkout. Every required write token must unseal before approval is recorded.
      Each write requires a durable start, fresh provider checks with that token, and a one-shot dispatch claim.
      If the service stops or the request is cancelled before that claim, and the journal can still record, the
      action fails as `stopped` rather than becoming an unknown write. A journal that had already failed is not
      rewritten. A failed append of that stop record fails shutdown. A lost reply permits only read-back with
      the unattended token. A merged pull request with a different actor, head, or base fails as
      `merged_otherwise`. Incomplete attribution stays unknown, and a pull request already seen merged is
      never later recorded as not merged. Automatic merge read-back backs off after the settlement window,
       up to 15 minutes, and is checked every 15 seconds so one stuck read does not spend the recovery budget. Without provider config there is no resolver
       or outbound provider request; otherwise `beacon egress --state-dir DIR` lists the allowed hosts.
       The [provider settings](action-setup.md) ship with no targets. A malformed workflow section is disabled as a
       whole. As before, a file-level problem prevents service startup. Workflow policy
       is staged only: it grants no individual, batch or window authority. GitHub setup uses one HTTPS API host,
       and the named Settings slots accept the personal token forms only and check the configured user. The live
        check uses only the unattended read token. Read-slot receipts are authenticated to the stored credential
        and its binding, not the shared vault's timestamp. Checking them is local and discloses no credential or
        fingerprint to the browser or logs. Slot receipts are advisory metadata, never approval evidence.
        A run can launch only in an explicitly configured checkout or one of its linked worktrees under that
         checkout's explicitly configured root. The socket refuses a worktree proposal before journaling it if
         the named checkout has no root. The owner sets a root only after Signal supports the parameter.
         A worktree name selects one direct child, not a path; neither
         the root nor the child can be a symlink. Being under the root is not sufficient: Beacon verifies the
         worktree's `.git` pointer, that its Git common directory has the same device/inode as the configured
         checkout's `.git`, and that the administrative `gitdir` file points back to the pinned worktree's
         `.git`. For `agent.run`, Beacon does not run Git or create worktrees; only an approved review loop does,
         as described [above](#review-loops-git-worktrees-and-restarts). The worktree name is in the hashed parameters;
         the selected directory's device/inode and branch are in the approval binding. One run can claim the
         same directory at a time, even through different names. A passkey-approved run queues only if the
         frozen review showed the queue notice. It keeps the reviewed descriptor and starts only after a claim
         is released and the same binding and launch checks pass, within the ten-minute start window and before
         the proposal expires. A restart or shutdown lapses the approval. A descriptor stays pinned from freeze and
         the bootstrap enters it, then refuses exec if the approved directory, worktree membership or HEAD has changed. The reaper
         registers its group before a durable one-shot permit releases the child. The exact approved prompt is
         staged on an anonymous descriptor before release. No service environment, credential or unrelated
         descriptor reaches the child. A continuation binds the earlier Beacon runner ID in the approved
         parameters. Review and launch both require a closed run in the same journal at the same named checkout
         and worktree and verified directory identity. Only the journal supplies the OpenCode session ID;
         neither review nor the Signal projection exposes it. The journal proves what Beacon recorded, not that
         OpenCode still has the session. Continuation intake is off until the owner opts in after Signal accepts
         the field; refusal records nothing in the journal. Intake also refuses, recording nothing, a continuation
         no later journal state can make valid: a missing or out-of-scope earlier run (the same ownership as
         action status), another checkout or worktree name, or an earlier run that ended without a session.
         Optional PATH additions are owner-listed absolute
         directories, not symlink entries, owned by the service user or root and not world-writable. Group write is refused
         except on macOS for service-user-owned directories in `admin` (GID 80), whose members can already
         become root with `sudo` on standard macOS. Beacon checks them at settings load and immediately before
         exec. They do not come from the proposal or the service environment.
         OpenCode can use the person's
       own configuration and sign-in; it is not sandboxed. Run output stays in private files. With delivery
       configured, the ordered outbox sends the capped report or failure detail sealed as `owner+agents`, marked
       as untrusted runner text. It uses a separate, origin-bound app key from the unattended vault, never a
       provider write token or a credential from the runner. A run Beacon closed as refused before approval is
       sent as a decline record whose reason is the fixed refusal code, with no sealed part.
      See [Go approvals](go-approvals.md).

## Known limits

- **Approve-all delegates authority.** While a window is open, anything eligible in the person's desktop login
  session can merge, open PRs in allowlisted repositories, launch runs and post to Slack as them without showing individual requests first. Reading service
  memory during the window can recover the write tokens. The coalition check cannot stop a run from steering an
  outside program, including `launchctl submit`, `open`, AppleScript, cron or a desktop `tmux` server using client
  descriptors, or from cooperating with a program that accepts and uses its socket. An eligible desktop agent can
  propose something a run asked it to do; whether to relay is the agent's decision. For an unjudged relay set
  `approval_required`. The window is not protection from service-state tampering (including `window-coalitions.json`), replacing the executable, reading
  memory, or using the person's own credentials on disk. A second Beacon using another `--state-dir` is not
  recorded in this instance's history; its runs may be covered.
- **The OpenCode gate is a guard, not a boundary.** It holds an agent's own tool calls. It does not see what a
  program does once it runs (a test script that sends an email, a Git alias that runs a shell command, a script
  file run by an interpreter), and code running as the same user can talk to a provider directly or edit
  OpenCode's configuration outside a gated session. Its parser decides which program a command runs; a shell
  construct it reads differently from the shell can let a command through. The plugin refuses tool calls that name
  its files or Beacon's state, but a command can reach them without naming them. The corpus in
  [`test/corpus.json`](../integrations/opencode-gate/test/corpus.json) measures what it catches.
- **A classic GitHub write token reaches the whole account.** To read Bugbot's check runs on private
  repositories the `github-write` slot can hold a classic token with `repo`, which Beacon requires on save. GitHub
  does not narrow that token to the repositories Beacon merges: every write that unseals the slot, including
  allowlisted `github.pr.create` and starts under approve-all, carries account-wide `repo` authority. Beacon
  binds each approved write to its repository, pull request, head and method, but memory disclosure during custody
  exposes the whole scope. Use a short expiry (for example 90 days) and keep the unattended read token read-only
  ([provider credentials](go-approvals.md#provider-credentials-and-github)).
- **Text from any source can steer MCP and shell proposals into an open window.** Slack messages, PR
  descriptions, email, documents, run reports and text from Signal can all influence what an assistant proposes.
  If a local caller and request meet the [window checks](../internal/approval/window_dispatch.go), Beacon can
  write to a provider or start [`agent.run` with `--auto`](../internal/actionexec/run.go) without per-request
  review, even if the prompt comes from that text. This is part of the person's deliberate delegation, not
  approval by any source. Without approve-all, each Beacon provider action or run needs explicit passkey
  approval, which may cover more than one reviewed merge or post, or more than one of Beacon's resume runs, in a
  batch ([approval review](../internal/review/approve.go)).
- **Standing preflight shares the approval dispatcher.** A window attempt, including a retry, started
  confirmed work, and another approval, approve-all opening or provider token save in progress hold the
  dispatcher. A passkey approval, approve-all opening or renewal, or provider token save in Settings first peeks
  at it; Google grant saves do not use it. While it is held, the request returns `busy` with the assertion
  unused: no sign count, session change, quota charge or journal write. If the dispatcher becomes busy between
  the peek and the request's own attempt to take it, which is rare, the request returns `busy` after the
  assertion was used, as before; nothing is approved or saved. Either way the refusal links to start the review
  again, with a fresh passkey prompt, and an inline Needs you review is replaced by its **Review again** control
  ([tests](../internal/review/dispatcher_busy_test.go)).
- **Signal can fabricate session instructions.** [`start_session`](../cmd/beacon/mcp_session.go) serves the
  playbook even to supervised runs that call it. The [playbook reader](../cmd/beacon/mcp_playbook.go) checks
  names, sizes, release and scope metadata, and hash format, but doesn't check Signal's hashes against the text
  or require proof of owner confirmation. Its `served_sha256` hashes what Beacon returned; it does not prove
  who approved it. A fabricated release can steer an already approved, unsandboxed run.
- **Signal can lie about personal restrictions.** Local confirmation is consent, not proof. After the person
  confirms a stem, a false restriction report can still make Beacon send rule-permitted personal bodies.
- **Not all data sent to Signal passes through collector rules.** When delivery is configured, Signal gets
  [approval records, including runner reports sealed as `owner+agents`](../internal/approval/records.go). It also
  gets whatever the assistant includes in [forwarded tool requests](../cmd/beacon/mcp.go), even arguments to
  known reads. MCP annotations are hints for clients, not an egress check or a guarantee that a client prompts
  or that the remote server implements a known tool honestly.

- **An agent run is not a sandbox (13.00-D12, D22).** It runs as the person, with `--auto` and their files, and can
  do anything they can. Beacon supplies a fixed environment, or with `login_shell` set their login shell's
  environment, including every secret their profile exports (DEC-125), less OpenCode, Beacon and loader variables.
  Approving it approves a launch in one checkout, not what the agent
  then does; a checkout's own `bin/run` guardrails are not applied. A descendant that leaves its process group in the
  ways [supervision](supervision.md) describes can outlive Stop on macOS. The run's output and error files stay
  under `runs/`, readable by the person. They are not service logs.

- **Signal cannot delete plaintext.** Events are immutable and redaction is not built. A rule that sends too much in
  plain cannot be undone after the send. Check a new plain rule's output with a fixture dry run before it sends
  (`beacon rules check` warns on a `send` rule with plaintext personal content, DEC-36). A `hold` rule is not a
  trial step: held items are not sent until Phase 5 adds release. A sealed item's sealed part
  can be removed by the person (`sealed.removed`, Signal DEC-256); its envelope stays, and a backup restored from
  before the removal brings it back.
- **Signal can read sealed items.** Beacon sends the `sealed` part as plaintext over TLS, not as ciphertext for
  a key held by the person ([sealed projection](../internal/project/sealed.go), [Signal client](../internal/signal/client.go)).
  The sealing design relies on Signal for at-rest encryption and KMS decryption to answer reads. Access checks
  and read audit records are on Signal's side; Beacon cannot verify them. The person's agents can read
  `owner+agents` content when Signal allows it and may pass it to model providers.
- **The raise is only as good as its lists.** `seal.owner` matches whole words, senders and labels the source read
  on the machine. A Google body is matched only when a sealed rule made the source read it, and a Slack thread root
  only when the pass read it. Content that does not use the listed words leaves at its rule's level.
- **Signal has no per-event visibility yet.** Until it does, any key that can read the store can read every event
  Beacon sends, including full bodies a rule allowed. Rules that send bodies from personal sources (direct mail,
  direct messages, private files) should wait for visibility, or be limited to content the whole organization may
  read. Gmail, Calendar, Drive and Slack direct-message and private-channel events are the exception: Beacon sends
  them only when Signal reports the required restriction and the person confirmed it locally (property 9). Slack public channel events
  are not personal: a rule that sends a channel message's `body` or `references` sends what it wrote to every reader.
  A restriction lifted after an event was sent does not hide that event again (Signal keeps the owner it recorded).
- **Drive comments are found through recent activity.** A comment does not reliably change a file's modified time,
  so Beacon reads the comments of files modified since the last pass and files you opened in the last 14 days. A
  mention on a file you have not opened in that time, and that was not otherwise modified, is not seen.
- **Gmail's history expires.** After about a week without a pass, Gmail cannot list what changed. Beacon re-reads
  open state and inbox and sent mail since the last pass, and says so; other changes in that gap are lost.
- **A `fromGmail` calendar event is not Gmail.** Calendar events of type `fromGmail` can carry text taken from mail
  (a flight, a reservation). Beacon sends them under `calendar:`, so a Signal restriction on `gmail:*` does not cover
  them. They leave only when a calendar rule matches, and only the fields that rule lists.
- **Google read scopes are broad.** `drive.readonly` can read every file the person can, `gmail.metadata` every
  message's headers, and `gmail.readonly` every message's body. Beacon asks for names, links, headers and comment
  metadata, and reads bodies only when a rule lists `body`, but the grant itself is not narrower. Revoke it at
  [myaccount.google.com/permissions](https://myaccount.google.com/permissions).
- **A HubSpot service key is account-level, not the person's user token.** As an exception to DEC-2 (DEC-91),
  the person creates a service key with read scopes only in their own portal. It is stored only in the unattended
  vault. It can read every record of its granted types in the portal, including names, emails and deal amounts,
  not just the person's records. The collector checks the portal and the active owner's email, uses a fixed read
  allowlist, and asks for limited IDs, stages, histories and task metadata rather than customer names by default.
  It does not request amounts, customer contact details or task bodies. It reads note bodies in the modified window
  only for local mention detection, never for projection. These checks narrow Beacon's own reads and rule projection
  governs what leaves, but they do not narrow the key itself. Use a dedicated key and revoke or rotate it from
  HubSpot's **Development → Keys → Service keys**.
- **Slack read scopes are broad, and the token is the person's.** `channels:history` can read every public channel,
  `search:read` everything the person can find, and `users:read` every member's profile. Beacon calls nine read methods and reads the conversations its
  collection names, but the token itself is not narrower. Setup refuses extra scopes; a later out-of-band grant change
  is outside that check. A user token does not expire unless the app turns on token rotation. Revoke it from the app's page at
  [api.slack.com/apps](https://api.slack.com/apps).
- **Slack approval checks are snapshots.** Visibility, membership, permissions and the root can change after
  the final read; Slack alone enforces its rules when it accepts a post. A channel made private after intake keeps
  the original public proposal record (sensitive fields are sealed). Slack can rewrite text. A user-token post to
  the person's own DM on 23 Nov 2026 kept both the operation metadata and `client_msg_id` (read back with
  `include_all_metadata=true`). A later post that keeps neither still leaves a missing reply unknown. Intake reuses
  a verified `auth.test` for ten minutes; the window and the write always read it afresh.
- **GitHub PR creation checks are snapshots.** The create API has no expected-head-SHA argument. Beacon checks
  the pinned head immediately before the POST and requires a matching receipt for success. A concurrent push
  can still make GitHub open a PR at a different commit; Beacon does not retry or undo such a write.
- **Slack is read by search and by watermark.** Search indexes with a delay, which the 15-minute lookback covers;
  mentions are searched over 7 days, which also finds one an edit added. A quiet followed thread or group direct
  message is read every 15 minutes, so a message there can arrive that late; a deletion is checked every 15 minutes,
  20 a pass, so it can take longer when many asks are open. An edit that adds a mention in a message Beacon read
  only by history or replies, not search, is not seen.
- **An installed app's OAuth secret is not secret to Google.** Google treats a Desktop app's client secret as
  public; what protects the grant is the person's consent, PKCE and the refresh token in the unattended vault.
- **Other people are attributed in metadata, not `by`.** Signal accepts `by` only for identities an actor already
  holds, so Beacon records other people in `metadata.actor` (DEC-27). Signal treats it as plain data: it does not
  link it to an actor or let a search by actor find it.
- **Asks are tracked locally.** Beacon knows which asks are open from its own outbox. If the person closes an ask in
  Signal directly, Beacon's next own act on that subject still names it in `closes`, Signal refuses the event with
  `409 conflict`, and the event is recorded as rejected instead of sent.
- **Signal stores state snapshots.** Beacon sends the state fields a rule lists, nested under `state.fields`, with
  `observed_at` and `version` beside them (DEC-28). Signal keeps the latest snapshot per subject. List state fields
  with the same care as other fields: they leave the machine, and Signal does not interpret them.
- **A 400 from before the decided item was stored cannot be rebuilt from the outbox.** The refused body is not the
  item. `beacon cursor reset github`, then `beacon run --once`, re-collects open state and decides a key again if
  that collect yields it. It does not re-read timeline history. An entry with a recorded `409`, or one Signal
  accepted, is not sent again.
- **The hold queue holds content at rest.** Held items are stored in full in the state directory (`0600`). Nothing
  releases or removes them until Phase 5 adds review; status, **Needs you** and `now.beacon.held` show only counts.
- **A public channel's messages, with a rule that lists `body`, go to everyone who reads Signal.** Slack channel
  messages (`channel_message`) and review requests in the channels Beacon reads are recorded so agents need not scan
  Slack. A rule that sends a public channel's `body` plain, as the starter rules do, sends text the whole company can
  already read in Slack, and makes it readable to every reader of Signal too, agents and their model providers
  included; Signal cannot delete it. That is the same audience, not a wider one, only while the channel stays public
  and Signal's readers are the company. A private channel's messages are under `slack:dm:` and leave only sealed.
  With `channels: member`, whether a channel is private is read once an hour: a channel made private in that hour is
  still read as public until then, and anything Beacon already sent from it stays where it was sent.
- **A public channel's thread title is public.** With a rule that lists Slack's `title`, a public channel thread is
  named for its channel and who started it ("#eng: Bob Ross mentioned you"), and every reader of Signal sees that
  name, as they see the event. Direct message, group direct message and private channel threads are personal and
  wait for `slack:dm:*` to be reported restricted and confirmed locally, title included.
- **The Slack name cache holds names at rest.** Display names and channel names, by id, are kept in the state
  directory (`slack-names-<source>.json`, `0600`) for a day, so a pass does not ask Slack again. A dry run does not
  write it.
- **A lease in Signal's lease API is not in the outbox.** It is not an event: renewing it sends the same name, run and
  period each time, and nothing is replayed. Every event body, the claims and the event that closes old claims
  included, is still appended first.
- **Coverage shows when the machine is reading.** A source's heartbeat lease is renewed every few minutes while it
  collects, and its snapshot records its last success and last failure. Any key that can read Signal's leases or
  `beacon:` subjects can tell from them when your Beacon was running and when it stopped or slept, a little more finely
  than the send lease already shows. They say nothing about what was read.
- **The lease follows the local clock.** A handover takes up to two lease periods, and machines whose clocks differ
  by more than a period may disagree on the current period.
- **Beacon trusts the machine it runs on.** The action status socket shares read access among unattributed
  same-user peers that know the exact proposal ID. This supports reconnects and CLI follow-up without trusting
  a client label or PID. A runner ID is a reference, not authority. Your user's processes can read plaintext state and the unattended
  vault, replace the executable, unit or proxy, or tamper with the browser. A passkey proves presence, not what a
  compromised browser displayed. A memory read during approval can expose the data key or a PRF output. A backup
  containing both the unattended database and key opens it. A terminal dry run can print private item content.
  Linux trusts the local Secret Service bus.
- **The server trusts the approval app's question, playbook and decision claims.** The passkey requirement is enforced by Beacon's review
  service, not independently by Signal. An attacker who takes the bound approval-app key from the unattended vault
  can bypass Beacon and fabricate a claim that Signal accepts. This is not protection from same-user state tampering.
- **A stolen browser cookie works until its session expires or is revoked.** Each approval in that same
  browser session moves the 30-day idle deadline for the original cookie and every copy, up to the absolute
  deadline 90 days from sign-in. A copy from a browser you keep using can therefore work until day 90 unless
  you revoke it. It can read review data (including the exact collector requests in **Sent to Signal**) and use session-only controls, such as Decline, Stop and Sign out,
  but cannot approve. Revoke the affected browser in Settings or run `beacon sign-out --all` and sign in again.
  Beacon uses the system clock across restarts; a session whose expiry was observed and pruned does not come back
  if the clock moves back.
  Revocation does not undo actions already approved. If sign-out cannot confirm persistence, stop Beacon,
  fix the state directory permissions or storage, and run `beacon sign-out --all` before restarting. Do not
  restore an older session file from backup.
- **Same-user writes to service state can add a session.** A process running as the person with write access
  to the state directory can add a session to `review-sessions.json`. This is service-state tampering, not
  approval authority. A copy of the session file alone yields neither a cookie nor a form token. If you suspect
  tampering, stop Beacon from a trusted environment, remove the source of access, check the service, proxy and
  state for other changes, and clear sessions with `beacon sign-out --all` before restarting.
- **A synced passkey can sign in and approve without the Mac.** A session cookie alone grants read and limited
  control access, not a new approval grant. **End now** works from any signed-in session. **Try again** needs a
  passkey session with a verified assertion at or after the current window opened; it uses the proposal's original
  local-peer evidence and rechecks coverage. A copied cookie shares the session's assertion history and can retry
  if that session qualifies. A `beacon open` session never qualifies. A device
  on the owner's tailnet account with the enrolled synced passkey can sign in and then approve or open or renew a
  window with a separate PRF-capable assertion, without a code from the Mac. This includes a
  lost or stolen device if its holder can pass user verification (which may be the phone's passcode). Remove the
  lost device from the tailnet and passkey sync account, revoke browser sessions, and, with Beacon stopped, run `beacon setup --reset-passkeys` to invalidate the
  enrollment. The Tailscale login header filters traffic; it is not the browser's session.
- **Passkey sign-in has a site-wide limit.** Beacon issues at most twenty new challenges in any rolling two
  minutes. Reloading with the same live, unused challenge does not count. Each slot clears two minutes after
  issuance, even if the challenge was used; a full budget can delay a new challenge for up to two minutes.
- **Shutdown can interrupt a collect or send.** The reaper escalates from TERM to KILL after 15 seconds. An
  unfinished send is recovered by the collector's existing outbox rules. A failed collector can restart with
  backoff only while the app is running. Cleanup without a verified acknowledgement is
  unconfirmed. These guarantees cover app-supervised services, not an independent terminal run or legacy job.
- **Beacon trusts the configured Signal host with delivered data, not local approval.** It checks TLS but does
  not protect what the store does with data after it arrives. See [what Beacon authorizes locally](#what-beacon-authorizes-locally).
