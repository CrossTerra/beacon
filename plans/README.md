# beacon — plan of plans

This directory holds work to be done. `docs/` holds how the system works. When a phase completes, its durable
content (config format, rule grammar, event shapes) moves into `docs/`, and the phase is marked `complete`.

Read this file in full before writing code, especially **Decisions**. A decision here overrides anything older.

The cross-platform approval service in Signal's plan 13.01 supersedes the native app, its signing and the old
collector LaunchAgent. See [the current installer](../docs/install.md) for platform and vault behavior.

## Goal

One agent per person that turns activity in the services they use into a small number of actionable events in
Signal, without handing those services' credentials or unfiltered content to anyone. An agent that reads Signal
(for example a sweep that tells a person what needs them) then reads one log instead of polling every service.

## Decisions

| # | Decision |
| --- | --- |
| DEC-1 | Go. One static binary with a CLI and a background mode. A native menu-bar shell for macOS can wrap it later. Few dependencies, each one justified in its pull request. |
| DEC-2 | Source credentials live in the OS keychain and never leave the machine. Each source uses the person's own OAuth or API token. |
| DEC-3 | Default deny. Nothing is sent unless a rule matches it with `send` or `hold`. |
| DEC-4 | Three tiers per item: `send` (automatic), `hold` (local review queue, sent on approval), `never` (dropped, logged locally). |
| DEC-5 | Rules are a YAML file the person owns and reviews like code. First match wins. Rules match on source fields (source, project, repository, channel, sender, label, type, whether the person is addressed). |
| DEC-6 | Each source has a fixed field list. A rule names the fields it sends. Full bodies leave when a rule names `body`. Attachments and file contents are out of scope for the first release. |
| DEC-7 | The classifier is optional and local by default. It sees only items the rules allowed and may only narrow them (`send` to `hold` or `never`, `hold` to `never`). A hosted model is an explicit setting listed by `beacon egress`. |
| DEC-8 | Every request body is appended to a local outbox before it is sent. A pending retry resends the stored bytes, because Signal answers a key it already holds with a different body with `409 idempotency_conflict`. A body Signal accepted is never resent. A `409` is final except for `conflict` with `details.field` equal to `/by/identity`, which is retried using the stored bytes while the entry is pending. A recorded `409` is never retried or decided again. A `400` with no stored item is not a decision: a later collect may decide that key and append a new attempt. Any other refusal may be decided again by the current rules and sent only by `beacon outbox retry --rejected`, and only fields both the stored decision and the current rule list. A field the rule did not list is not stored. |
| DEC-9 | One event per change of state. The event key is `<source>:<native id>:<version>`, where the version is the source's own marker (an `updated` time, a status, a message id). The same change always produces the same key. |
| DEC-10 | Subjects are the source's stable id, so other writers about the same thing land on the same thread: `github:pr:<owner>/<repo>#<n>`, `jira:<KEY>`, `slack:<channel>:<thread ts>` for channels. Personal sources carry the person, because their ids are per mailbox or shared between participants: `gmail:<person>:thread:<id>`, `calendar:<person>:<event id>`, `drive:<person>:<file id>`, `slack:dm:<person>:<channel>:<ts>` (a direct message's day since DEC-38). Signal restricts these prefixes to their owner and refuses a write naming another person (Signal phase 11). Event keys are unique per writing actor, so two people's Beacons can record the same message. |
| DEC-11 | Beacon writes as one Signal integration actor per person, with `write` and `relay` scoped to the identity prefixes of its sources (`github:*`, `slack:*`, `email:*`). Narrowed by DEC-27: `by` records the person's own acts only; anyone else who caused a change is recorded in `metadata.actor` when a rule lists `actor`. |
| DEC-12 | Beacon asks for attention only for its own person, and only when a rule says so (`ask: me`). Routing work to other people belongs to agents that read Signal. |
| DEC-13 | Rule proposals, not silent learning. When the person dismisses items, Beacon can propose a rule. A proposal changes nothing until it is accepted, and an accepted proposal is a diff to the rules file. |
| DEC-14 | No telemetry, update check or crash reporting. Egress is the source APIs, the Signal host, and a hosted classifier only if configured. |
| DEC-15 | Nothing is specific to one organization. The Signal URL, sources, identities and rules are configuration. |
| DEC-16 | Releases are reproducible from a tag, signed, notarized on macOS, and ship an SBOM. |
| DEC-17 | Threads follow the native object. Beacon writes with `open` on the object's subject, so each pull request, issue, mail thread, Slack thread, calendar event and document is one thread. Links across sources are recorded only from explicit references (an issue key in a pull request's title or branch, a URL in a message) as `metadata.references`. Beacon never merges threads; a filer may. |
| DEC-18 | A change of state is defined per source (see **Change markers**). Edits, reactions, read receipts and label churn are not events. |
| DEC-19 | The person's own acts are events: a reply sent, a review submitted, an issue transitioned, a message posted in a thread Beacon follows. They are what closes an ask. Without them a reader has to guess whether something was answered. |
| DEC-20 | An own act on a subject with an open ask to the person closes that ask (`closes`, outcome `handled`). Another person's answer in the same thread closes it only when a rule says so. |
| DEC-21 | `ask: me` in a rule sets `to: me`, with priority from the rule and `due_at` from the source when the source has one (an issue's due date, a calendar start). Without `ask`, an event is recorded and asks no one. |
| DEC-22 | The classifier is a local OpenAI-compatible endpoint (Ollama or llama.cpp) serving a small open-weights instruct model. Each decision is kept in a local decisions log with the model digest, the prompt hash and the answer. Decisions are never sent. Until Phase 6, rules and `hold` do the work. |
| DEC-23 | The first run reads open state, not history: open pull requests the person wrote or was asked to review, unresolved issues assigned to them, inbox and starred mail from the last 14 days, direct messages, mentions and followed threads from the last 7 days, and calendar events in the next 7 days. It is always a dry run. Sending starts only after the person accepts its summary. |
| DEC-24 | A seed file can carry decisions from an earlier triage system (`<source id>`: `never` or `send`), so items already dismissed stay dismissed. |
| DEC-25 | One Beacon per person, one active instance. The instance holds a lease in Signal (a claim event renewed every few minutes); another machine collects but does not send while the lease is held. Cursors, the outbox, the queue and the decisions log stay local. |
| DEC-26 | Local agent sessions are a source. A coding agent's session that finishes, fails or stops for a decision is an event on the work it was started for, so whoever delegated the work does not have to poll it. |
| DEC-27 | Signal resolves `by` only to an identity an actor already holds (otherwise `422 identity_not_found`), reads `me` in `to` as the acting actor (Signal DEC-122), and lets only the addressee or the asker close an ask. So: `to` names the person's Signal handle from the config, never `me`. `by` is set only on the person's own acts, from the identities the config lists for the person. Anyone else who caused a change is recorded in `metadata.actor`, and only when the rule lists `actor`. Beacon writes every ask without `by`, so Beacon is the asker, and an event written for `close_by_others` (also without `by`) closes the ask as the asker. Email identities are `email:`, not `mailto:`. When Signal records external identities (Dependencies on Signal, item 5), attribution can move from `metadata.actor` back to `by`. |
| DEC-28 | Events carry a state snapshot. When a source returns the object's current state, the event's `state` holds the fields that describe it now (for a pull request: state, head commit, review decision at head, mergeable, checks; for an issue: status, assignee, due date), with `observed_at` and the source's version marker. The fields that may appear in `state` are listed per source like any other field, and a rule names them. |
| DEC-29 | One authoritative event per act. An observation of a merge, comment, review, transition or message carries the source's own id in `metadata.native`, namespaced (`github:merge:{sha}`, `github:comment:{id}`, `github:review:{id}`, `slack:message:{channel}:{ts}`, `jira:changelog:{id}`, `jira:comment:{id}`, `gmail:message:{id}`), on the subject an agent's act would name as its target. GitHub subjects are compared in lowercase. Beacon does not look the act up and does not drop the observation: Signal folds the two (Signal DEC-344, DEC-346). The id is opaque, with no `@` and no content, and stays plain when the event is sealed (DEC-31). |
| DEC-30 | A rule may seal: `seal: owner` or `seal: owner+agents` on a `send` or `hold` rule puts every listed field in the request's `sealed` part, except those in `plain`, which never holds `body` or `actor`. Signal encrypts sealed parts at rest (Signal 12.08); Beacon handles no keys. |
| DEC-31 | The envelope outside `sealed` is fixed in code (Signal DEC-252), and `metadata.native` is only the source's opaque id, never a Message-ID or a domain (Signal DEC-264). |
| DEC-32 | Bodies from personal sources leave only sealed: a `rules check` error, and `body_needs_seal` at run time. |
| DEC-33 | `seal.owner` (words, senders, labels) raises an item to `owner` on the machine and never lowers one; a matching item on a shared subject is held as `sensitive_shared`. |
| DEC-34 | A subject never goes down a level. |
| DEC-35 | Notes and transcripts take their meeting's level. |
| DEC-36 | Sealed rules may `send`; plaintext personal content stays `hold` until checked. |
| DEC-37 | Gmail `cc`, `participants`, `thread_participants`, `bulk`; Calendar `attendee_addresses`; Drive `transcript_created` and meeting fields. |
| DEC-38 | A Slack direct or group direct message has one subject per conversation per local day, `slack:dm:<person>:<channel>:<YYYY-MM-DD>` (the day its thread root was posted), not one per top-level message: a busy DM was dozens of threads. A reply in a thread stays on its root's subject. The person's own message there closes only the asks it answers that day (`close_only`): the top-level messages before it, or its thread. Refines DEC-10 and DEC-17; private and public channels are unchanged. |
| DEC-39 | The lease writes no visible event where Signal can avoid one. Where Signal offers leases (Signal DEC-280), the lease is a row there, renewed once a `lease.period` (default 15 minutes) for three periods; where it answers 404, a claim event per period, which asks no one. Once held, one event withdraws the asks earlier claims left (612 lease events, a third of everything, each a self-ask) and their thread is archived. A sealed thread's title goes in `sealed.open.title` (Signal DEC-281). Refines DEC-25. |
| DEC-40 | Slack channel messages are items (Winton, 2026-11-15: everything should live in Signal, so Bosun stops scanning Slack). `channel_message` is someone else's message, top level or reply, in a channel Beacon reads that no earlier type claims; it never asks unless a rule says so. `channels: member` reads every public and private channel the person is in (`users.conversations`, hourly). Subjects: a thread with replies is `slack:<channel>:<root ts>` (private: `slack:dm:<person>:<channel>:<root ts>`) as before; a top-level message with no replies when read is on its channel's local day, `slack:<channel>:<YYYY-MM-DD>` (private: under `slack:dm:`), as DEC-38 groups direct messages. A root that gets replies after it was sent stays on the day, and its replies open the thread's subject: events are immutable, and moving it would split the root from its replies either way. `@here`/`@channel`/`@everyone` mention the person only in a channel named by id; in one read by membership they ask the room and are channel messages. Public channel bodies may leave plain (DEC-32), which sends text the company can already read in Slack to every reader of Signal. Refines DEC-10, DEC-17 and DEC-38. |
| DEC-41 | Each source runs on its own loop, with its own interval (`sources[].interval`; defaults Slack 15 s, Gmail 30 s, GitHub and Jira 60 s, Calendar and Drive 120 s, a fixture `poll_interval`), measured from the end of its pass. Collecting touches nothing shared and runs concurrently; deciding, recording and sending stay one pass at a time under one lock, with the outbox, the queue, the cursors and the lease shared as before. Each source's own rate limiting is unchanged. A pass that fails the run stops every loop. A wall clock that runs 30 s or more ahead of the monotonic clock between two checks is a sleep: every source makes a pass at once, the sleep is logged and recorded, and pass times are monotonic. Replaces one sequential pass over every source and a fixed `poll_interval` wait (measured Nov 16 to 18: p50 81 s a pass, Slack last, Slack events in Signal at p50 about 160 s). `--once` and `--first` stay one sequential pass. |
| DEC-42 | Coverage is reported. After each source pass the send loop records the source's last success, last failure and reason code, consecutive failures, cut and rate-limit flags, and Slack's channel reach (read of total, never read, waiting, gaps, oldest read) in `coverage.json`, shown by `beacon status --coverage`. While it holds the send lease it reports to Signal as Signal's executors do (Signal DEC-427): a heartbeat lease per source (`beacon:heartbeat:<handle>:<source>`, renewed after a pass that collected), and a `beacon.coverage` state snapshot on `beacon:coverage:<handle>:<source>` when the coverage changes, at most one per source in five minutes, through the outbox. A source is failing after two failed passes in a row. Coverage carries names, times, counts, flags and fixed codes only; it asks no one (DEC-12). |
| DEC-43 | On a check-runs 403 explicitly denying a personal access token (not a rate limit), Beacon uses GitHub's `clean` or `has_hooks` verdict and passing commit statuses for the pinned head. All Actions runs on that head must be complete and have valid start times. The most recently started run per workflow (by `run_started_at`, then run number, then attempt) must pass. Beacon does not verify individual Actions jobs or check runs from other apps; for those it relies on GitHub's merge-state verdict. Beacon rechecks the head and base. It records fallback mode in the frozen journal approval and compares it at final reads, which cannot use weaker evidence: workflow runs do not satisfy a legacy jobs-mode approval. Absence means normal check-run evidence. The mode is not part of `approved_hash`, which Signal recomputes from the fields it receives. The executed or failed record names the frozen mode's evidence, preserving legacy wording on replay. The list of required checks verified only by GitHub is shown at review, not bound to the approval. GitHub enforces branch rules at the merge call. |
| DEC-44 | [Signal pairing](signal-pairing.md) exchanges a confirmed-origin, one-use code offline and commits separately bound role keys together after confirming the person. For new collectors it narrows DEC-11 to exact attached identities; existing administrator grants are unchanged. Rotation preserves actor and journal pins. |
| DEC-45 | `beacon mcp` sends the app's own requests, not collector items, only to the paired Signal origin and only as the assistant. Before forwarding it runs pairing's checks on the bound actor, exact scopes and permitted actor capabilities. Fresh pairing pins the assistant in its preparation; existing administrator-made collector installations trust the sole assistant vault binding without migration or another pairing, and reject competing slots as pairing does. There is no fallback credential and no app registration in this command. |
| DEC-46 | `beacon connect` registers only the installed Beacon stdio server, never a Signal credential. Files Beacon edits itself (Claude Desktop add on macOS, Codex add and remove, OpenCode remove) use verified atomic edits. Claude Desktop is add-only and refuses a different `signal` entry. Files changed by the app's own command (Claude Code add and remove, OpenCode add) use parsed MCP checks before and after, without staging or repairing the app's file. See [trust model](../docs/trust-model.md#connecting-an-ai-app-to-signal). |
| DEC-47 | A separate approve-all passkey challenge binds an ordered sheet of pending requests (possibly empty) and a single window for all action types, with a wall-clock deadline of at most three hours. The opening and listed individual approvals commit together. Opening and ending records go to Signal. Only the configured GitHub and Slack write tokens can be held, in locked memory, erased on end. The socket can inspect or lock the window but cannot grant it. The macOS control stays compiled off until a separate change implements dispatch under a window; no unlisted request can dispatch without an assertion. |
| DEC-48 | The signed-in review homepage shows **Needs you** in proposal order and an **Incoming** feed of requests and outcomes, one item per approval journal proposal including its runner summary. The feed uses existing frame times and sequence, paged by newest recorded change, without new stored data or a broader homepage content policy. Existing review and passkey flows stay unchanged. |
| DEC-49 | Incoming and Needs you may show bounded, escaped draft excerpts, display-only GitHub title and author from a separately metered intake read (optionally narrowed by repository), and links built from known provider web origins and validated IDs. No reports, stored checkout paths, credentials, notes or free failure text. The optional journal label is never hashed or delivered to Signal. Approval controls and the collector boundary are unchanged. |
| DEC-50 | `agent.run` accepts `provider/model` with an optional reasoning-effort suffix `#[a-z0-9_-]{1,32}`. The entire ID must match `agent-runs.json` exactly at proposal and approval. Review, approval hashes, launch and journal records use the full ID without normalization. |
| DEC-51 | Approve-all can dispatch only a newer proposal with verified same-login socket-holder evidence outside all Beacon coalitions this boot, no run attribution, no opt-down and the required locked binding. Approval and start are durable together, using the same dispatch checks and one-shot claim as individual approval. The sixth per minute or eleventh per hour ends the window; the opening batch does not count. See [Go approvals](../docs/go-approvals.md#approval-windows). |
| DEC-52 | A distinct `sign_in` assertion uses the existing passkey with user verification, the canonical origin and a two-minute, single-use, browser-bound nonce. It never requests PRF, opens the write vault or authorizes an action. The `beacon open` fallback remains; see DEC-54 for session authority, lifetime and revocation. |
| DEC-53 | Review feed cards lead with the request and labeled state badges, with local and relative times and precise UTC history. Standing items are partitioned out before paging Incoming. Quote any nonempty bounded, sanitized, explicitly claimed reason from the local proposal, never from sealed delivery. Link public GitHub PRs independently of intake labels and link only validated, confirmed merge commits. No approval or hash inputs change. |
| DEC-54 | Browser sessions survive restarts in private `review-sessions.json`: SHA-256 of the cookie, sign-in method, origin, credential ID if applicable, fixed browser label and times. Derive the form token from the cookie. A passkey session lasts 30 days from the last verified assertion in that same session, never more than 90 days from sign-in. Approving in that session renews every copy of the cookie within that limit. `beacon open` lasts 12 hours without renewal and can only displace another open session (10 open, 50 total). To recover from a stolen cookie, revoke it in Settings or run `beacon sign-out --all`, then sign in again. A passkey reset or origin change revokes all. Try again needs a verified assertion in that passkey session at or after the current window opened; any signed-in session can end the window. No new approval authority. |
| DEC-55 | GitHub and Slack get one 12-second provider-read allowance per action, starting after credential acquisition, not one flat allowance for a review batch. `/freeze` requires a valid session and form token; any admitted same-user socket peer can mint a `beacon open` session. Eligible socket proposals in an open approve-all window also reach preflight. Neither entry point gives new approval authority. Review resolves at most ten actions serially, ending on first failure. A preflight waits up to 30 seconds for the vault and 12 more for provider reads, cut short by the 60-second selection ceiling; only this authenticated, validated route gets five extra seconds to write its response. A late vault open retains its slot until it returns and its secret is cleared. Run resolution and standing window dispatch retain 12-second outer bounds; window preparation is unchanged. Read-back can wait for an uncancellable vault open plus 12 seconds. The two shared preflight slots, 120 hourly provider reads, session limits, and standing starts (five per minute and ten per hour) do not change: back-to-back requests could already occupy both slots and spend the read quota. Vault opens are still possible on both slots after the read quota is spent; gating that vault work is a follow-up. Intake and post-verification settings vault access are unchanged. |
| DEC-56 | Refines DEC-49: the merge socket never opens the vault for labels. One worker yields to preflight, final reads and recovery. It holds a read token only within a 60-second batch; shutdown can wait for an uninterruptible vault open. The private sidecar persists the 12 vault opens and 30 GitHub reads per rolling hour, retry times and quota pause across restart. It checks repository, pull request number, base ref and head SHA, collapses Unicode whitespace, and accepts valid GitHub logins with or without the exact `[bot]` suffix. Ready labels are not re-read; rely on the review page's checked title. Older journal labels still display. New labels never enter frames, hashes, challenges or Signal records. |
| DEC-57 | Nov 29 pilot exception to DEC-16: the two invited company participants (engineer and non-engineer, the latter only with one pasted Terminal line) may use an unsigned, unnotarized `v0.x.y-pilot.N` GitHub prerelease. CI still builds reproducibly from the tag and publishes SHA-256 checksums and an SBOM. The single line pins the installer commit over HTTPS; that script pins the helper and binary digests. The trust root is a direct message from a known maintainer, not the raw URL: any public fork can supply a lookalike commit under the CrossTerra URL without compromising CrossTerra. Before sending, confirm the publication commit is on a CrossTerra branch. No automatic updates or wider rollout. Signing and notarization remain required outside this exception. |
| DEC-58 | A new paired collector keeps the DEC-44 starter inert and uses a private, authenticated `signal-collector/` config. GitHub enrollment proves the read grant and exact relay identity; Google binds the Gmail profile to the granted email, reads headers only and requires the personal prefixes. Both preview open state before consent and enable only accepted sources. Rules default-deny; the service starts only the verified send-mode config. A verified running installed service can restart with separate consent; a collector validation failure does not disable approvals. |
| DEC-59 | An `agent.run` may name a linked worktree directly under its checkout's owner-configured absolute root. The owner sets a root only after Signal supports the parameter. The socket refuses a worktree request for a checkout with no configured root before journaling. Beacon opens the worktree without following a root or child symlink, verifies the worktree's Git common directory by device/inode against the configured checkout's `.git`, and verifies the back-link. Beacon does not run Git or create worktrees. The name is hashed with the proposal parameters; review shows both paths and the branch. The pinned directory identity limits concurrent runs to one per directory. Optional owner-listed PATH additions must be absolute directories owned by the service user or root, neither symlink entries nor world-writable, at settings load and before exec. Group write is refused except on macOS for service-user-owned entries in `admin` (GID 80), whose members can already use `sudo` on standard macOS. The service environment is not inherited. |
| DEC-60 | An `agent.run` may hash an optional `continue` parameter naming a prior Beacon runner ID. Intake refuses it before recording unless owner settings enable it after Signal supports the field. Resolve and launch require a finished or failed run recorded as closed in this journal, the same named checkout and worktree and verified directory identity, and a valid OpenCode session ID captured locally from JSON output. Only the journal supplies `--session`; Signal does not receive the OpenCode ID. Review shows the earlier runner, approved model and end time; the new run uses its own approved model. Beacon does not check OpenCode's session database. |

## Change markers

| Source | Events | Version marker |
| --- | --- | --- |
| GitHub | pull request opened, closed, merged, marked ready; review requested or removed; review submitted (state and commit); new head commit on a pull request the person reviewed; check suite conclusion changed on the person's own pull request; comment by someone else; the person's own review or comment; the pull request's state beside a merge, close or check conclusion (`snapshot`, sent only when that change is not) | `updated_at` plus the change's own id |
| Jira | assigned or unassigned; status transition; comment by someone else; mention; due date changed; the person's own transition or comment | changelog id or comment id |
| Gmail | new message in a thread (from someone else, or sent by the person); starred | message id |
| Calendar | created, changed or cancelled; the person's response needed; the person's response changed; the event's state as it enters the next 7 days, and when that state changes (`snapshot`, sent only when the change beside it is not) | event `updated` and `etag` |
| Drive | comment or reply that mentions the person or is assigned to them; the person's own comment, reply or resolve; meeting notes created for a meeting the person attended | comment id, reply id, file id |
| Slack | direct message; mention; reply in a thread the person posted in; the person's own message in a followed conversation; someone else's message or reply in a channel Beacon reads (DEC-40) | message `ts` |
| Agent sessions | started, finished, failed, waiting for input | session id plus state |

## Phases

| Phase | Plan | Status | Depends on |
| --- | --- | --- | --- |
| 1 | Trust core: config, keychain, rules engine, projection, outbox, Signal client, `explain`, `egress`, dry run | complete | — |
| 2 | [First sources: GitHub and Jira](phase-2.md) | complete | 1 |
| 3 | [Google: Gmail, Calendar, Drive (comments and meeting notes)](phase-3.md) | built; live dry run pending | 1 |
| 4 | [Slack: direct messages, mentions, threads the person is in](phase-4.md) | built; live dry run pending | 1 |
| 5 | Review: the hold queue and rule proposals, in the terminal first | pending | 2 |
| 6 | Local classifier | pending | 5 |
| 7 | Release engineering: reproducible builds, signing, notarization, SBOM, install docs | pending | 2 |
| 7a | [Per-user launchd agent](phase-7a.md) | complete | 2 |
| 8 | macOS menu-bar shell | pending | 5, 7 |
| 9 | Local agent sessions as a source (DEC-26) | pending | 1 |
| 10 | [Sealed rules: personal content sealed at rest by Signal, for the person or also their agents](phase-10.md) (DEC-30 to DEC-37) | Part 1 built; live (Part 2) pending | 3, 4, Signal 12.08 |
| 11 | [Sources on their own loops; coverage is reported](phase-11.md) (DEC-41, DEC-42) | built | 7a |
| 12 | [Slack Socket Mode beside polling](phase-12.md) | planned | 4, 11 |

Each phase gets its own plan file with goal, scope, out of scope, design notes, tests and an exit gate before work
starts. Phase 1 is [`phase-1.md`](phase-1.md).

### Phase 1 sketch

- `beacon init`: writes a config with the Signal URL and an empty rules file, and stores the Signal key in the
  keychain.
- `beacon run --dry-run`: collects, applies rules and projection, and prints what would be sent and why, without
  sending. It is the default until the person turns sending on.
- `beacon explain <item>`: shows the matching rule, the classifier's answer if any, and the exact body.
- `beacon outbox`: lists what was sent, with keys, times and the Signal event ids.
- `beacon egress`: prints every host Beacon may contact under the current config.
- Exit gate: against recorded fixtures, every item lands in the expected tier, held and dropped items never reach
  the network, a killed process resumes without double sends, and a retry resends the stored bytes.

## Dependencies on Signal

| Need | Why | State in Signal |
| --- | --- | --- |
| Per-event visibility | Rules may send full bodies from personal sources. Without visibility, any read key can read them. | Designed, not built |
| Batch append | A first sync can produce thousands of events. | Deferred |
| Redaction | Recovery from a rule that sent too much. | Designed, not built |
| An integration actor and key per person, with `relay` prefixes | DEC-11 | Built |
| External identities | `by` for people who are not Signal actors (DEC-27) | Not designed |
| Sealed events (KMS at rest, levels, crypto-shredding) | Personal bodies unreadable from the database, backups and admin-minted keys (Phase 10) | Built on stage (Signal 12.08 part 1, signal#85) |

## Dependencies on Signal, in order

1. **Visibility for personal subjects.** Events on `gmail:`, `slack:` direct-message, `drive:` and `calendar:`
   subjects are visible only to the person whose Beacon wrote them and to actors that person grants. This is a
   first slice of Signal's subject visibility design, and it comes before any rule that sends a body from those
   sources.
2. **Batch append**, before the first real run of Phase 3.
3. **Redaction**, before Beacon is offered to anyone else.
4. **State snapshots and one authoritative event per act** (Signal phase 12), for DEC-28 and DEC-29.
5. **External identities.** Signal records people who are not actors, for example by registering an identity the
   first time a relay names it in `by`, so a relayed event can say who caused it without an admin attaching every
   outside identity first. Until then Beacon records other people in `metadata.actor` (DEC-27); with it,
   attribution moves back to `by`.

## How a reading agent changes

Written for a sweep agent that today polls each service and keeps its own ledger:

- The sweep reads the log after its cursor and the person's open asks. It does not call the services.
- Its triage (priority, next step, draft reply) is written back as events on the same thread, so the next run and
  every other reader see it. The private ledger becomes a query.
- What closed an item is an event: the person's own reply, a merge, a transition. Reconciling stops being a
  heuristic.
- Its own actions (a message sent, a pull request merged, a runner started) are events caused by the item they
  answer, so the record of what was done and why is in one place.
- A watcher on the log replaces the daily batch: a new ask for the person can be triaged within minutes.
