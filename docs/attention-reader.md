# Local attention reader

`internal/attention` is a host-side Go library for “What needs me?” Only the opt-in [`beacon local-session-host`](local-session-host.md)
exposes it as a no-arguments MCP tool. It does not change `propose_agent_run` or `get_run_receipt`, read reports,
or start a run.

The trusted host pins a bare HTTPS origin, distinct reader, human and collector actor IDs, the human's handle
(without `@`), and 1–100 work threads (one outside subject, `thr_…` ID, number and local display label each).
For each selected subject the host also pins the configured Beacon source name that covers it. For each such
source, `Binding.Sources` explicitly sets `RequireChannelReach` for Slack or `NoChannelReach` for a source that
does not report channels. The host must know the collector's configured source kind and scope: neither the source
name nor the requirement is inferred from a subject, alias or Signal response. An omitted requirement fails the
binding. `New` copies the selected pins; none comes from model or tool arguments. `Read` takes a separate,
dedicated `keychain.Secret` in memory; it opens no vault, stores no credential, and does not accept the collector
or approval app as a reader. `Egress` declares the same origin the reader's transport allows, listed by
`beacon egress --host-binding FILE`. TLS is verified; there are no environment proxies or redirects.

Each call verifies `/api/me` (the pinned non-approval `agent`, exactly `read`, not a curator, working for the
pinned human) and checks that the pinned human is active and has the pinned handle. Before reading work, the
same reader key reads `/api/actors/{collector_id}`. The collector must still be the pinned active integration,
not an approval app, and work for that human. A missing or mismatched actor record returns no items, even if the
collector's last coverage report looks healthy and its heartbeat has not expired. The reader observes coverage
next, before reading work. It resolves the selected subjects before and after the two work reads, requiring the
pinned IDs and numbers on live, unarchived threads. After those checks it repeats the reader grant and actor
checks with the same key, even when the work is empty. The host separately verifies that the exact key is still
dedicated to this reader in the active vault. The two work reads are:

- `GET /api/queue` for the pinned person, `status=open`, `ball=me`, and the selected subjects.
- `POST /api/search` grouped by event, with an AND of `ask.open=true`, `ask.to=<pinned human ID>`, and
  `thread.number in` the selected decimal strings. There is no `viewer`. Search hits do not echo the addressee;
  the Signal filter supplies that binding, corroborated by the queue's open asks where the reads overlap.

Work reads use `text=false` (Signal DEC-471). This does not suppress all plain text at the server. Beacon drops
raw rows, plain or sealed content, titles, drafts, display names, URLs, cursors, and error details. A successful
result groups evidence under the locally pinned labels and thread references. Evidence is deduplicated by event
ID and carries a fixed kind and either the triage's `set_at` or the asking event's `occurred_at`.

`SignalComplete` means the selected Signal work reads passed. Missing, malformed or cached work responses with
positive `Age`, identity or work binding mismatches, changed thread activity, and triage that predates the thread's
latest activity (including at `checked_at` when supplied) return a fixed error and **no** evidence. Page cursors,
count gaps, folded queue children and truncated subject lists are incomplete, not followed. An old ask can still
be open: its age says nothing about upstream freshness.

For each distinct pinned source the reader observes DEC-42 coverage using the same read-only key and origin. It
reads `GET /api/state?subject=beacon:coverage:<handle>:<source>` and, if that state looks healthy, checks its exact
`beacon.coverage` event with `GET /api/events/{id}?text=false`. The subject, direct writer (the pinned collector)
and state must agree. A `last_observed_ok` status requires a recent report of a successful pass that was not
failing, cut, paused, rate limited, history-expired or otherwise limited. It also requires a live
`GET /api/leases?name=beacon:heartbeat:<handle>:<source>` heartbeat held by that collector for the same reporting
instance. The lease cannot outlive its reported TTL at the reader, and the reported last success must be less
than one heartbeat lifetime old (three source intervals, at least six minutes). A Slack report without channel
reach is invalid for this check, even if the whole block is absent. Reporting zero channels is valid with all
counts explicitly zero, `channels_behind: false` and no oldest-read time. A source pinned as `NoChannelReach`
must omit those fields. Slack gaps, waiting or never-read channels, and stale channel watermarks do not pass.

**Last observed health is not proof of current coverage.** The reporter publishes snapshots on change, no more
than once per source every five minutes. A limited pass can leave a recent healthy report in Signal and keep or
renew the same heartbeat. A healthy history and a limited history can therefore look identical to the reader.
Rereading the same snapshot and heartbeat cannot resolve that ambiguity. A pass can also publish work before its
coverage; a report published after an empty work read cannot certify it. The reader uses the observation made
before work and does not replace it with a later report, retry work, renew a lease or request a refresh. Even a
healthy quiet source can age out of the check.

With this producer `Complete` is always false. If the Signal work checks pass, work stays available but is
explicitly partial (`signal_complete: true`, `complete: false`), even when empty or coverage is unavailable.
Coverage returns only pinned source names and fixed statuses (`last_observed_ok`, `missing`, `stale`, `limited`,
`failing`, `mismatched`, `invalid`, `unavailable`), never coverage records, IDs, times, reason text or leases. A
Signal authorization refusal (HTTP 401 or 403) on **any** read, including coverage, returns a fixed error and no
items, coverage or all-clear.

An empty result means only that the selected Signal reads returned no visible work. It says nothing about other
subjects or sources, the person's entire queue, work outside the configured scope or rules, or whether every
observed item reached Signal. The separate reads are not transactional, cannot detect every concurrent change or
upstream delay, and are not evidence for approval or dispatch. The reader takes at most one page of 100 from each
work list, makes up to three requests per selected source with a 10-second total coverage budget, caps replies
at 2 MiB, and has a 30-second overall deadline. Tests use only HTTP fixtures, including loopback TLS for stdio.
