# Local attention reader

`internal/attention` is a host-side Go library for “What needs me?” There is no Beacon CLI, MCP tool, or service
caller for it. It does not change `propose_agent_run` or `get_run_receipt`, read reports, or start a run.

The trusted host pins a bare HTTPS origin, distinct reader, human and collector actor IDs, the human's handle
(without `@`), and 1–100 work threads (one outside subject, `thr_…` ID, number and local display label each).
For each selected subject the host also pins the configured Beacon source name that covers it. The name is not
inferred from the subject's prefix, aliases or Signal content, and the host is responsible for knowing the
collector configuration's scope. None of the pins comes from tool arguments or a Signal response. `Read` takes
a separate, dedicated `keychain.Secret` in memory; it opens no vault, stores no credential, and does not accept
the collector or approval app as a reader. `Egress` declares the same origin the reader's transport allows. A
future integration must include it in the host's egress report before enabling it. TLS is verified; there are no
environment proxies or redirects.

Each call verifies `/api/me` (the pinned non-approval `agent`, exactly `read`, not a curator, working for the
pinned human) and checks that the pinned human is active and has the pinned handle. Before reading work, the
same reader key reads `/api/actors/{collector_id}`. The collector must still be the pinned active integration,
not an approval app, and work for that human. A missing or mismatched actor record returns no items, even if the
collector's last coverage report looks healthy and its heartbeat has not expired. The reader resolves the selected
subjects before and after reading work, requiring the pinned IDs and numbers on live, unarchived threads. The
two work reads are:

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

After a successful work read the reader checks DEC-42 coverage for each distinct pinned source, using the same
read-only key and origin. It reads `GET /api/state?subject=beacon:coverage:<handle>:<source>` and, when that state
could establish coverage, confirms its exact `beacon.coverage` event with `GET /api/events/{id}?text=false`. The
subject, direct writer (the pinned collector) and state must agree. A verified source needs a recent successful
pass with healthy coverage: not failing, cut, paused, rate limited, history-expired or otherwise limited (such as
by a Slack channel gap). It also needs a live `GET /api/leases?name=beacon:heartbeat:<handle>:<source>` heartbeat
held by that collector for the same reporting instance. The lease cannot outlive its reported TTL at the reader,
and the last success must be less than one heartbeat lifetime old (three source intervals, at least six minutes).
A heartbeat alone is not coverage. Snapshots are published on change, so even a healthy quiet source can age out
of this check. The reader neither renews a lease nor requests a refresh.

`Complete` requires `SignalComplete` and `verified` coverage for **all** selected sources. Coverage returns only
the locally pinned source names and fixed statuses (`verified`, `missing`, `stale`, `limited`, `failing`,
`mismatched`, `invalid`, `unavailable`), never coverage records, IDs, times, reason text or leases. With only a
coverage gap the work result stays available but is explicitly partial (`signal_complete: true`,
`complete: false`), even when empty. If Signal rejects the key, the reader still releases no evidence.

An empty complete result means no visible work on this selection with verified collector coverage for its pinned
sources. It says nothing about other subjects or sources, the person's entire queue, work outside the configured
scope or rules, or whether every observed item reached Signal. These separate reads cannot detect every concurrent
change, late coverage report or upstream lag, and are not evidence for approval or dispatch. The reader takes at
most one page of 100 from each work list and up to three reads per selected source, caps replies at 2 MiB, and has
a 30-second deadline. Tests use only in-memory HTTP fixtures.
