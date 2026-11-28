# Local attention reader

`internal/attention` is a host-side Go library for “What needs me?” There is no Beacon CLI, MCP tool, or service
caller for it. It does not change `propose_agent_run` or `get_run_receipt`, read reports, or start a run.

The trusted host pins a bare HTTPS origin, distinct reader and human actor IDs, and 1–100 work threads (one
outside subject, `thr_…` ID, number, and local display label each). None comes from tool arguments or from a
Signal response. `Read` takes a separate, dedicated `keychain.Secret` in memory; it opens no vault, stores no
credential, and does not accept the collector or approval app as a reader. `Egress` declares the same origin the
reader's transport allows. A future integration must include it in the host's egress report before enabling it.
TLS is verified; there are no environment proxies or redirects.

Each call verifies `/api/me` (the pinned non-approval `agent`, exactly `read`, not a curator, working for the
pinned human) and checks that the pinned actor is an active human. It resolves the selected subjects before
and after reading work, requiring the pinned IDs and numbers on live, unarchived threads. The two work reads are:

- `GET /api/queue` for the pinned person, `status=open`, `ball=me`, and the selected subjects.
- `POST /api/search` grouped by event, with an AND of `ask.open=true`, `ask.to=<pinned human ID>`, and
  `thread.number in` the selected decimal strings. There is no `viewer`. Search hits do not echo the addressee;
  the Signal filter supplies that binding, corroborated by the queue's open asks where the reads overlap.

Work reads use `text=false` (Signal DEC-471). This does not suppress all plain text at the server. Beacon drops
raw rows, plain or sealed content, titles, drafts, display names, URLs, cursors, and error details. A successful
result groups evidence under the locally pinned labels and thread references. Evidence is deduplicated by event
ID and carries a fixed kind and either the triage's `set_at` or the asking event's `occurred_at`.

`Complete` means only that the visible selection passed all checks. An empty complete result is not a statement
about other threads or the person's entire queue. Missing, malformed, or cached responses with positive `Age`,
binding mismatches, changed thread activity, and triage that predates the thread's latest activity (including at
`checked_at` when supplied) return a fixed error and **no** evidence. Page cursors, count gaps, folded queue
children, and truncated subject lists are incomplete, not followed. The reader takes at most one page of 100
from each work list, caps replies at 2 MiB, and has a 30-second deadline. An old ask can still be open: its age
alone is not a freshness failure. These are separate reads, not a transaction; they cannot detect every concurrent
change or upstream lag, and are not evidence for approval or dispatch. Tests use only an in-memory HTTP fixture.
