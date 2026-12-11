# Items, events, the outbox and the lease

## Items

Every source yields the same shape (`internal/source.Item`):

| Field | Meaning |
| --- | --- |
| `source` | The source name, lowercase (`github`). |
| `subject` | The source's stable id for the object (DEC-10): 1 to 200 printable ASCII characters. |
| `key` | `<source>:<native id>:<version>` (DEC-9). The same change always has the same key. |
| `type` | The change, lowercase words joined by `_` and `.` (`review_requested`). |
| `event_title` | A short description of this change, used as the event's `title`. Not a source field, and not the object's title. Every service source sets it. Empty means the event title is the `title` field when a rule lists it. |
| `occurred_at` | When it happened at the source. |
| `actor` | The identity of who caused it (`github:user:dana`). |
| `own` | The person caused it (DEC-19). |
| `addressed` | The person was asked or mentioned. |
| `fields` | The source's fixed fields; only names in the source's field list. |
| `references` | Explicit references to other subjects (DEC-17). |
| `due_at` | The source's own due time, when it has one (DEC-21). |
| `priority` | The source's own priority for the object, as `low`, `medium` or `high`, when it has one (a Jira issue's). An ask takes it when its rule sets none. |
| `state` | The object's current state, when the source returned it (DEC-28): only names in the source's state field list. |
| `observed_at` | When the source returned `state`. Required with `state`. |
| `version` | The source's version marker for this change: the last part of `key` (DEC-9). Required with `state`. |
| `close_only` | Ask keys on the item's subject. When set, the item closes only those of them that are open, however its rule or own act would otherwise close. A Slack deletion names the ask the deleted message opened, so other asks in its thread stay open. The person's own message in a Slack direct message names the asks it answers on its day's subject, or its own key, which is never an ask, when it answers none. With `close_siblings_before` it narrows only the asks on the item's own subject. Kept in the stored decision. |
| `covers` | The key of a change this item stands beside, from the same source: a GitHub `snapshot` covers its merge, close or check conclusion, and a Calendar `snapshot` the change of the event it stands beside (none when the event entered the window unchanged or only its state changed). The runner decides it after every other item of the pass and skips it, without recording it, when the covered key was decided `send` in this pass or is pending, sent or replayed in the outbox. |
| `native` | The source's own opaque id. An observation of an act carries it namespaced, `{source}:{kind}:…`, with no whitespace and no `@` (DEC-29, Signal DEC-344): `github:merge:{sha}`, `github:comment:{id}`, `github:review:{id}`, `slack:message:{channel}:{ts}`, `jira:changelog:{id}`, `jira:comment:{id}`, `gmail:message:{api id}`. A Drive file id and a calendar event id stay the bare opaque id. Never a Message-ID header, message text, or anything that names a domain or a person; an item whose `native` holds `@` is refused. It leaves as `metadata.native` on a plain event and on a sealed one, and sealing does not cover it (DEC-31). Kept in the stored decision. |
| `close_siblings_before` | On an own act only, a decimal bound: it also closes an open ask on a sibling subject (one that differs from its own only in the last part) when that ask opened the subject (its key ends in that last part, so it is not a reply inside it) and that last part is less than the bound. Slack sets it to the `ts` of the person's top-level message in a direct or group direct message, for the asks recorded when each top-level message there was its own subject (before DEC-38). The subject must have at least four parts before the last, so the siblings are one conversation. It is kept in the stored decision, so a retry closes the same asks. |

## The request body

`internal/project` builds `POST /api/events` from an item and the rule that matched it. Field order is fixed and
map keys are sorted, so the same item, rule and outbox state give the same bytes.

```json
{
  "subject": "github:pr:acme/app#7",
  "type": "github.review_requested",
  "key": "github:pr:acme/app#7:42",
  "occurred_at": "2026-11-07T11:00:00.123Z",
  "title": "Review requested from dana",
  "open": {"title": "Add retries"},
  "to": ["@winton"],
  "priority": "high",
  "due_at": "2026-11-09T17:00:00.000Z",
  "metadata": {"actor": "github:user:dana", "fields": {"repository": "acme/app", "url": "https://…"}},
  "state": {"fields": {"status": "open"}, "observed_at": "2026-11-07T11:00:05.000Z", "version": "42"}
}
```

| Field | Rule |
| --- | --- |
| `subject`, `key`, `occurred_at` | Always, from the item. `occurred_at` is UTC with milliseconds. |
| `type` | Always: `<source>.<item type>`. |
| `open` | Always (DEC-17): the event lands in the thread for its subject, opening it if needed. `open.title` is the object's title: the `title` field when the rule lists `title`, else the `summary` field when the rule lists `summary`, else the `subject` field (a mail thread's subject) when the rule lists `subject`. It is not a description of this change. Slack's `title` is the conversation's (`DM with Dana Scully · Thu 12 Nov`, `#eng: Bob Ross mentioned you`; [`sources.md`](sources.md#slack)). Signal uses it only when the write opens the thread. |
| `title` | For GitHub, Jira, HubSpot, Gmail, Calendar, Drive and Slack, a short description of the change ([`sources.md`](sources.md)). It is not the object's title, it is not a source field, and it never includes comment, review, note, mail or message text. For a fixture without one, the `title` field when the rule lists it. |
| `body`, `metadata` | Only what the rule lists; see [`rules.md`](rules.md#fields). `metadata.actor` is never set on the person's own acts, whose identity leaves only as `by`. `metadata.native`, when the item has one, leaves whether or not a rule lists a field: it is the source's opaque id, not content. |
| `by` | Only on the person's own acts, as `{"identity": person.identities[source]}`; omitted when none is configured (DEC-27). |
| `to` | `[person.handle]` when the rule has `ask: me` and the item is not the person's own act. Never `me`: Signal reads `me` as the acting actor (DEC-27). |
| `priority` | The rule's priority, with `to`; without one, the source's own (a Jira issue's), when it has one. |
| `due_at` | The item's due time, with `to`. |
| `closes` | On the person's own acts, and on items a `close_by_others` rule sends: the keys of open asks on the same subject, oldest first, at most 20. An own act with `close_siblings_before` adds the earlier asks that opened its sibling subjects. An item with `close_only` closes only the open asks it names. |
| `state` | The state snapshot (DEC-28), in the shape Signal stores: `fields` holds the state fields the rule lists that the item has, and `observed_at` and `version` sit beside `fields`. Omitted when the rule lists none, the item has no snapshot, or none of the listed fields is present. Any other key in `state` is refused. |

Signal plan 12.01 stores the snapshot and rejects a `state` object with any key other than `fields`, `observed_at`
and `version`. The listed fields are nested under `state.fields`. Signal's replay check covers the whole request, so
a retry of a key Signal already holds, with different bytes, is `409 idempotency_conflict`. A key Signal refused and
did not store can be sent again with a corrected body.

DEC-29 is the namespaced `metadata.native` on an observation of a merge, comment, review, transition or message
([`sources.md`](sources.md)). Beacon does not look the act up and does not drop the observation. Signal folds an
observation that names the same subject and native as an act already recorded, in either order (Signal DEC-344,
DEC-346). GitHub subjects are compared there in lowercase.

Open asks are read from the outbox: bodies on the subject with `to` that are pending, sent or replayed, minus
those any such body closes. Beacon writes every ask without `by`, so its integration actor is the asker; an own
act closes as the addressee (through `by`), and a `close_by_others` event closes as the asker (DEC-27).

### Resolution events

GitHub and Jira emit `resolved` evidence during regular change collection. If the whole object is terminal,
the finding applies to that subject; a GitHub review finding carries `close_only` naming its exact review ask.
These items are not projected by ordinary rules. With [`close_when_resolved`](rules.md#close-resolved-asks) on the
asking rule, the collector can write a `github.resolved` or `jira.resolved` event, as the asker, to close one
ask in its outbox. The ask must have been delivered to the configured person, with no `by` or `sealed`, and must
not already be closed or have a pending close in the outbox. The source's resolution time must be strictly
later than the ask's own `occurred_at`, both in regular collection and in the sweep. Missing ask timestamps
and ties do not qualify. The event has the subject, type, key, source
timestamp, empty `open`, and one `closes` key. It has no addressee, actor, title, source fields, state or sealed
content. The key is `<source>:resolved:<SHA-256 of the ask key>`, shared by regular collection and the sweep.
It is appended before sending under the existing lease. A pending close retries the exact bytes; a final refusal
does not trigger another close for that ask. The server may refuse a close if the ask was already closed elsewhere.

Reopening a pull request or issue does not reopen any ask Beacon already closed. A later resolution can close
new asks from the reopened work if it follows their timestamps. A reopened Jira issue that retains a resolution
such as `Fixed` still counts as resolved at the retained resolution date, not at reopening or a later edit.

The daily sweep rechecks eligible asks the outbox has held for **more than seven days**, using the same enabled
source and its read credential. Up to **100 asks per UTC day** are checked across source loops in one collector
state directory. Beacon records the budget in `resolution-sweep.json` under the outbox lock before each lookup,
so failed reads and restarts do not reset it. Sources with eligible asks share the remaining slots even when
their loops finish at different times; sources with fewer candidates leave spare slots to the others. If a
source keeps failing or pausing while its asks stay eligible, it retains its share and those slots can go
unused rather than being taken by another source. Checks rotate within each source across days. The sweep
runs after normal pending sends, while the collector holds its lease, and does not run on a dry run. Beacon neither reads
the server's open asks nor opens sealed content. It skips personal stems, even if restricted, and subjects with a
local seal floor. The sweep does not cover asks missing from the outbox or opened by another actor.

A body over Signal's 64 KB request limit, or with a body over 64 KB, is sent without the body and marked truncated;
if it still does not fit, it is held and the pass reports the item.

### Sealed events

A rule with `seal` ([`rules.md`](rules.md#sealed-rules)) builds a sealed write (Signal DEC-250 to DEC-264). Signal
encrypts `sealed` at rest; the rest is the envelope, fixed in code (DEC-31):

```json
{
  "subject": "gmail:winton:thread:18c2",
  "type": "gmail.received",
  "key": "gmail:18c2:18c9",
  "occurred_at": "2026-11-11T17:00:00.000Z",
  "open": {"title": "Q4 planning"},
  "to": ["@winton"],
  "priority": "high",
  "metadata": {"fields": {"subject": "Q4 planning"}, "native": "gmail:message:18c9"},
  "state": {"fields": {"starred": false, "unread": true}, "observed_at": "2026-11-11T18:00:00.000Z", "version": "18c9"},
  "sealed": {
    "level": "owner+agents",
    "title": "Reply received",
    "body": "…",
    "metadata": {"actor": "email:rahul@example.com", "fields": {"from": "rahul@example.com"}, "references": ["jira:EN-12"]},
    "state": {"labels": "INBOX", "last_from": "rahul@example.com"}
  }
}
```

| Part | Holds |
| --- | --- |
| Outside `sealed` | `subject`, `type`, `key`, `occurred_at`, `open`, `by` (own acts), `to`, `priority`, `due_at`, `closes`. No top-level `title` or `body`. `open.title` only from a field in `plain`, by the same order as a plain event (title, summary, subject). `metadata` holds only `fields` (the `plain` fields), `native`, and `references` when `plain` lists it (Signal DEC-284). `state.fields` holds only `unread` and `starred`, as booleans, with `observed_at` and `version`; it is sent, possibly empty, whenever the rule lists a state field the item has. |
| `sealed.level` | `owner` or `owner+agents`: the rule's level, raised on the machine (DEC-33 to DEC-35). |
| `sealed.title` | The event title (the change's description), else the `title` field. |
| `sealed.open.title` | The thread's title when that field is not plain (the same order: title, summary, subject), with a plain `open` and no plain `open.title` (Signal DEC-281). Signal stores "Sealed item" and opens it for the readers the level allows. |
| `sealed.body` | The body, when the rule lists it. Cut to fit 64 KiB of sealed parts, with `sealed.metadata.truncated: true`. |
| `sealed.metadata` | `actor`, `references` not left plain, `fields` with every listed field not in `plain` (a sealed `title` included), and `truncated`. |
| `sealed.state` | Every listed state field other than the flags. |

The key never holds `@` (Signal refuses one). A sealed write is up to 128 KB (Signal's `SEALED_REQUEST_MAX_BYTES`),
its sealed parts up to 64 KiB, and its metadata up to 32 KB. It is appended to the outbox and resent byte for byte
like any body (DEC-8); Signal compares a retry by decrypting what it stored (Signal DEC-260). `beacon outbox retry
--rejected` never seals a refusal lower than it was decided, nor leaves more plain: it uses the higher of the stored
level, the current rule's and the subject's floor, and only the fields both left plain. Signal answers `503
unavailable` when it cannot reach KMS; the body stays pending.

### Thread titles

A send pass may rename a thread Beacon opened before its source could name it (Slack, once a rule lists `title`;
see [`sources.md`](sources.md#slack) for when). The body is Signal's thread change, about the thread's own subject,
with the title and nothing else:

```json
{"subject": "signal:thread:812", "type": "thread.titled", "key": "slack:retitle:812:3f9c0a1b22de", "metadata": {"title": "DM with Dana Scully"}}
```

The key is `<source>:retitle:<thread number>:<first 12 hex of the title's SHA-256>`. It is appended to the outbox,
under the item's subject (so a personal one waits for its restriction like any pending body), before it is sent,
and a pending one is resent with its stored bytes. Before writing, Beacon reads its first event on the subject
(`GET /api/events/{id}`) and the thread (`GET /api/threads/{id}`): the event must have opened the thread, the thread
must not have been merged, and its title must still be the one Beacon opened it with.

## The outbox

`outbox.jsonl` in the state directory. Each line is one JSON object. The first line for a key appends its body:

```json
{"key":"github:pr:acme/app#7:42","state":"pending","at":"…","kind":"event","subject":"github:pr:acme/app#7","rule":"review-requests","body":"{\"subject\":…}","sha256":"…","decision":"{…}","decision_sha256":"…"}
```

`body` is the exact request body as a JSON string; `sha256` is its digest, checked on every load. `decision` is the
ids, times, listed fields, and event title used to project the body, also checked against `decision_sha256`. An
unlisted field, including a body, is not stored. It stays on the machine and is not part of the request. `beacon outbox` does not
print it. An append from before this was stored has no `decision`. Each later line records Signal's answer and is the key's state from then on:

```json
{"key":"github:pr:acme/app#7:42","state":"sent","at":"…","event_id":"evt_…","status":201}
```

| State | Meaning | Next |
| --- | --- | --- |
| `pending` | Appended and synced; not yet answered. | Sent, with the stored bytes, by the next pass that holds the lease. |
| `sent` | `201`: Signal wrote it. | Final. |
| `replayed` | `200` with `replayed: true`: Signal already had these bytes under this key, for example after a crash between send and record. | Final. |
| `rejected` | Signal refused it with a final 4xx. `status`, `code` and `message` say why. | A recorded `409` is final. A `400` with no stored item is not a decision: the next collect that yields the key decides it again and appends a new attempt. Any other refusal may be re-decided by `beacon outbox retry --rejected` when `decision` was stored. The refused lines stay in the file. |
| `superseded` | The current rules no longer send a refusal. `code` is `hold` or `never`. | Final. Not sent. |
| `expired` | Lease claims only: the claim's period ended before Signal answered. | Final. Never sent again. |

`kind` is `event` for items, `lease` for lease claims and the event that closes old claims, `coverage` for
[coverage snapshots](#coverage), and `status` for [system snapshots](#system-status). The next report of the same
kind sends its pending snapshot first. Pending counts (`run`, the report) count event bodies
only. A line torn by a crash while it was written is cut off the file when a send pass next opens it under the lock (a dry run skips it and changes nothing); it was never synced, so its
body was never sent. The directory is synced when the outbox file is created, so the file itself survives a crash.

### How Signal's answers are handled

| Answer | Beacon |
| --- | --- |
| `201` | `sent`. |
| `200`, `replayed: true` | `replayed`. |
| `409 conflict` with `details.field` equal to `/by/identity` | The identity moved between Signal resolving `by` and writing. Retries the same bytes with backoff as for a `5xx`. If attempts run out, the body stays pending for the next pass. |
| Any other `409`, including `idempotency_conflict` | Final. Recorded as `rejected` and reported by `run` and `outbox`. |
| `429` | Waits for `Retry-After` (at most two minutes), then retries. |
| `5xx`, network error | Retries with backoff (1 s doubling to 30 s, five attempts). Then the body stays pending and the pass stops sending. |
| The lease runs out | Every write, with its retries and waits, runs under a deadline at the end of the lease. A write still waiting then is stopped, its body stays pending, and the pass ends (`lease_expired`). |
| `401` | The pass stops and `beacon run` exits non-zero; the body stays pending. |
| `400` with no stored item | `rejected`, but not a decision. The next collect that yields the key decides it again. |
| Any other 4xx, including `422 identity_not_found` after a retry | `rejected`. `beacon run` does not send it again. `beacon outbox retry --rejected` may re-project it from the stored decision and send the new body. |

### Retrying a refusal

`beacon outbox retry --rejected` runs the current rules on the stored item and sends only what they still send. It
requires `mode: send` and the lease. It logs counts only.

- An entry Signal accepted (`sent`, `replayed`) is not sent again.
- A recorded `409` is not touched. Signal already holds a request under that key, or refused a conflict a new body must not paper over.
- A rejected event with no stored item is counted and not sent by this command. The refused body is not enough to rebuild the item.
- The current rules decide. `send` projects again, and a field leaves only when both the stored decision and the current rule list it. `hold` or `never`, including a seed `never`, records the entry `superseded` and does not send. A rule above the one that matched that could still apply, and that needs a field or actor the stored item does not have, cannot be proved, so the entry is `superseded` as `never` and not sent. A condition the item does have that already fails that rule does not block the send.
- The new body is appended and synced before it is sent. The refused body stays in the file. A pending retry, including one left pending because the lease ran out, is sent later as those exact bytes.
- `closes` includes an ask the outbox still has open, including one an earlier retry in this pass sent. A refusal is not an open ask.

A `400` with no stored item does not count as decided. Signal never stored it, so it must not block a later
decision. When a collect yields that key again, Beacon decides it, appends a new attempt with the decided item, and
sends that body. The refused lines stay in the file. A recorded `409`, and anything Signal accepted, still blocks.

Recovering a `400` with no stored item needs a collect to yield the same key again. A GitHub pass rereads a window before its cursor
(`source.Lookback`, 15 minutes), so a refused key can come back on a later pass, but only if the source still
produces that exact key: a check result for a pull request head is not produced again once the head has moved.

A cursor reset is an option only when normal collection no longer yields the key, and it recovers only items that
are still in open state. For a GitHub source:

```bash
beacon cursor reset github
beacon run --once
```

`cursor reset` removes the committed cursor and does not send. The next send pass reads open state (DEC-23), not
history: open pull requests the person wrote or was asked to review, the current review requests, and checks on
their own open pull requests. Acceptance is left as it is, so the pass records and may send. A `400` with no stored
item is decided again and sent once, with the current projection, if that collect yields the key. The refused lines
stay in the file. A pull request that has since merged or closed, a review already submitted, a comment, or a push
is not read again, so its refused key does not come back. An entry with a recorded `409`, or one Signal accepted, is
not sent again.

## The lease

One instance per person sends (DEC-25, DEC-39). `lease.period` (default 15 minutes) is how often the holder renews.
A lease row is held for three periods (Signal asks for a renewal at about a third of the lease) and a claim for two,
so another instance takes over within three periods of the holder stopping, or two with claims.

**Signal's lease API.** Where Signal offers it (`POST /api/leases`, Signal DEC-280), the lease is a row in Signal, not
an event: it writes nothing into the log, opens no ask and is in no thread. Each send pass that needs it claims
`beacon:lease:<handle>` for this instance's run, for three periods, at most once a period:

```json
{"name": "beacon:lease:winton", "run": "<instance id>:lease", "ttl_seconds": 2700}
```

- `200` holds the lease until three periods after the claim was sent, or Signal's `expires_at` if that is earlier. The
  pass does not ask Signal again until a period has passed.
- `409` means another instance holds it: this one does not hold the lease and sends nothing. It still collects and
  appends to its own outbox.
- A refused key (`401`) or another refusal fails the pass, and `beacon run` exits non-zero with the reason; an
  unreachable Signal ends the pass with the lease not taken.
- A renewal sends the same name, run and period every time, so it is not appended to the outbox: there is no body to
  replay. A restarted instance has the same run and renews its own lease.
- Once the lease is held, the open asks that earlier claims left (an earlier version made each claim an ask to Beacon
  itself) are closed by one `beacon.lease_moved` event on `beacon:lease:<handle>` that names them in `closes`, with
  `outcome: withdrawn`. It goes through the outbox like any body: one Signal does not answer stays pending and is
  resent as the same bytes at the next renewal, and one it refuses is recorded and not written again. Neither costs
  the lease.
- Once that event is written, the old claims' thread (the one Beacon's first claim opened, and only while it has not
  been merged into another thread) is archived, once, with
  `thread.archived` about `signal:thread:<n>`, through the outbox, so the old claims leave Signal's lists and search.
  A thread a person unarchives later is not archived again.

**Claims by event.** A compatible server that advertises `collector.events` but not `collector.leases` uses the
keyed event claims below without an API probe. With an unknown capability list, an API `404` selects the same
claims and Beacon tries the API again an hour later. An instance that already holds this period and the next by
claim asks Signal nothing until it would claim again, unless discovery confirms the lease API in the meantime.
That advertisement supersedes the old, unknown-list `404` for both the send lease and source heartbeats.
A `404` on an advertised lease API does not select event claims: Beacon does not send and retries the API
after an hour. During the move to Signal's lease
API run one instance: one that holds the row and one that claims by event do not exclude each other.

Time is cut into periods of `lease.period`. Period `N` is held by whoever wrote the claim with key
`claim:beacon:lease:<handle>:<N>`; Signal keeps one event per key, so one instance holds each period. A claim is a
keyed event with `metadata.run` (Signal DEC-172). It asks no one and closes nothing:

```json
{
  "subject": "beacon:lease:winton",
  "type": "beacon.lease_claimed",
  "key": "claim:beacon:lease:winton:1964470",
  "open": {"title": "Beacon lease for @winton"},
  "metadata": {"run": "<instance id>:lease", "period_start": "2026-11-07T12:00:00Z", "period_seconds": 900}
}
```

- Each pass that sends first claims the current period, then the next one. The holder therefore always owns the
  period after the current one, and keeps the lease for as long as it runs: one claim a period.
- Another instance's claim on a held period differs in `metadata.run` and gets `409 idempotency_conflict`: it does
  not hold the lease, and sends nothing. It still collects and appends to its own outbox.
- Any other answer is not "held by another instance". A refused key (`401`) or a refused claim (another 4xx) fails
  the pass, and `beacon run` exits non-zero with the reason; an unreachable Signal ends the pass with the lease not
  taken, and the next pass tries again.
- A claim's write, with its retries, ends with its period. A claim still pending when its period has passed is
  marked `expired`, since no one can hold that period any more.
- When the holder stops, another instance takes over within two periods.
- A restarted instance has the same instance id and outbox, so its claims are the same requests and replay.
- Once a claim holds, the asks earlier claims left open are closed by the same `beacon.lease_moved` event as above.
- Claims go through the outbox like any body. Beacon does not read Signal's log for the lease: the answer to a
  claim says who holds the period.

A pass stops sending when the lease it holds runs out mid-pass.

Periods come from the local clock. Two machines whose clocks differ by more than a period can disagree about which
period is current; the key still allows one holder per period.

## Coverage

A send loop reports how well each source is being read (DEC-42), so a source that stops collecting (a refused token, a
rate limit, a machine asleep) is visible in Signal and not only in the local log. Only the instance that holds the
send lease reports, after a source's pass and before the lease it holds runs out, and nothing after SIGTERM.
`beacon run --once` and a dry run report nothing. What it reports is names, times, counts, flags and fixed reason
codes: no item, key, id, name or text, and no error's text.

**Heartbeat.** After a pass that collected, the source's heartbeat lease in Signal's lease API (Signal DEC-280, the
same API as [the lease](#the-lease)) is claimed or renewed: name `beacon:heartbeat:<handle>:<source>`, run
`<instance id>:heartbeat`, held for three times the source's interval and at least six minutes, and renewed once a
third of that has passed. It is a row, not an event: nothing is written to the log. A source that fails, or a machine
that sleeps or stops, renews nothing, and the lease expires: Signal reads it as `held: false` once `expires_at` has
passed, and `renewed_at` is within a third of its time of the source's last success. A heartbeat is not in the
outbox, and a renewal Signal refuses is logged (`heartbeat_failed`) and costs nothing else. Another instance's
heartbeat is `409` until it expires; the new holder's then takes over. A Signal that answers `404` offers no leases:
the snapshots below are the whole report, and the API is asked again an hour later.

**Snapshot.** When a source's coverage changes, a `beacon.coverage` event on its own subject carries it as a state
snapshot (DEC-28), so Signal keeps the latest per source (`GET /api/state?subject=beacon:coverage:<handle>:<source>`).
Snapshots are written on change, so an old one is not a stale source: the heartbeat says whether the source is still
collecting.

```json
{
  "subject": "beacon:coverage:winton:gmail",
  "type": "beacon.coverage",
  "key": "beacon:coverage:winton:gmail:1794992430000",
  "occurred_at": "2026-11-18T09:00:30.000Z",
  "title": "gmail: failing (source_unauthorized)",
  "open": {"title": "Beacon coverage for @winton: gmail"},
  "metadata": {"run": "<instance id>:heartbeat"},
  "state": {
    "fields": {"status": "failing", "reason": "source_unauthorized", "failures": 2, "failing_since": "2026-11-18T09:00:00.000Z",
      "last_success": "2026-11-18T03:00:00.000Z", "last_failure": "2026-11-18T09:00:30.000Z", "every_seconds": 30,
      "cut": false, "history_expired": false, "paused": false, "rate_limited": false},
    "observed_at": "2026-11-18T09:00:30.000Z",
    "version": "1794992430000"
  }
}
```

| Field | Meaning |
| --- | --- |
| `status` | `failing` after two failed passes in a row, `limited` when the last read was cut, paused or rate limited, the history had expired, or Slack channels wait; else `ok`. As [`beacon status --coverage`](commands.md#beacon-status). |
| `reason`, `last_failure` | The last failure's fixed reason code (`source_unauthorized`, `rate_limited`, `source_failed`, …) and when. Kept after the source recovers. |
| `failures`, `failing_since` | While it fails: how many passes in a row, and since when. |
| `last_success`, `every_seconds` | The end of the last pass that collected, and the source's interval. |
| `cut`, `history_expired`, `paused`, `rate_limited`, `names` | The last pass's flags, and a names warning code. |
| `channels_total`, `channels_read`, `channels_never`, `channels_waiting`, `channels_gaps`, `channels_oldest_read`, `channels_behind` | Slack only: the channels it reads, how many its last pass read, never read, waiting past the per-pass limit, with a gap below a page limit, the oldest last read, and whether any has waited more than 30 minutes. |

A change is a change of the status and its reason, a flag, the interval, the number of channels, or whether channels
are unread, waiting, gapped or behind; times and counts that move every pass are not. One failure is not a change
until the next pass says whether the source is failing. A source writes at most one snapshot in five minutes, so one
that fails every other pass does not fill the log; its first snapshot is written at its first pass. The key is the
subject and the snapshot's time in milliseconds, which is also `version`. The body goes through the outbox (kind
`coverage`) like any other: appended and synced before it is sent, one Signal does not answer stays pending and is sent
first, as the same bytes, before a newer one, and one Signal refuses is recorded and not sent again. It asks no one
and closes nothing. `beacon outbox` lists it; `beacon outbox retry --rejected` does not touch it.

## System status

The running send loop reports `beacon.status` on `beacon:status:<handle>` under the same send lease as
coverage. `state.fields` contains the collector build's `version`, `commit` and contract `format`, `checked_at`,
and `sources` counts for `ok`, `limited`, `failing` and `unknown`. The counts describe configured sources;
they contain no source names, items, or credentials. `signal_commit` is always `null` in this version;
collector-side server build and capability observations (`missing` and `advertised_failed`) are deferred.
Per-source details still come from `beacon.coverage`.

The loop queues a new snapshot at most once per five minutes, only when a reported fact other than `checked_at`
changes. The key hashes the fields including the frozen check time: a retry sends the same stored bytes,
while a later return to earlier facts generates a new key. The snapshot opens no thread and asks no one.
An off collector, dry run or `run --once` does not report it.
