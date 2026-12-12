# Sources

A source yields items. Beacon has GitHub, Jira, HubSpot, Gmail, Google Calendar, Google Drive and Slack, beside the
[fixture](configuration.md#fixture-source). Each has a fixed field list and a fixed state field list. A rule names
what leaves; anything else stays.

Credentials are in the [unattended vault](go-approvals.md#unattended-vault), bound to a configured source and origin.
The Google client and refresh slots are shared by that account's Google sources. A Slack binding includes its
workspace and user IDs. Credentials are read
when a pass needs them and set only as an Authorization header (or, for the Google grant, sent only to Google's
token endpoint). They are never written to the config, the log, or the outbox.

## Cursor

`Collect` returns the items and an opaque next cursor. The runner stores it in `cursors.json` only after every item
of that pass has been sent to the outbox, held, or dropped, and only on a send pass. A crash before that collects
the same items again; keys make that harmless (DEC-9). A dry run reads the cursor and does not write one. A rate
limit or a failed collect leaves the cursor where it is. A Gmail open-state scan that stops at a rate limit stores
a resume cursor only on a send pass, after the items already read were recorded. An item that fails validation, or that a rule matched but
could not be projected, is dropped and logged by count, with a fixed reason code and no item content. That does not
freeze the source: the cursor still moves.

For GitHub, Jira, HubSpot and Drive, the next cursor is the first `Date` header of the pass, or the stored cursor if that is
later. It is never the
local clock, and it never moves backwards. A later `Date` in the same pass is ignored, so a pass longer than the
lookback does not skip events that arrived while it was running. A `Date` more than an hour ahead of the local
clock fails the pass. With no `Date`, the cursor is the newest source event time, not a local-clock stamp on a
push, a check change or the snapshot beside one. If there is no `Date` and no such event time, the cursor is not moved. A pass reads from
the committed cursor minus 15 minutes, so indexing lag and clock skew land in an overlap. Gmail's cursor is the
mailbox's history id, and Calendar's adds a fingerprint per event; see [Gmail](#gmail) and [Calendar](#calendar).
Slack's adds a watermark per followed thread and channel it reads; see [Slack](#slack).

A source with no cursor reads open state, not history (DEC-23). That first pass is a dry run until
`beacon accept-first`. See [commands](commands.md#beacon-run). `beacon cursor reset <source>` removes a committed
cursor so the next collect reads open state again, not history. Acceptance is kept. A `400` with no stored item
is decided again if that collect yields the key; a `409`, and anything Signal accepted, is not. See
[commands](commands.md#beacon-cursor-reset).

## Seed

`beacon seed` imports lines of `<subject> never|send`. A `never` line drops that subject before the rules file, so
an item already dismissed stays dismissed (DEC-24). A `send` line is recorded and does not force a send: the rules
file still decides, and the default remains deny. The format is in [commands](commands.md#beacon-seed).

## Rate limits

Except [HubSpot](#hubspot), sources honour `Retry-After` and, when present, `X-RateLimit-Remaining` and `X-RateLimit-Reset`. A wait of at
most two minutes is slept, then the request is retried, up to three attempts. A longer wait ends the pass. The
cursor is not moved, so the next pass resumes from it, and that source's later requests are not sent until the
wait the API named has passed: a pass before then fails at once with `rate_limited`, without calling the API.
There is no other backoff between passes. Google answers a rate limit with `429`, or with a `403` whose reason is
`rateLimitExceeded`, `userRateLimitExceeded`, `quotaExceeded`, `dailyLimitExceeded`, `RATE_LIMIT_EXCEEDED` or
`RESOURCE_EXHAUSTED`; both end the pass the same way. Slack answers with `429` and `Retry-After`, or
`"error":"ratelimited"`, which ends the pass; Beacon also spaces its own Slack calls by each method's tier
([Slack](#slack)). Gmail also paces its own calls, and a first-run scan that still hits the limit resumes instead of
failing the collect; see [Gmail](#gmail).

A rate limit that stops a source is logged as `rate_limited`: the HTTP status, the API's reason code
(`limit_reason`, from the list above, `concurrentRequests` when Google says the person has too many requests in
flight, `other` for anything else, or empty when the answer named none), the `Retry-After` in seconds (`-1` when
none was named) and, for Gmail, the units Beacon spent in the last minute. The answer's body is never logged.

## GitHub

`kind: github`. A fine-grained or classic token. `beacon source add github --from-gh` imports the token
`gh auth token` prints, after confirmation (`--yes` when input is not a terminal). With `--host`, that command is
`gh auth token --hostname <host>` (a port on `--host` is not passed).

**Host.** `api.github.com`, or `host:` for GitHub Enterprise (`https://<host>/api/v3`). A port in `host:` is
listed by `beacon egress`; the default is 443. GitHub requests, including links to later pages, must match the
configured scheme, hostname and port before Beacon attaches the token.

**Scope.** `repos`: `owner/name` or `owner/*`. Nothing outside them is requested. `owner/*` is searched as the
owner's user or organization, and a result from any other repository is not fetched.
GitHub's `Link` header names a later page of a repository resource by the repository's numeric id
(`/repositories/<id>/...`). That form is followed only for a pull request's timeline, reviews, review comments and
check suites, and only for an id GitHub gave, earlier in the same pass, as the base repository of a pull request read
from a configured repository under that same name. Any other id or path is refused before it is sent; the log names
the refused path's family (`collect_failed`, `scope_denied`, `family`).

**Each pass.** Pull requests in the configured repositories updated since 15 minutes before the cursor, through the
search API. The qualifier is `updated:>=` with an RFC3339 timestamp, one repository qualifier per query (an OR of
`repo:` qualifiers matches nothing). A hit whose `updated_at` is before that window is not fetched, so a pass does
not re-read every pull request updated that day. If an owner search reports more than 1000 results, it is split into one query per repository in that owner, so the
newest are not cut off and the source does not stall. The token user's own repositories, including private ones, are listed from `/user/repos` with
`affiliation=owner`. Collaborator and organization-member repositories are not treated as that login's. A single repository that itself reports more than 1000 fails
the pass and the cursor stays: results are ordered oldest first. The search does not use a login
qualifier: some tokens can read the repositories and still cannot search a user. A pull request the person is not
involved in (author, assignee, reviewer, a review request or withdrawal naming them or their team, mentioned, or
commenter) yields no items. A withdrawal keeps the pull request in view even when the person is no longer a requested
reviewer. The full timeline is fetched; events before the lookback window are not emitted. Own open pull
requests are also read for check suites, because a check conclusion does not change the pull request's `updated`
time. The check suites of the person's own pull requests are read when they are open, and when they were merged or
closed inside the window, so the snapshot a merge or close carries says how the checks ended. GitHub answers
`mergeable` with null until it has worked it out: when a pass yields items for an open pull request whose `mergeable`
is null, it waits 2 seconds and reads the pull request once more, and a value it then gives is the snapshot's. If that extra search fails, items from the updated search are still returned and the cursor stays. A pull
request the token cannot read (404, or a 403 that names a permission failure) is skipped. A bare 403 is not a skip:
a secondary rate limit often arrives as a 403 with no `Retry-After`, and skipping it would move the cursor past
unread events. That 403 fails the pass. A failure reading the timeline or reviews fails the pass and the cursor
stays. Check suites and pull-request review comments the token cannot read (404 or a permission 403) are omitted
rather than stalling every other event. A bare 403 on those fails the pass. The token needs permission to read the
configured repositories. The collector cannot read private-repository check suites with a fine-grained personal
access token: on a permission refusal the snapshot omits `checks` and the collector sends no `checks_changed`
items. It does not substitute the merge approval's Actions evidence.

**First run.** Open pull requests in the configured repositories, kept when the person wrote them, is a requested
reviewer, or a requested team includes the person. Not their history: no old comments. The current review requests,
including a request for a team the person is in, and, on the person's own pull requests, the current check
conclusion. A team request is addressed.

**Items.** `opened`, `ready`, `review_requested`, `review_request_removed`, `reviewed` (field `review_state`),
`commented`, `pushed` (only on a pull request the person has reviewed), `checks_changed` (own open pull requests
only, and only for a conclusion: passing or failing; checks starting or still running are not events, and the
snapshot's `checks` still says `pending`), `merged`, `closed`, `snapshot`. A merge yields `merged` only, never also `closed`. `closed` is a close without a merge.
Each `merged`, `closed` and `checks_changed` comes with a `snapshot` item: the same pull request's state, for a rule
that records it when the change's own rule sends nothing, so Signal's snapshot does not stay `open` or `pending` after
a merge or a conclusion the rules drop. It has no actor, is not own or addressed, and names its change in `covers`
([`events.md`](events.md#items)): Beacon does not send it when that change is sent or waiting to be sent, in that pass
or an earlier one, and reports it as skipped (`its change is sent`). A held, dropped or refused change does not stop it.
The event title describes the change. The pull request title stays the `title` field, and the thread title when a
rule lists `title`. The event title never includes comment or review text. Keys and subjects are unchanged; a push
key keeps the full sha.

| Item | Event title |
| --- | --- |
| `opened` | Opened |
| `ready` | Ready for review |
| `review_requested` | Review requested from `<login or team>`, when someone else or a team was requested. A team is `org/slug`. When you were requested, or with no login or team, Review requested, so it does not read as if you asked. |
| `review_request_removed` | Review request removed |
| `reviewed` | Reviewed: approved, Reviewed: changes requested, or Reviewed: commented. Any other state is that state with underscores as spaces. With no state, Reviewed. |
| `commented` | Commented |
| `pushed` | Pushed `<short sha>`. The short sha is the first 7 characters, or the whole sha when it is shorter. |
| `checks_changed` | Checks: passing or Checks: failing. `pass` is passing and `fail` is failing. |
| `merged` | Merged |
| `closed` | Closed |
| `snapshot` | State: merged, State: closed, State: checks passing, or State: checks failing |

`own` is set when the person caused the change. `checks_changed` has no actor and `own` is false: a check finishing
is not the person's act, and must not close their asks. `pushed` is not filtered by the git commit's author or committer time when it is the current head. A commit made
earlier can be pushed later. The head sha is emitted when it differs from the commit the person last reviewed,
stamped with the pass `Date`. A `committed` push has no actor and is not own: a git author, including a noreply address, is not a signed-in act and must not close the person's asks (DEC-20). The actor is set only from a force-push's GitHub user. Other commits stay inside
the lookback window, so history from before the first run is not emitted (DEC-23). The key is the sha, so a later
pass that sees the same head does not send twice. A key longer than 200 characters is shortened with a hash
of the original, so it stays stable and is not dropped.

**Native.** An observation of an act carries `metadata.native`, the source's own id, namespaced, on the pull
request's subject (DEC-29). Signal compares `github:` subjects in lowercase, so the casing GitHub returned still
matches an act that names the same pull request. Beacon sends only an id it already read. It does not look the act
up, and an item with no id is still recorded.

| Item | `native` |
| --- | --- |
| `merged` | `github:merge:{merge commit sha}`, from the timeline event's `commit_id` (or `sha`), else the pull request's `merge_commit_sha`. Empty when neither was returned. |
| `commented` | `github:comment:{id}`, the issue comment's id or the review comment's id. |
| `reviewed` | `github:review:{id}`, the review's id. |

A close, a push, a check, a review request and a snapshot have no native. The id is never comment or review text.

**Subject.** `github:pr:<owner>/<repo>#<n>`. **Key.** `github:<owner>/<repo>#<n>:<kind>:<id>`. The kind is `opened`
(the pull request's id; the open has no timeline event), `timeline` (ready, review requested or removed, merged,
closed), `review`, `comment` (an issue comment), `review-comment`, `push` (the commit sha),
`checks:<head sha>:<conclusion>`, or `snapshot:<the change's version>` (`snapshot:timeline:15`). Kinds keep ids that overlap across those APIs from colliding.

**Addressed.** A review request or its withdrawal naming the person, or naming a team the person is in. A team is
`org/slug`, and only a team whose organization is a configured owner counts. `@login` in a comment, a review, or
the pull request body or title on `opened`. `@login` does not match a longer login.

**Withdrawals.** This applies to every GitHub collector. When a rule sends a `review_request_removed` item and
allows it to close asks (an own act or a rule with `close_by_others: true`), it can close only open review asks
from earlier requests for that same reviewer or team on the pull request. Mentions and other asks stay open.
If the timeline does not show a matching earlier request, the withdrawal closes nothing.

**Resolved asks.** A currently merged or closed pull request yields `resolved` evidence timestamped with its
merge or close. On an open pull request, Beacon uses a withdrawal after the exact timeline request, or a later
submitted review with the target no longer listed as requested. An individual review must be by that reviewer;
for a team request, GitHub must no longer list that team. Pending or dismissed reviews do not count. Review
resolution only targets the corresponding review-request key; it does not close mentions or other asks.
For the [daily sweep](events.md#resolution-events), Beacon reads the exact pull request within configured
repositories, then reads its timeline and reviews only if needed to check an open pull request's review ask.
No resolution is inferred from a missing or unreadable pull request.
A reopened pull request does not reopen its closed asks. New asks after the reopen can close on a later PR
resolution, not on the earlier merge or close timestamp.

**Fields.** `repo`, `number`, `title`, `url`, `author`, `review_state`, `body` (comment or review text), `base`,
`head_ref`.

**State.** `state` (`open`, `closed`, `merged`), `draft`, `head_sha`, `review_decision` (`approved`,
`changes_requested`, `review_required`), `mergeable` (`true`, `false`, `unknown`), `checks` (`pass`, `fail`,
`pending`, `none`), `requested_reviewers` (logins, comma-separated), `author` (the pull request's author as an
identity, `github:user:<login>`, on every item including `snapshot`, so a reader of Signal's latest snapshot can tell
the person's own pull requests from anyone else's). `checks` is set when Beacon read check suites.
A failure, timeout, cancellation, or action required is `fail`; an incomplete suite is `pending`; success, neutral,
and skipped are `pass`. A suite that is not complete, has no check runs (`latest_check_runs_count` 0), and was last
updated 10 minutes or more before the pass is not counted: GitHub makes a suite for every installed app that listens
to pushes, and one that never runs stays queued for good, which would keep `checks` at `pending` and never conclude.

**References.** An issue key matching `[A-Z][A-Z0-9]+-\d+` in the title or head branch, limited to the GitHub
source's `projects` and to any Jira source's projects, becomes `jira:<KEY>`.

**Identity.** `person.identities.<name>` is `github:user:<login>`, the login the token's user has. A mismatch is
`identity_mismatch` and the pass does not use that source.

## Jira

`kind: jira`. The Atlassian account email and API token, basic auth over HTTPS, both in the keychain.
`beacon source add jira --site SITE` reads the email, then the token, and does not print the token. A pipe is read
with one reader, so the token line is not lost to buffering.

**Host.** `<site>.atlassian.net`, from the site label. A site is not a hostname, so the config cannot name an
arbitrary host. Listed by `beacon egress`.

**Scope.** `projects`: project keys. Nothing outside them is requested. A search result from another project is
not fetched.

**Each pass.** Issues in those projects where the person is assignee, reporter, watcher, or mentioned, updated
since 15 minutes before the cursor. The JQL date is formatted in the account's timezone, which is how Jira
evaluates `updated` for this token. The `text ~ account id` clause is not verified against live ADF mentions.
Mentions are also taken from fetched comments, including ADF mention nodes, so a mention in a comment Beacon
fetched is addressed even when that search clause misses it. The changelog is fetched in full; entries before the
lookback window are not emitted. Comments before that window are not emitted. The next cursor is the first server `Date` of the pass, or the stored cursor if that is later. It never moves
backwards, and a `Date` more than an hour ahead of the local clock fails the pass. An issue that has moved out of
the configured projects is dropped and counted. It does not fail the pass.

**First run.** Unresolved issues assigned to the person whose status is not in Jira's Done category
(`statusCategory != Done`, and an issue that reads back as Done is skipped too), since a workflow can reach Done
without setting a resolution. Not their history: comments are not read. One `assigned` item per issue, keyed by the
latest assignment's changelog id, or `open` when the issue has none.

**Items.** `assigned`, `unassigned`, `transitioned` (`from_status`, `to_status`), `commented`, `mentioned`,
`due_changed`. A comment is one item, `commented`, with `addressed` when it mentions the person. `mentioned` is
only a mention added to the description or another field, so one change is not two items. `own` is set when the
person caused the change. The event title describes the change. The issue summary stays the `summary` field, and
the thread title when a rule lists `summary`. The event title never includes comment text or the text of a field
a mention was added to. Keys and subjects are unchanged.

| Item | Event title |
| --- | --- |
| `assigned` | Assigned to `<name>`, when the issue was assigned to someone else. The name is the display name the changelog already returned. When it was assigned to you (always, on a first run), or with no name, Assigned. |
| `unassigned` | Unassigned |
| `transitioned` | `<from> → <to>`, the status names already on the item. With neither, Transitioned. |
| `commented` | Commented |
| `mentioned` | Mentioned |
| `due_changed` | Due date set to `<date>`, the date the changelog already returned. A cleared due date is Due date cleared. |

**The person is an account id.** An assignment is to the person when its account id is theirs. A changelog's
`from` and `to` can be a username or user key from before Atlassian moved to account ids; Beacon reads
`tmpFromAccountId` and `tmpToAccountId` first, and compares neither display names nor usernames.

**Addressed.** Assignment to the person; a comment or field change that mentions the person; a transition, by
someone else, of an issue assigned to the person.

**Native.** A transition carries `jira:changelog:{changelog id}` and a comment `jira:comment:{comment id}`, on
`jira:<KEY>` (DEC-29). The changelog id is the history's id, not the field suffix the key adds when one history
holds two changes. An assignment, a mention and a due-date change have no native. The id is never comment text.
Beacon does not look the act up.

**Subject.** `jira:<KEY>`. **Key.** `jira:<KEY>:<changelog id>` for a field change, and
`jira:<KEY>:<comment id>:comment` for a comment. Comment ids and changelog ids are separate sequences and can
overlap, including across passes, so a comment key always ends in `:comment`. When one changelog history holds
more than one relevant field change, the id is suffixed with the field (`jira:ENG-1:100:status`) so the two stay
distinct. A history with one field change uses the changelog id alone. Both forms are stable.

**Fields.** `project`, `key`, `summary`, `url`, `issue_type`, `priority`, `body` (comment text), `from_status`,
`to_status`.

**State.** `status`, `assignee` (display name), `resolution`, `due` (`YYYY-MM-DD`), `priority`.

**Due.** The issue's due date is `due_at`, the end of that date in the account's timezone (DEC-21).

**Priority.** An ask from a rule that sets no `priority` takes the issue's: Highest and High are `high`, Medium is
`medium`, Low and Lowest are `low`. Another scheme's names set none. A rule's `priority` wins.

**Identity.** `person.identities.<name>` is `jira:account:<account id>`. A mismatch is `identity_mismatch`.

**Resolved asks.** A currently resolved issue can yield `resolved` evidence. Beacon uses Jira's `resolutiondate`
for a set resolution other than `Unresolved`, or a changelog transition from an active status into the current
run of terminal statuses, whichever is later. Terminal means Jira's Done category or a status named
`Resolved`, `Done` or `Closed`. Moving between terminal statuses, including custom Done-category statuses,
does not reset the resolution time. The changelog does not include categories. Beacon uses Jira's current
status metadata to identify them. The scope check permits only numeric status IDs on the configured site,
without a query string; the resolution reader supplies only IDs from scoped issue histories. It skips
transitions before the collection window and checks at most 16 distinct status IDs per issue. A missing or
unrecognised category, a `404`, a reply identifying a different status, or reaching the lookup limit before
the transition can be verified leaves that history inconclusive without failing the pass. Other read failures,
including a bare `403` that might be a throttle, leave the collection cursor unchanged or stop further sweep
checks for that source in the pass. `updated` is not evidence.

The [daily sweep](events.md#resolution-events) reads `status`, `resolution` and `resolutiondate` on the exact
issue key in a configured project, and its changelog and any required status metadata when the current status is
terminal. Missing, unreadable or moved issues do not count as resolved.

Reopening an issue does not reopen its closed asks. If a workflow leaves the issue's resolution set (for
example, `Fixed`), Beacon still counts it as resolved at the retained resolution date. A fresh resolution or
later entry into a terminal status can close new asks from the reopened work; the old date cannot.

## HubSpot

`kind: hubspot`, with `portal` (numeric Hub ID), `account` (your HubSpot owner email) and optional `objects`
(a subset of `deals`, `tickets`, `tasks`, `contacts`, `companies`, `notes`, `marketing_emails`; omit for the six CRM types).
Marketing email collection is opt-in because it needs an extra scope. The default interval is two minutes.
Set `properties` in YAML, not via a CLI flag: up to ten distinct `{object: contacts|companies, name: internal_name}`
pairs, with names matching `^[a-z0-9_]{1,100}$`. A configured tracker can run without enabling ownership events for
its object type. `upcoming_days` is the first-run date horizon: default 60 (also used for `0`), maximum 366.
There are no starter rules. Nothing leaves until a rule permits it.

**The service key.** In your portal, go to **Development → Keys → Service keys** and create a [dedicated key](https://developers.hubspot.com/docs/apps/developer-platform/build-apps/authentication/account-service-keys)
with only the read scopes below. Run `beacon source add hubspot --portal ID --account EMAIL` and
enter it at the hidden prompt. This is an ordinary collector source, not managed enrollment. Beacon verifies the portal,
looks up exactly one active owner by email and tests the search and pipeline read routes. The key goes in the unattended
vault as `source:<name>` at `https://api.hubapi.com`, never in the config or output. Revoke or rotate it under **Service keys**;
use the same command to save a replacement. The source name must be `hubspot`: Beacon requires keys to start
with the configured source name, and HubSpot keys always start with `hubspot:`.

**Scopes.** Grant `crm.objects.deals.read`, `crm.objects.tickets.read`, `crm.objects.contacts.read`,
`crm.objects.companies.read` and `crm.objects.owners.read`. Include `crm.objects.tasks.read` and `crm.objects.notes.read`
where offered; HubSpot's activity guides also list contacts read for tasks and notes. A service key is an explicit
exception to per-person credentials (DEC-91): it is account-level and can read every record of those granted types
in the portal, including customer names, emails and deal amounts, not only the person's records. Beacon checks access to
the routes it uses, not the full grant. Grant nothing else in HubSpot. Beacon cannot narrow the key itself.
For tracked properties, HubSpot's [property definition read](https://developers.hubspot.com/docs/api-reference/latest/crm/properties/get-property)
lists both `crm.schemas.contacts.read` / `crm.schemas.companies.read` and their respective `crm.objects.*.read`
scopes as alternatives; it does not map those alternatives by object and key type. Use the existing object read
scope for records, and check the corresponding schema read scope if HubSpot refuses the definition read.
For `marketing_emails`, use `marketing.email.read`; HubSpot documents the
[list](https://developers.hubspot.com/docs/api-reference/latest/marketing/marketing-emails/get-emails) and
[detail](https://developers.hubspot.com/docs/api-reference/latest/marketing/marketing-emails/emails/get-email) reads at the Free tier.

**Host and methods.** Only `api.hubapi.com:443`, listed by `beacon egress`. Beacon enforces the HTTPS origin,
method, path and query before attaching the key. All paths use the `2026-09` API. The permitted POSTs are reads:

| Request | Purpose |
| --- | --- |
| `GET /account-info/2026-09/details` | Portal, UI domain and time zone |
| `GET /crm/owners/2026-09/{ownerId}` | Verify the configured owner; resolve a matched note's author |
| `GET /crm/owners/2026-09?email=<account>` | Enrollment only |
| `GET /crm/pipelines/2026-09/{deals\|tickets}` | Stage and pipeline labels and terminal states |
| `GET /crm/properties/2026-09/{contacts\|companies}/{name}` | Only configured property definitions, no query |
| `POST /crm/objects/2026-09/{deals\|tickets\|tasks\|contacts\|companies\|notes}/search` | Candidates and locally scanned note text |
| `POST /crm/objects/2026-09/{deals\|tickets\|tasks\|contacts\|companies}/batch/read` | Fixed lists and histories, checked tracker names, and opt-in titles |
| `POST /crm/associations/2026-09/notes/{deals\|tickets\|companies\|contacts}/batch/read` | IDs associated with matched notes |
| `GET /marketing/emails/2026-09` | Opt-in status polling; allowed query keys: `limit`, `after`, `updatedAfter`, `includeStats`, `archived` |
| `GET /marketing/emails/2026-09/{id}?includeStats=true` | Opt-in statistics for a due numeric email ID from the committed cursor |

No redirects or paging links are followed. Paging values are sent as body data for CRM and as a bounded, encoded
query token for marketing email. Links projected into items are not fetched.

**Identity.** `person.identities.<name>` is `hubspot:owner:<owner id>`. Each pass verifies `portalId` and checks that the
configured owner is active and has the configured email (ignoring case). Otherwise the pass fails with
`identity_mismatch`. The owner ID is distinct from the user ID. `own` requires the history entry's `updatedByUserId`
to match the verified user's ID. A task creation uses that evidence only at the creation timestamp. Automation and API
changes without that evidence are not own. Marketing email items use `publishedById`, or `updatedById` when no
publisher is present, against the same user ID. Other actors are `hubspot:user:<userId>` and leave only if the rule lists `actor`.

**First run.** Open deals and tickets the person owns, incomplete tasks assigned to them, and notes modified in the
last seven days that mention them. Each open record gives one `assigned` item using the latest ownership history
timestamp. If that marker is missing or the owner values at its millisecond disagree, only that item is skipped.
If the owner values agree but the updating users disagree, the item has no actor. Terminal state is checked again
at batch read. Tracked contact and company dates emit one `date_changed` item for each owned record and tracked
date from today through today plus `upcoming_days`, inclusive in the portal zone. The key uses the latest history
millisecond; a missing or conflicting marker skips that item. Enumeration trackers emit nothing on first run.
Opted-in marketing email checks the last seven days of updates for future or current schedules. When enabled
on a source with an existing cursor, it uses the normal update window but still sets its own first-pass cutoff.
Emails published at or before that cutoff yield no send or checkpoint items, even if first seen in a later pass.

**Each pass.** Read since the committed cursor minus 15 minutes. Search deals, tickets and tasks by current owner and
last modification. Also search deals, tickets, contacts and companies with `hubspot_owner_assigneddate` in the window,
including records now owned by someone else. That scan reads only IDs, ownership and the modification timestamp used for
paging; Beacon keeps only ownership changes to or from the person. Task reassignment searchability is unverified:
Beacon uses the current owner filter on tasks, so a task no longer assigned to the person at search time is not seen. Searches are oldest
first by `lastmodifieddate` for contacts and `hs_lastmodifieddate` otherwise, 50 per page for notes and 200 for other
objects. Near 10,000 results Beacon finishes the boundary timestamp separately, partitioning on record IDs if necessary,
then advances the lower bound.
Batch reads take up to 50 IDs. For each property Beacon uses the window and the last recorded millisecond before it.
Different values at the same millisecond suppress that property's event at that time, but all tied values remain
possible previous values. A later change away from the person produces `unassigned` if the previous values include
their owner ID. An ambiguous previous stage is shown as unknown. When tied values agree but updating users disagree,
the event has no actor and is not `own`. No resolution sweep or separate snapshot items run. The cursor follows the
first server `Date` and cannot move back. An unparseable task due-date history value skips only that event.

**Notes.** Beacon searches notes modified in the window and reads `hs_note_body` locally only to recognize an exact
owner ID in explicit `span` mention markup. The markup is unverified against a live account. Names never match;
no server-side token filter is used. Beacon skips notes the person wrote and only reads associations and authors for a
match. If HubSpot reports the author missing or archived, or the author lacks a usable user ID, the mention has no
actor and is not `own`. A note body is never an item field, `Local`, a log entry, retained state, or something a rule can send.
Comments, attachments and task bodies are not read. Notes can contain sensitive customer information even though
none of their text is kept or sent.

**Items.** Stage and status moves are for currently owned records. Task lifecycle changes are for currently assigned tasks.

| Item | When | Addressed | Event title |
| --- | --- | --- | --- |
| `assigned` | Owner changed to the person | Unless own | Assigned |
| `unassigned` | Owner changed away from the person, including reassignment | No | Unassigned |
| `stage_changed` | Deal stage moved | Unless own | `<from> → <to>` |
| `status_changed` | Ticket status moved | Unless own | `<from> → <to>` |
| `created` | Task created in the window | Unless own | Task created |
| `due_changed` | Task due date changed | No | Due date set to `<YYYY-MM-DD>`, or Due date cleared |
| `completed` | Task status moved to `COMPLETED` | No | Completed |
| `mentioned` | A note tagged the person | Yes | Mentioned |

**Subject and key.** Shared subject `hubspot:<portal>:<type>:<id>` (singular `deal`, `ticket`, `task`, `contact`,
`company`). A note uses its associated record, preferring deal, ticket, company, then contact (lowest numeric ID
within each type), or `hubspot:<portal>:note:<id>` if none. Its remaining associations go in `references` in the
same order, and only leave when listed.
Record change keys append `:<kind>:<version>` to the subject, where the version is the history timestamp in epoch
milliseconds (the creation timestamp for `created`). A mention is keyed `hubspot:<portal>:mention:<note id>` and has
native `hubspot:note:<note id>`; other items have no native ID. Every item has an observation time and version.

**Fields.** `object_type`, `object_id`, `url`, `pipeline`, `stage`, `from_stage`, `to_stage`, `task_type`, `title`.
Pipeline and stage values are labels. Links use a validated HubSpot record URL when present or the portal's UI domain
and record type and ID. `title` is the deal name, ticket subject, task subject, contact first and last name, or
company name, read separately only for items that could match a `send` or `hold` rule listing `title`. This field can
name customers and, when listed, becomes the title of a thread the event opens. It is never the event's title.
Amounts, customer emails, phone numbers and task bodies are not requested.

**State.** Deals: `owner`, `pipeline`, `stage`, `closed` (`open`, `won` or `lost`). Tickets: `owner`, `pipeline`,
`stage`, `ticket_state` (`open` or `closed`). Tasks: `owner`, `status`, `due`, `priority`. Contacts and companies:
`owner`. The owner is `hubspot:owner:<id>` when present. A record found only through the broad reassignment scan
has only ownership state. A mention does not report associated-record state. Only listed state fields leave Beacon.

**Due and priority.** Task `due_at` is `hs_timestamp`; the displayed date and `due` state use the portal time zone
(UTC if unknown). Tasks and tickets map `HIGH`, `MEDIUM` and `LOW` to `high`, `medium` and `low` for an ask when
the rule sets no priority.

**Rates and errors.** Beacon spaces searches at four per second and all HubSpot calls at eighty per ten seconds per
configured portal. `429` with `TEN_SECONDLY_ROLLING` or no policy waits ten seconds and retries, at most three attempts.
`DAILY` ends the pass and blocks calls until the portal's next midnight, or for one hour if the time zone is unknown.
`401` and missing-scope `403` are `source_unauthorized`. An individual missing batch or association entry is skipped;
other failures leave the cursor unchanged. Logs carry only fixed codes, not reply content.

**Tracked properties.** Before any record reads, Beacon checks every configured definition; only `enumeration`,
`date` and `datetime` are accepted. Other types fail the pass with a fixed configuration error. Enrollment for
key replacement checks definitions too. On incremental passes, Beacon searches by current owner and last
modification (`lastmodifieddate` for contacts, `hs_lastmodifieddate` for companies) and rechecks ownership on the
batch result. First run filters to owned records with dates in the window and does not request enum values.
History batches request only the tracked fields and the owner, up to 50 IDs. The broad ownership scan never
requests tracked values. The per-property tie handling above applies; an ambiguous prior value is shown as blank.
Otherwise, unchanged displayed values do not produce an item.

| Item | When | Addressed | Event title |
| --- | --- | --- | --- |
| `property_changed` | Enumeration value changed in the window | Unless own | `<Property label>: <from> → <to>` |
| `date_changed` | Tracked date or datetime changed, or the first-run date is upcoming | Unless own | `<Property label> set to <YYYY-MM-DD>`, or `<Property label> cleared` |

Keys append `:prop:<internal name>:<history ms>` to the existing contact or company subject. Fields add
`property`, `property_name`, `from_value` and `to_value`; enum values use configured option labels. Values
with no matching option are shown as `(unknown option)`, never as raw text. Portal labels may leave in the
event title if a rule sends the event. Dates are `YYYY-MM-DD` (empty when cleared). A date keeps its named calendar day; a datetime
uses the portal's calendar day. `due_at` is the end of that day in the portal zone (UTC fallback), absent when
cleared. The single `properties` state field holds current `name=value` pairs sorted and joined by commas, using
enum labels (or `(unknown option)`) and `YYYY-MM-DD` dates. On first run only tracked dates are included in that snapshot.

**Marketing email status (opt-in).** The account-wide list uses `updatedAfter` at the start of the window,
25 results per page, without requesting statistics. Draft and intermediate edits emit no events. Processing
states keep any schedule marker. Every item has
subject `hubspot:<portal>:email:<id>` and fields `object_type: email`, `object_id`, `url` and `email_type` when
available. `url` is a validated HubSpot performance link, otherwise `https://<uiDomain>/email/<portal>/details/<id>/performance`
when the portal UI domain is known. Links to a public web version are not used. All three items are unaddressed
and have a fixed event title. Only if a matching `send` or `hold` rule could list `title` is the internal name
put in the item. It can name a student or other customer, so do not list `title` unless it may be shared. The
API returns full content in the response; Beacon never decodes bodies, subjects, sender details or recipients
into the item, logs or state. The 16 MiB reply cap still applies.

| Item | When | Key suffix (after the email subject) | Event title |
| --- | --- | --- | --- |
| `email_scheduled` | Entered a scheduled state or its `publishDate` changed | `:scheduled:<scheduled ms>` | Marketing email scheduled |
| `email_sent` | A sent or published email with an unmarked `publishedAt` in the last 37 days, after the first-run cutoff | `:sent:<publication ms>` | Marketing email sent |
| `email_stats` | First successful due read at or after 24 hours or seven days from `publishedAt` | `:<publication ms>:stats:1d` or `:<publication ms>:stats:7d` | Marketing email statistics (1 day / 7 days) |

No item is emitted for a sent or published email without `publishedAt`; neither the scheduled time nor
`updatedAt` can substitute. A send does not need a schedule, and its publication may predate the update
window. Checkpoints work even if the email is unchanged. They capture the counters at read
time, not a historical reconstruction: if both checkpoints are overdue, they use the same read. The optional
state fields are `state`, `sent`, `delivered`, `opened`, `clicked`, `bounced` and `unsubscribed`, as returned.
The local cursor stores IDs, schedule/publication times, checkpoint flags and the first-run cutoff, never names
or counters. A detail 404, a state that is no longer sent or published, or a changed publication time drops the
checkpoint entry. Publication markers expire 30 days after the seven-day checkpoint;
schedule markers expire 37 days after the scheduled time. The two maps share a 200-entry cap. On overflow
Beacon drops the furthest-out schedules first, then the oldest completed checkpoint entries, and finally
pending entries with the latest next checkpoint. Overflow logs only `hubspot_email_checkpoint_cap`.

## Google

`kind: gmail`, `kind: calendar`, `kind: drive`, each with `account:`, the Google account's primary address. The
sources of one account share one OAuth grant, from an OAuth client the person creates in their own Google Cloud
project (DEC-2). Every scope is read-only.

Do not reuse that client or its Cloud project for [Google action grants](go-approvals.md#gmail-and-calendar-grants).
The collector's grant and the action read and sealed write slots are separate. Disconnecting the action project
does not change the collector's grants, rules or cursors.

**The client.** In Google Cloud Console, create an OAuth client of type *Desktop app* and download its JSON.
`beacon source add google --account <address> --client-file <json>` stores its id and secret in the unattended vault as
`google:<address>:client`. A web
client is refused: Beacon's redirect is a loopback address. Google documents an installed app's secret as not
confidential; Beacon still keeps it only in the unattended vault.

**Authorising.** `beacon source add google` runs the installed-app flow (RFC 8252): it prints the consent URL (and
opens it with `--open`), listens on `127.0.0.1` on a random port for one redirect, and exchanges the code, with a
PKCE (S256) verifier, at `oauth2.googleapis.com`. The person's browser, not Beacon, contacts the consent page at
`accounts.google.com`, with `login_hint` set to the account. A request to the listener without the flow's `state` is
refused and the flow keeps waiting. The refresh token is stored in the unattended vault as `google:<address>:refresh`. If the person does not grant every scope asked for,
nothing is stored and the command names the missing scopes. The grant covers every Google source in the config for that
account, so adding one later (`--drive`) asks again for all of them. Without `--client-file`, the account's stored
client is used.

**Each pass** exchanges the refresh token for an access token, held in memory only and reused by the three sources
until a minute before it expires. A refused refresh (revoked, expired, or a changed client) is
`source_unauthorized`; run `beacon source add google` again.

**Scopes.** The grant asks for the fewest that work for the sources being enabled:

| Scope | Asked for | Why |
| --- | --- | --- |
| `gmail.metadata` | Gmail | Headers, labels and history, and nothing of a body. The narrowest Gmail scope that reads them. |
| `gmail.readonly` | Gmail, instead of `gmail.metadata`, with ordinary `--bodies` or paired email-text opt-in | A body can be read only with it. A grant holding `gmail.metadata` cannot read a body even beside another Gmail scope, so the narrower scope is replaced, not added. |
| `calendar.events.readonly` | Calendar, and Drive | Events on the primary calendar. Narrower than `calendar.readonly`: no calendar list or settings. Drive uses it to find meetings the person attended. |
| `drive.readonly` | Drive | `comments.list` needs it; `drive.metadata.readonly` cannot read comments. It can read every file the person can, but Beacon asks only for file names and links, comment metadata, and meeting notes text when a rule lists `body`. |

A source whose scope was not granted fails with `source_unauthorized`. A `403` for a missing scope
(`insufficientPermissions`, `ACCESS_TOKEN_SCOPE_INSUFFICIENT`) is the same. On Drive, a `403` that one object cannot be read
(`forbidden`, `insufficientFilePermissions`), or a `404`, on a request for one object (a file's comments, a notes
file) skips that object. On Gmail only a `404` skips a thread (see [Gmail](#gmail)). Any other `403`, or one on a
list, fails the pass.

Paired Gmail starts with headers only unless you opt in to email text in a terminal (DEC-63). Opt-in adds `body`
only to the `starter-gmail-colleague` rule for addressed, non-bulk incoming mail from your own domain. It stays
sealed at `owner+agents` unless raised to `owner`. For an already enrolled account, `beacon source add google
--email-text --reconsent` uses fresh browser consent and verifies the stored-account binding and scopes with the
new refresh token before asking in the terminal to save the grant and update the unchanged starter rule. It
retains the other enabled Google scopes; it neither collects mail during reconsent nor resets cursors. Revoking
Beacon's access in Google also revokes the earlier headers-only grant for the same OAuth client.

On the paired path, the consent response and the refresh response checked during reconsent must include every
requested scope. The only extra scopes accepted are Google's identity scopes: `openid`, `email`, `profile`,
`https://www.googleapis.com/auth/userinfo.email`, and `https://www.googleapis.com/auth/userinfo.profile`.

**Hosts.** `oauth2.googleapis.com` (every Google source), `gmail.googleapis.com` (Gmail), `www.googleapis.com`
(Calendar and Drive). Listed by `beacon egress`. `www.googleapis.com` serves other APIs too, so each source also
refuses any URL outside the paths it uses: Gmail `/gmail/v1/users/me/` `profile`, `labels`, `history`, `threads`,
`messages` and one thread or message by id; Calendar `/calendar/v3/calendars/primary/events`; Drive
`/drive/v3/about`, `/drive/v3/files`, one file by id with `comments` or `export`, and the primary calendar's events.
Each path also takes only the query keys Beacon sends there, so `alt=media` (a file's content), a search on Gmail,
`format=raw` on a message, or an export to anything but plain text is refused before it is sent.

**Personal subjects (DEC-10).** The person in a subject is `person.handle` without `@`: `gmail:winton:thread:…`.
Signal reads the owner of a restricted prefix there. A config with a Google source needs `person.handle` as an
`@handle`.

**Personal subjects require a reported and locally confirmed restriction.** The personal stems are fixed (`gmail:`, `calendar:`,
`drive:`, `slack:dm:`), not taken from the enabled sources, so removing Gmail does not let a pending or rejected
`gmail:` body leave. A send pass reads Signal's restricted prefixes (`GET /api/restrictions`, which needs the `read`
scope on Beacon's key) when a personal source is enabled or the outbox holds a pending or rejected event under one
of those stems, and again immediately before pending bodies are sent. Signal reads the owner right after the
longest matching restricted stem (`gmail:*` for `gmail:winton:…` unless a longer one matches). Beacon requires
that to be the configured person and checks the local confirmation for that exact stem, never a shorter or
longer one. Then:

- When Signal answers and the stem is not restricted (or a longer stem such as `gmail:winton:*` would move the
  owner), the source's `send` items are held in the local queue instead, `beacon run` says which prefix to restrict,
  and the log has `withheld` with `prefix_unrestricted`. Held is a decision: the cursor moves.
- When Signal reports the restriction but the person hasn't confirmed it locally, those items are also held
  (`prefix_unconfirmed`). See [Needs you](go-approvals.md#confirm-personal-restrictions).
- When the restrictions cannot be read (no `read` scope, `401`, Signal unreachable), the source's `send` items are
  reported and not recorded, and its cursor stays, so a later pass that can read them decides those items again.
  The log has `restrictions_unread` and `withheld` with `restrictions_unknown`.
- A body already pending on a personal subject is not sent without both checks, including
  after that source is removed from the config; it stays pending. `beacon outbox retry --rejected` skips such an
  entry the same way and counts it as `withheld`.

A dry run does not contact Signal and does not check.

**Identity.** `account` and `person.identities.<name>` (`email:<address>`) must both be the account's primary
address. Gmail checks them against the profile, Drive against `about`, Calendar against the attendee, organizer or
creator marked `self`. A mismatch is `identity_mismatch`, so a grant for another account reads nothing.

**Bodies.** A Google source reads a body only when a sealed `send` or `hold` rule that can match it lists `body`: a
personal body leaves only sealed (DEC-32). Without one, Gmail does not fetch a message, Calendar does not ask for
descriptions, and Drive asks for neither comment text nor notes or transcript text.

**Sealing.** A Gmail message carries `gmail:message:{api id}` (below). A star, a calendar event and a Drive file
carry the opaque id (the API id, the event id, the file id). It stays in the envelope when the event is sealed.
and, on the machine only, what the raise to `owner` reads (DEC-33, [`rules.md`](rules.md#sealed-rules)): Gmail's
subject, body (when read), every label on the thread and every from, to and cc in the thread; Calendar's summary,
description (when read), organiser and attendees; Drive's title and body, and for notes and transcripts their
meeting's title, organiser, attendees and calendar event, whose level they take (DEC-35).

**Retitling threads whose title is now sealed.** A thread Beacon opened with a plain object title (a mail's subject,
an event's summary, a file's name) is renamed to a neutral title once that title is sealed: the current rule for the
stored item seals it without leaving its title field plain, or Beacon has since sent an event on the subject with its
title sealed (a raise leaves nothing plain). The neutral title names the kind of thing, never the thing: "Mail from a
colleague" for mail from an address at the account's own domain, else "Mail"; "Meeting"; "Meeting notes" for notes
and transcripts, else "Document". It uses the same path and checks as Slack's retitle ([Slack](#slack)): after the
pass's pending bodies, up to 20 threads a pass between them, only a thread whose first event Beacon sent opened it
(`open.number`), not merged, still with the title Beacon opened it with, on a restricted prefix; the `thread.titled`
body goes through the outbox under `<source>:retitle:<thread number>:<title hash>`, and a thread left alone is
recorded in `retitled.json`.

### Gmail

**Cursor.** The mailbox's history id, and the time of the pass that stored it (the server's `Date`, else the newest
message seen). Each pass reads `users.history.list` from the id (`messageAdded`, `labelAdded`), and the next cursor
is the history id that response reports.

**An expired history id** (`404`, after about a week) cannot say what changed. The pass reads open state again (as a
first run), and every inbox and sent message since 15 minutes before the stored time (at most 14 days), so earlier
messages in a thread and the person's own mail in the gap are not lost. It lists by label, newest first:
`gmail.metadata` cannot search, so there is no `q=after:`. Keys make the overlap harmless. `beacon run` reports the
gap and the log has `history_gap`: a change in the gap to mail no longer in the inbox (archived or deleted), or a
star on mail older than 14 days, is not recovered. The re-read lists at most 5000 messages per label; past that it
stops, `run` says so, and the log has `cut` 1. The pass still moves to the new history id: failing it would stop every
later pass at the same place. The history id has no lookback, so a thread the history names is skipped only when
it is gone (`404`, deleted since). Any other failure reading it, a `403` included, fails the pass and the cursor
stays. A body is optional: a message that will not give up its body (`404`, or a permission `403`) is sent without
it; a rate limit or a refused grant there still fails the pass.

**First run.** The latest message of each inbox thread with a message in the last 14 days, and starred messages from
the last 14 days. Both lists are newest first, and paging stops at the first older entry. The inbox list is ordered by a thread's
newest message of any kind, so paging stops at a thread whose newest message, drafts included, is older; a thread
with a recent draft and older mail is skipped and paging goes on. Each list reads at most 5000 entries. Past that
it stops, `beacon run` says so, and the log has `read_cut`: older mail in the 14 days is not read unless it changes. The cursor is the profile's
history id, read before listing, so nothing that arrives during the pass is missed.

**Quota.** Gmail limits each person per OAuth client's Cloud project. A project that first used the Gmail API on or
after 1 May 2026 gets [6,000 units per user per minute](https://developers.google.com/workspace/gmail/api/reference/quota),
and `threads.get` costs 40 units (120 with `format=full`), `messages.get` 20 (60 with `format=full`),
`threads.list` 10, `messages.list` 5, `history.list` 2, and profile and labels 1. A project that used it between
November 2025 and April 2026 kept the older quota: 250 units per second and 15,000 per minute, at a quarter of
those costs. Beacon cannot tell which one a project has, so it paces by the newer one, which is also under the
older: it counts each call at the newer cost (a thread's headers 40, a body, which it reads with `format=full`,
60), and spends at most 4,800 units in any minute and 200 in any second. That is about 120 threads a minute, so a
14-day scan of a few hundred inbox threads takes a few minutes and waits inside the pass rather than running into
a `429`. A project on the older quota is paced more slowly than it needs to be. Every call is counted when it is
sent, a retry included, as are the profile, label and history calls. Calls are made one at a time, never in
parallel, so Gmail's per-user limit on concurrent requests is not reached by Beacon alone.

The per-user minute is per project, not per tool: another tool that uses the same OAuth client for the same person
(for example `gog`, if it was given the same client file) spends the same 6,000 units. The 1,200 units Beacon
leaves free are for that, and for a minute window that does not line up with Google's. When Google still answers a
`429`, or a `403` whose reason is a rate limit, Beacon waits the `Retry-After`, or a whole minute when none is
named, and tries that call once more, counted in the budget. A `Retry-After` over two minutes is not waited out:
the call fails, and later passes do not call Gmail until it is over (see [Rate limits](#rate-limits)). Beacon does
not otherwise back off between passes: the limit is a one-minute window, the budget is kept across passes, so Gmail's
30-second loop (DEC-41) spends no more than a slower one would, and waiting longer would only delay mail. A pass that waits for quota can be stopped
by the supervisor's kill after SIGTERM; nothing of an unfinished collect is recorded, so the next pass reads it again.

**Pause and resume.** If a rate limit still stops an open-state scan after something has been read, the collect
does not fail. On a send pass, after those items are recorded, it
stores a resume cursor: the history id read before listing, and where in the inbox or starred list it stopped (a
page token and the ids already fetched, not message content), marked as written by a send pass. The next send pass
continues from there and does not fetch those ids again. A dry run writes no cursor and takes no lock. A resume
cursor that was not written by a send pass is discarded, and that pass starts the scan again, so threads a dry run
printed are not skipped when sending. When a rule lists `body`, the body is read before the thread is marked done,
so a pause cannot record the item without it. It is not a history cursor: history is read only once the scan
finishes. `beacon run` says the read stopped and will continue. The log has `read_paused`. A pass that only
finishes a scan an earlier pass started lists the remainder, not the whole window, so it is not a completed first
run. The page cap (5000 per list) is counted across those passes, not restarted, and a cap already hit is not
forgotten if a later pass pauses. Until `beacon accept-first`, a send pass records nothing for the source, so it
stores no resume and no cursor, and every pass reads the whole window again. A running agent reads the acceptance
and the cursors before every pass, so `accept-first` and `beacon cursor reset` apply from its next pass, without a
restart.

A page token is not a stable offset. Archiving or deleting threads between passes can move an unchanged thread
onto a page the resume cursor already finished, and that thread is not read. Gmail history does not name it: the
thread did not change. That mail is missed until something about it changes.

**Items.** `received` (a new message from someone else), `sent` (the person's own message: the `SENT` label, and
only that), `starred` (`STARRED` added). A From header is the sender's claim: mail that says it is from the person
and has no `SENT` label is `received`, not own, and does not close an ask. A draft that is sent may gain `SENT` without arriving as a new
message; that is `sent` too, with the same key. Drafts, spam, trash and chats are skipped. Other label changes,
reads and archiving are not events (DEC-18).

| Item | Event title |
| --- | --- |
| `received` | New message, or Reply received when the thread has an earlier message |
| `sent` | Sent, or Replied when the thread has an earlier message |
| `starred` | Starred |

**Subject.** `gmail:<person>:thread:<thread id>`. **Key.** `gmail:<thread id>:<message id>` for a message and
`gmail:<thread id>:starred:<message id>` for a star. The version is the message id.

**Native.** A received or sent message carries `gmail:message:{api id}` (DEC-29), the Gmail API id, never the RFC
Message-ID. The subject is the person's mail thread. A star keeps the opaque API id and is not that act, so it does
not fold into the message. Beacon does not look the act up.

**Addressed.** The person's address is in To (not Cc). **Own.** `sent`, with `by`. `starred` has no actor and is not
own: starring is a note to oneself, not an answer, and must not close an ask.

**Fields.** `from` (the address), `to` (addresses, comma-separated), `subject` (the thread's subject, its first
message's), `date` (RFC 3339, UTC), `labels` (label names, sorted, comma-separated; system labels by id, such as
`INBOX` and `CATEGORY_PROMOTIONS`), `link` (`https://mail.google.com/mail/u/0/#all/<thread id>`), `body`
(an unattached `text/plain` part, only with `gmail.readonly` and a sealed rule that lists `body`; no HTML projection
or calls to the attachments API). Parts with a filename, attachment ID or attachment disposition are skipped.
The existing 64 KiB cap on the sealed part still applies. `subject` is the thread title when
a rule lists it and lists neither `title` nor `summary`. DEC-37 adds `cc` (addresses), `participants` (the message's
from, to and cc) and `thread_participants` (every from, to and cc in the thread, from the thread's headers already
read), each lowercased, once, sorted and joined with `, ` (so a rule's regex is `(.*, )?name(, .*)?`); `cc`,
`participants` and `thread_participants` are absent when empty. `bulk` is `true` for a message with a
`List-Unsubscribe` or `List-Id` header, `Precedence: bulk`, `list` or `junk`, or a category label other than
`CATEGORY_PERSONAL`, else `false`. The thread read asks only for the `From`, `To`, `Cc`, `Subject`,
`List-Unsubscribe`, `List-Id` and `Precedence` headers.

**State.** Over the whole thread: `unread` and `starred` (`true` or `false`), `labels`, `last_from` (the newest
message's sender).

### Calendar

**Each pass.** Events on the primary calendar, expanded to single instances, that end after now and start within 30
days, updated since 15 minutes before the cursor, with deleted events. An event Beacon knows that moved into the
past or beyond 30 days is not in that list, so the pass also reads events updated since then with no time window and
not expanded (a moved instance of a recurring event is its own event there), and compares the ones Beacon knows.
That move is `changed` (or `cancelled`), not a silence. Every list includes deleted events, so a cancel is seen
as a cancel. If Google refuses that `updatedMin` as too old (`410`), the whole window is read again; the
fingerprints keep unchanged events quiet. Then an event the cursor places in the window that the re-read did not
return is read by id: gone (`404`, `410`) or cancelled is `cancelled` (key version `gone` when Google returns
nothing), and moved is `changed`. One the grant can no longer read (a permission `403`) is dropped from the cursor
rather than read again on every full re-read.

**Cursor.** The first server `Date` of the pass, as above, and for each event in the window a fingerprint: a hash of
its summary, location, start, end and status, a hash of its start and end, a hash of its summary alone (to tell a
repeated summary), the person's response, whether it is cancelled, and a hash of the state its last `snapshot`
carried (none until it has had one). A cursor from before the summary hash is read
once over the whole window for it; that read yields no items. The cursor holds hashes and response values, not event text. An entry is dropped a day after its event
ends. A change of state is a change of the fingerprint or the response, so another attendee's response, which bumps
the event's `updated` time, is not an event.

**First run.** Events in the next 7 days: `response_needed` for an invitation the person has not answered, and
`upcoming` for the rest, each with a `snapshot` beside it. The rest of the 30-day window is fingerprinted and not
emitted.

**Snapshots.** Every event that has not ended and starts in the next 7 days has a current snapshot in Signal, so a
reader can list the person's meetings in the next 24 hours from Signal alone. A pass yields a `snapshot` for an event
when its state (below) differs from the state its last snapshot carried, and either it is in those 7 days or it had a
snapshot before (so a meeting moved out of the window, into the past or cancelled does not keep its old times). A
cancelled event that never had one gets none. Beside a change item it covers that change
([`events.md`](events.md#items)): Beacon does not send it when the change is sent or waiting to be sent, and reports it
as skipped (`its change is sent`); a held, dropped or refused change does not stop it. An event that enters the 7 days
unchanged is not in the list of changes, so when the cursor places an event in the 7 days that has had no snapshot and
the pass did not see it, the pass reads the 7 days once (no `updatedMin`, with deleted events) and writes a snapshot
for each such event, covering nothing. A pass with no such event makes no extra read. The key holds the etag and the
cursor the state's hash, so the same state is written once, a pass collected again yields the same key, and an
unchanged event yields nothing on later passes. Another attendee's response is still not a change item, but when it
changes the attendee count it changes the state, so it yields a snapshot alone. A snapshot has no actor, is not own or
addressed, and has no due time. A cursor from before snapshots has none for any event: its first pass writes one for
each event in the next 7 days.

**Not meetings.** Beacon skips events whose `eventType` is `workingLocation`, `outOfOffice`, `focusTime` or
`birthday`. A working location is an all-day "Home" or "Office"; the others are blocks and birthdays. The list asks
the API for `default` and `fromGmail` only, and an event of a skipped type that still arrives is dropped and not
fingerprinted. An all-day event of type `default` is kept. The field is the API's `eventType`, not the summary.

**Items.** One per event per pass, in this order:

| Item | When | Event title |
| --- | --- | --- |
| `cancelled` | The event was cancelled. | Cancelled |
| `response_needed` | Someone else's event, new to Beacon or with the person's response back to `needsAction`. Addressed. | Response needed |
| `responded` | The person's response to someone else's event changed to accepted, declined or tentative. Own. | Responded: accepted (declined, tentative) |
| `created` | An event Beacon has not seen, created since the window began. | Created |
| `changed` | The summary, location, start, end or status changed. An event that enters the window already old, unseen, is `changed` once. | Rescheduled when the start or end changed, else Changed |
| `upcoming` | First run only. | Upcoming |
| `snapshot` | Beside any of the above in the snapshot window, or alone: see **Snapshots**. Not counted as the event's one item. | State: cancelled, State: accepted (declined, tentative), State: response needed, or State |

Calendar does not say who changed an event. An own act closes the person's asks, so an item is own only when it is
provably theirs: `responded`, and `created` for an event whose creator is the person's account. A change or a
cancel of an event the person organises is not own (a co-organiser or a delegate can make it), and has no actor.
Otherwise the actor is the organizer. A `changed` event the person has not answered is addressed. The title never
includes the summary, a name or the description.

**Subject.** `calendar:<person>:<event id>`, the event's own id: an instance of a recurring meeting has its own
(`<series id>_<start>`), so each meeting is its own thread, never the series. **Key.**
`calendar:<event id>:<item>:<etag>`; the version is the event's etag.

**Fields.** `title` (the summary, with the meeting's day in the calendar's time zone, "Tech stand-up · Thu 12 Nov",
when the summary alone does not tell one meeting from another: an instance of a recurring meeting, or a summary, compared
without case or extra spaces, that another event in the 30-day window has; otherwise the summary; a rule that lists
it titles the thread with it), `summary`, `start` and `end` (RFC 3339 in UTC, or a date for an all-day event), `organizer` (address),
`attendees` (how many are listed), `attendee_addresses` (their addresses, lowercased, sorted, joined with `, `;
DEC-37), `response` (the person's: `needsAction`, `accepted`, `declined`, `tentative`; `accepted` when they organise
it and are not listed), `link`, `meet_link` (the video link: Meet's `hangoutLink`, else the conference's video entry
point, such as a Zoom link; only an `https` link), `body` (the description, only when a sealed rule lists it).

**State.** `status` (`confirmed`, `tentative`, `cancelled`), `start`, `end`, `response`, `attendees` (how many are
listed), `meet_link`, each as the field of the same name.

**Due.** `due_at` is the start; an all-day event's is midnight in the calendar's time zone (DEC-21). A `snapshot` has
none.

**Reading the next 24 hours from Signal.** Signal does not filter on snapshot fields (Signal 12.01), so a reader lists
the person's calendar subjects with their latest snapshots and filters them itself. `GET /api/state/stale` lists the
subjects under a stem whose latest snapshot was observed more than `age` seconds ago; with `age=1` that is every
calendar subject but one written in the last second:

```
GET /api/state/stale?prefix=calendar:<handle>:*&age=1&limit=100
GET /api/state/stale?prefix=calendar:<handle>:*&age=1&limit=100&cursor=<next_cursor>   (until next_cursor is null)
```

The answer is `{ data, next_cursor }`; each row is `{ subject, thread_id, state, refresh_requested }`, and subjects
with no snapshot (`state` null) come first, then the oldest snapshot first, so the meetings in the window are at the
end. Keep a row when `state.fields.status` is not `cancelled`, `state.fields.end` is after now, and
`state.fields.start` is before now plus 24 hours (`start` and `end` are RFC 3339 in UTC, or a date for an all-day
event, which starts at midnight in the calendar's time zone); skip `response: declined` when declined meetings are not
wanted. `state.observed_at` says how fresh each is, and `state.event_id` names the event that carried it. A field is
there only when the rule that sent the snapshot listed it, so the `snapshot` rule and the rules for the change items
beside it should list `status`, `start`, `end`, `response`, `attendees` and `meet_link` in `state`. An event whose
rules send nothing (a `never` rule that matches it before the `snapshot` rule) has no current snapshot. A sealed rule
leaves only booleans in a snapshot's plain `state.fields` (Signal DEC-257), and a state read does not open the sealed
rest: for a sealed calendar rule, read each row's event (`GET /api/events/{state.event_id}`), which Signal opens for
the person and their agents.

### Drive

**Cursor.** The first server `Date` of the pass, as above.

**Comments.** A comment does not reliably change a file's `modifiedTime`, so each pass reads the comments of every
recently active Doc, Sheet and Slides file the person can read (`corpora=user`, shared drives included): those
modified since 15 minutes before the cursor, and those the person opened in the last 14 days (`viewedByMeTime`, the
200 most recent). For each, `comments.list` with `startModifiedTime` at the same time says which comments changed.
A mention on a file the person has neither opened in 14 days nor seen modified is not found. A comment or reply created since then yields one item when it concerns the person:

| Item | When | Event title |
| --- | --- | --- |
| `assigned` | Someone else assigned it to the person. Wins over `mentioned`. Addressed. | Assigned |
| `mentioned` | Someone else mentioned the person. Addressed. | Mentioned |
| `commented` | The person's own comment or reply. Own. | Commented, or Replied |
| `resolved` | The person's own reply that resolves the comment. Own. | Resolved |

Drive does not return a commenter's address, so `author` is a display name and another person's item has no actor.
A file or comment list that cannot be read (`404`, or a permission `403`) is skipped.

**Meeting notes.** Events on the primary calendar that ended since the window began, or ended in the last 7 days
and were updated since the window began, that the person organised or accepted, with a Google Doc attachment whose title contains
`Notes by Gemini` (English titles only). One `notes_created` item per notes file, titled Meeting notes created,
with a link. A Google Doc attachment whose title ends in `Transcript` (a Meet transcript, English titles only) is a
`transcript_created` item, titled Transcript created, read the same way (DEC-37). The file is read with `files.get` for its name, link and creation time. Its text is read
(`files.export` as plain text, the first 32 KiB) only when a sealed rule lists `body`. "Attended" is "organised or
accepted": Google does not say who joined. Notes are usually attached while the meeting runs, which is the event's
last update, so a pass reads the meetings that ended since the last one without an `updatedMin`, and a meeting with
notes is found the pass after it ends. Notes and transcripts carry `references` (DEC-17): the meeting's subject,
`calendar:<person>:<event id>`, by the id of the event the document is attached to, an instance and not its series.
A rule that lists `references` sends it; on a sealed rule it relates the threads in Signal only when the rule also
leaves it plain (`plain: [references]`, Signal DEC-284).

**First run.** The last 7 days: unresolved comments by others that mention or are assigned to the person, and
meeting notes. No own acts.

**Subject.** `drive:<person>:<file id>`, for comments and for notes. **Key.**
`drive:<file id>:comment:<comment id>`, `drive:<file id>:reply:<comment id>:<reply id>`, `drive:notes:<file id>`,
`drive:transcript:<file id>`.
The version is the comment, reply or file id.

**Fields.** `title` (file name), `link` (a comment's links to the comment), `file_type` (`document`,
`spreadsheet`, `presentation`), `author`, `meeting`, `meeting_start`, `meeting_organizer` and `meeting_attendees`
(notes and transcripts; the addresses lowercased, sorted, joined with `, `; DEC-37), `body` (comment or reply text,
or notes or transcript text; only when a sealed rule lists it). **State.** For comments: `resolved` (`true` or `false`), `assignee` (address).

Beacon records every change it is sent. Signal folds an observation that carries a namespaced `native` with an
act that names the same subject and id (DEC-29). Beacon does not look the act up.

## Slack

`kind: slack`, with `workspace` and `user`, and optional `channels`: channel ids, `member` for every public and
private channel the person is a member of, or both (`channels: member`, `channels: [member, C0123REVW]`). A user token (`xoxp-…`) the person provides, from
a Slack app they create in their own workspace (DEC-2). Beacon calls only read methods with it.

**The app and the token.** At [api.slack.com/apps](https://api.slack.com/apps), create an app in the workspace (not
distributed), add the *User Token Scopes* below, and install it. Copy the *User OAuth Token* from *OAuth &
Permissions*, then run `beacon source add slack` and paste it. A bot or app token is refused: search needs a user
token. The token is stored in the unattended vault under the workspace and user IDs `auth.test` reports.

**Scopes.** All user scopes, all read-only:

| Scope | For |
| --- | --- |
| `search:read` | `search.messages`: direct messages, mentions, the person's own messages |
| `channels:history`, `groups:history` | `conversations.replies` and `conversations.history` in public and private channels |
| `im:history`, `mpim:history` | The same in direct and group direct messages |
| `channels:read`, `groups:read` | `conversations.info` on a channel the config names: is it private; with `member`, `users.conversations`: the public and private channels the person is in |
| `mpim:read` | `users.conversations`: the group direct messages the person is in; `conversations.info` and `conversations.members` on one, for its members' names |
| `usergroups:read` | `usergroups.list`: the user groups the person is in, so a group mention is a mention |
| `users:read` | `users.info`: a person's display name, for titles and `author_name` |
| `im:read` | `conversations.info` on a direct message: who the other person is, for titles and `channel_name` |

`auth.test` reports the token's scopes. `source add` and the Keychain importer reject missing or unreported
scopes and scopes outside this read-only list, including `chat:write`. A pass fails with
`source_unauthorized` when the token lacks one of the first nine. Without `users:read` or `im:read` a pass still
collects and sends: items carry no names and no `title`, so threads are named by their first event as before, and
`run` says so once a pass (`names_unavailable`, reason `names_scope`). Add the scopes as *User Token Scopes* and
reinstall the app: with token rotation off (the default) the stored token gains the added scopes without being
re-entered. Use a separate app for posting. `conversations.unreads` is not
used: with a user token it is slow and ignores its filters.

**Host and methods.** `slack.com` only, listed by `beacon egress`. Every request is a `GET` to one of nine methods,
each with only the query keys Beacon sends:

| Method | Keys | Limited to |
| --- | --- | --- |
| `auth.test` | none | |
| `search.messages` | `query`, `count`, `page`, `sort`, `sort_dir` | the three queries below, naming only the token's user |
| `conversations.replies` | `channel`, `ts`, `oldest`, `inclusive`, `limit`, `cursor` | |
| `conversations.history` | `channel`, `oldest`, `latest`, `limit`, `cursor` | channels the source reads (named in the config, or, with `member`, ones the person is a member of), and group direct messages the person is in |
| `conversations.info` | `channel` | channels the source reads, and conversations this pass made an item from (or a thread being retitled) |
| `conversations.members` | `channel`, `limit` | conversations this pass made an item from (or a thread being retitled) |
| `users.info` | `user` | a user id (`U…`, `W…`) |
| `users.conversations` | `types`, `exclude_archived`, `limit`, `cursor` | `types` is `mpim`, or with `member` `public_channel,private_channel` |
| `usergroups.list` | `include_users` | |

Anything else is refused before it is sent (`source_scope`), so a request cannot post, mark read, list users, list
channels the person is not in, or read the history of a channel the config does not name (or, with `member`, one the
person is not a member of). The host is still `slack.com` only: `member` adds no egress.

**Rate limits.** Slack limits each method per workspace by tier. Beacon spaces its own calls: `search.messages` and
`usergroups.list` (Tier 2, 20 a minute) at most one every 3 seconds, `conversations.history`, `.replies` and `.info`
and `users.conversations` (Tier 3, 50 a minute for an app built for one workspace) at most one every 1.2 seconds, and
`users.info` and `conversations.members` (Tier 4, 100 a minute) at most one every 0.6 seconds. A `429`
honours `Retry-After` as above; `"error":"ratelimited"` ends the pass. An app distributed to other workspaces outside
the Slack Marketplace gets one `conversations.*` call a minute; create the app for your own workspace. Each method's
spacing holds across passes, so back-to-back passes stay under the tier too; a pass with more to read than its limits
below leaves the rest, longest unread first, for the next.

**Errors.** `invalid_auth`, `not_authed`, `token_revoked`, `token_expired`, `account_inactive`, `missing_scope`,
`not_allowed_token_type`, `no_permission` are `source_unauthorized`; run `beacon source add slack` again with a valid
token. `channel_not_found`, `thread_not_found`, `not_in_channel` or `is_archived` on one thread drops that thread, and
on a channel or group direct message skips it for the pass and keeps its watermark. Any other error fails the pass,
and the cursor stays.

**Each pass.**

- `auth.test`: the workspace and user must be the config's, and `person.identities.<name>` (`slack:user:<id>`) the
  token's user, or the pass fails with `identity_mismatch`.
- `usergroups.list`, once an hour: the user groups the person is in.
- `search.messages`, newest first, 100 a page, at most 20 pages a query: `is:dm` (one-to-one direct messages,
  including the person's own) and `from:<@USER>` (the person's own messages) over the window; `<@USER>` (mentions)
  over the last 7 days every pass. A mention older than the window that the cursor has not seen is kept: an edit
  added it, or search indexed it late. `after:` takes a date, so Beacon asks from two days before and keeps only
  messages in range. A query that reaches its page limit inside its range marks the pass cut; `run` says so.
- With `member`, `users.conversations` (`public_channel,private_channel`, archived ones left out), once an hour: the
  channels the person is a member of, and whether each is private. A channel the person left is no longer read and
  its watermark is dropped.
- `conversations.info` and `conversations.history` for each channel the config names, every pass; and
  `conversations.history` for the channels found by membership that are due, at most 40 a pass. A read takes the
  top level from its watermark (review requests, mentions, the person's own messages and `channel_message`), and
  starts 3 days back when that is earlier: Slack's history has no other way to show an old thread's new reply, so a
  thread root there whose `latest_reply` is after what Beacon read of that thread is noted. Messages at or below the
  watermark are not items again.
- `conversations.replies` for each channel thread so noted, from what was read of it (a root seen with replies for
  the first time: from the channel's previous read, less 15 minutes), oldest first, at most 40 a pass; the rest keep
  their place for the next pass. A thread the person follows is read as below instead.
- `users.conversations` and `conversations.history` for each group direct message the person is in, from its
  watermark: at most 20 a pass.
- `conversations.replies` for each followed thread: a thread the person posted in, or was mentioned in, in the last 7
  days, outside one-to-one direct messages (search reads every message there). A thread starts at the window of the
  pass that followed it, so a reply is not lost if the thread waits for a later pass.
- `conversations.replies` with `inclusive` and the message's own `ts`, for messages that addressed the person, to
  notice a deletion: each at most every 15 minutes, at most 20 a pass, for 7 days.
- When a rule lists `title`, `channel_name` or `author_name`: `conversations.info` for each conversation an item is
  in (and `conversations.members` for a group direct message), and `users.info` for each name a title or field
  needs, through the name cache. A lookup that fails (a rate limit, an error) stops lookups for the pass; the items
  after it carry no title and no group name (a fallback would open a thread no retitle replaces), and `run` says so (`names_unavailable`, reason `names_failed`). It never fails
  the pass.

A thread or group direct message with a message in the last hour is read every pass; a quieter one every 15 minutes;
the longest unread first. Each keeps its own watermark, so one that waits loses nothing. History is returned newest
first: a read that stops at its page limit (2000 messages) keeps its watermark, records the gap below what it read,
and the next pass reads that gap before anything newer. Nothing is skipped and the pass is not cut.

**Reach.** Each pass reports, for [coverage](events.md#coverage), how many of the channels it reads (named, and found
by membership) the pass read, how many have never been read, how many were due and waited past the 40 a pass, how many
have a gap below a page limit, and when the least recently read one was read. Counts and a time: no channel id or
name. A channel the config names is read every pass; one found by membership is read when it is due.

**Cursor.** The first server `Date` of the pass, as above; search reads from 15 minutes before it. Beside it: each
followed thread (its kind, the person's first and latest post or mention there, the newest message read, when it was
read), each channel's and group direct message's watermark (and a gap, when a read stopped at its limit; for a
channel, also where its last look for new replies left off and the newest reply it saw), the newest reply read in
each channel thread found that way (kept for 4 days),
the mentions seen in the last 7 days, and the messages that addressed the person, with their subjects, for the
deletion check. The cursor holds ids, kinds, subjects and timestamps, no text.

**First run.** The last 7 days: direct and group direct messages, mentions, the person's own messages, replies in
threads they posted or were mentioned in, and the channels the source reads, with the replies in their threads from
the last 3 days (DEC-23). A channel the person joins later starts at the pass that found it.

**Items.** One per message. When a message qualifies twice, the first in this table wins.

| Item | When | Addressed | Event title |
| --- | --- | --- | --- |
| `own_message` | The person's message: the API's `user` is the token's user and there is no `bot_id`. Only in a direct or group direct message, a private channel, a thread, or a channel the source reads. Own. | no | Sent, or Replied in a thread |
| `mentioned` | Someone else's message with `<@USER>`, a user group the person is in, or, in a channel the config names by id only, `@here`, `@channel` or `@everyone`. | yes | Mentioned |
| `dm_received` | Someone else's message in a one-to-one or group direct message (`channel_type` says which). | yes | Direct message |
| `thread_reply` | Someone else's reply in a followed thread, after the person's first post or mention there. | no | Thread reply |
| `review_request` | Someone else's top-level message in a channel the source reads with a pull request or merge request link and review wording (`review`, `look`, `approve`, `approval`, `PTAL`, `eyes`). | no | Review requested |
| `channel_message` | Someone else's message in a channel the source reads that no type above claims: a top-level message read from the channel's history, or a reply read from a thread there whose root is from the last 3 days (a thread followed later does not bring older ones). An app's message included (the starter rules drop apps by author). `@here` in a channel read only by `member` is one: it asks the room, not the person. | no | Channel message, or Channel reply |
| `message_deleted` | A message that was `mentioned` or `dm_received` no longer exists. On that message's subject, keyed `slack:<channel>:<ts>:deleted`, stamped with the pass's `Date`. It names the ask that message opened (`close_only`), so a `close_by_others` rule closes that ask and no other: another ask in the same thread stays open. | no | Deleted |

Joins, edits, other message subtypes and reactions are not events (DEC-18); an edit that adds a mention is found by
the mention search. A top-level message of the person's in a public channel the source does not read is not an item:
it answers no ask Beacon recorded. The thread it starts is still followed. An app's message has a `bot_id`: its
`author` is that id and its actor `slack:bot:<id>`, and it is never own. The event title never includes message text
or a name.

**Thread titles.** The `title` field is the conversation's title, from who and where, never what was said. It is the
same for every item on one subject, and a rule that lists it makes it the thread title (`open.title`); the event
title stays the short one above.

| Conversation | Thread title |
| --- | --- |
| One-to-one direct message, one day | `DM with Dana Scully · Thu 12 Nov` |
| Group direct message, one day | `Group DM: Carol Danvers, Dana Scully · Thu 12 Nov` (up to three others, then `+N`) |
| Channel, the thread's root a mention of the person | `#eng: Bob Ross mentioned you` |
| Channel the source reads, the root a review request | `#review: Erin Burnett asked for a review` |
| Channel, one day's top-level messages without replies | `#eng · Thu 12 Nov` |
| Channel, the root the person's own | `You in #eng` |
| Channel, any other thread (a reply in a thread someone else started, an app's root, a root this pass did not read) | `#eng thread` |

A name is the person's full name in Slack, else their display name, else their handle; control and formatting
characters are dropped and each name is cut at 64 characters. A conversation or person Slack will not describe (an
app's direct message) gets no title.

**Names.** `channel_name` is the conversation's name as Slack shows it: a channel's name (without `#`), the other
person in a direct message, the others in a group direct message. `author_name` is the author's name; it is not set
on the person's own messages or an app's. Names are read only when a rule lists `title`, `channel_name` or
`author_name`, and kept in `slack-names-<source>.json` in the state directory (`0600`) for a day (an id Slack would
not describe, an hour). A dry run reads the cache and does not write it.

**Retitling threads Beacon opened.** A thread Beacon opened before its rule listed `title` is named for its first
event ("Direct message", "Mentioned"). Once a rule lists `title`, each send pass, after its pending bodies, checks up
to 20 such threads and renames each with Signal's `thread.titled`, only when all of these hold: the subject's first
sent event is in the outbox with its decided item and opened no thread with a title of its own; the current rules
still send that item, with a rule that lists `title` (a rule above it the stored item cannot be shown to miss stops
it, as for a retry); a personal subject's prefix is restricted; Signal says that event opened the thread
(`open.number`), the thread was not merged since, and its title is still the one Beacon opened it with; and the new
title differs. The change is appended to the outbox before it is sent, under the key
`<source>:retitle:<thread number>:<title hash>`. A thread someone else opened, renamed, merged or that Slack can no
longer describe is recorded in `retitled.json` (subject and a fixed reason, no title) and not read again. Without the
name scopes, threads wait and nothing is recorded.

**Answered (DEC-19, DEC-20).** An own message in a channel's or a private channel's thread is on the thread's
subject, so it closes the open asks there. In a one-to-one or group direct message a day of the conversation is one
subject, which holds that day's top-level messages and the threads under them, so the person's own message names what
it answers (`close_only`, [`events.md`](events.md#items)) from the messages that addressed them in the last 7 days: a
top-level message, the top-level messages before it that day; a reply in a thread, that thread's messages and its
root. Not a question inside another thread, not a message posted after it (even one search indexed late), and not
another day's or another conversation's. An own message that answers none names its own key, which is never an ask,
so it closes nothing. A top-level message also sets `close_siblings_before` to its own `ts`, which closes the asks that
opened their own subjects before direct messages had one subject a day. An own top-level message in a channel
closes nothing else: it may be about something else. Someone else's answer closes
an ask only through a `close_by_others` rule, for example on `thread_reply` in a thread the person was mentioned in.

**Thread replies.** `thread_reply` is read in every channel thread the person posted in or was mentioned in, public or
private, whether or not the config names the channel; the replies after the person's first post or mention there are
items. No starter rule sends them. To record them without asking, and let a reply close the mention the thread holds,
put these above `everything-else` (after the mention rules):

```yaml
  # Replies in channel threads you posted in or were mentioned in: recorded, not asked. Someone
  # else's reply closes the open ask in that thread (close_by_others); your own reply closes it
  # as an own act, as before. In a private channel, sealed with the text.
  - name: slack-thread-replies-private
    match:
      source: slack
      type: thread_reply
      fields:
        channel_type: private
    tier: send
    close_by_others: true
    seal: owner+agents
    plain: [title]
    fields: [title, channel, channel_type, permalink, author, actor, body, author_name, channel_name]

  - name: slack-thread-replies
    match: {source: slack, type: thread_reply, fields: {channel_type: channel}}
    tier: send
    close_by_others: true
    fields: [title, channel, channel_type, permalink, author, actor, author_name, channel_name]
```

`close_by_others` closes the person's open asks on the thread's subject when anyone replies there, including a reply
that does not answer them; leave it out to keep the ask open until the person replies. Outside the channels the source
reads, a top-level message that is not a mention is not an item, and a channel's history is read only when the config
names it or, with `channels: member`, the person is a member of it.

**Channel messages.** With `channels`, someone else's messages there are `channel_message` items, and Bosun-style
readers find problem reports and requests to the room in Signal instead of scanning Slack. They never ask: the
starter rules send them with their text, plain in a public channel (text everyone in the company can already read in
Slack; in Signal every reader can read it too, and it cannot be deleted there) and sealed `owner+agents` in a private
one, and drop apps' messages. Review requests to the room go with them.

```yaml
  - name: slack-channel-messages-private
    match:
      source: slack
      type: {regex: 'channel_message|review_request'}
      fields: {channel_type: private}
    tier: send
    seal: owner+agents
    fields: [title, channel, channel_type, thread_ts, reply_count, permalink, author, actor, body, references, author_name, channel_name]

  - name: slack-channel-messages
    match:
      source: slack
      type: {regex: 'channel_message|review_request'}
      fields: {channel_type: channel}
    tier: send
    fields: [title, channel, channel_type, thread_ts, reply_count, permalink, author, actor, body, references, author_name, channel_name]
```

Put them after the `slack-bots` rule and after any rule that should ask (a rule on one person's messages, say), since
the first match wins. A rule that lists `body` and can match `channel_type: private` needs `seal` (DEC-32).

**Volume.** A guide for about 30 channels at a working company's pace, say 15 top-level messages and 30 replies a
channel a working day: about 450 top-level items and 900 replies, some 1,350 `channel_message` items a day (less the
apps the rules drop), on about 30 day threads and 150 to 250 reply threads. The calls stay well inside the tiers: with
Slack's own 15-second loop (DEC-41), a pass every 20 to 60 seconds, channels with a message in the last hour are read
every pass and the rest every 15 minutes, so about 15 to 40 `conversations.history` calls a minute of one page each;
the spacing above keeps every method under its tier (Tier 3 allows 50) however short the interval, and `conversations.replies`
only for threads with new replies (a few a minute). The limits per pass (40 channels, 40 swept threads, 40 followed
threads, 20 deletion checks) bound a pass at about 50 seconds of history and two minutes of thread reads at the tier
spacing, which a busy morning or the first run reaches and a later pass finishes.

**Subject (DEC-10, DEC-38, DEC-40).** In a public channel, `slack:<channel>:<thread ts>`: the thread's root `ts`, or
the message's own when it is not in a thread. In a private channel, `slack:dm:<person>:<channel>:<thread ts>`, the
person being `person.handle` without `@`. A `channel_message` at the top level with no replies when it was read is on
its channel's day instead: `slack:<channel>:<YYYY-MM-DD>` in a public channel, `slack:dm:<person>:<channel>:<YYYY-MM-DD>`
in a private one, the local day it was posted. A root with replies is its thread's subject, and every reply is on its
root's thread subject. A root that gets its first reply after Beacon sent it stays on the day's thread; its replies
open the thread's own. In a one-to-one or group direct message, one subject per conversation per local
day: `slack:dm:<person>:<channel>:<YYYY-MM-DD>`, the day the message's thread root was posted, in the machine's time
zone. So a day's top-level messages are one thread, and a reply in a thread stays on its root's subject, even on a
later day. Before DEC-38 a direct message's subject ended in its thread's root `ts`, like a private channel's; threads
opened that way keep it. Private channels use the same
stem as direct messages, so one restriction (`slack:dm:*`) keeps them all private. A channel is public only when a
read says so: `is_private: false` on a search match, `conversations.info` for a channel the config names, or
`users.conversations` for one found by `member`. A channel no
read described, or any id that is not `C…`, is treated as private. **Key.** `slack:<channel>:<ts>`; the version is the
message `ts`.

**Personal subjects.** `slack:dm:` is a fixed personal stem. Direct messages, group direct messages and private
channels are held unless Signal reports `slack:dm:*` restricted and the person confirms it locally, as with
`gmail:*` ([Google](#google)). Public channel items are not subject to this gate.

**Fields.** `channel` (id), `channel_type` (`im`, `mpim`, `private` or `channel`), `ts`, `thread_ts` (the root, when
the message is a reply), `author` (user or bot id), `permalink` (Slack's, or built from the workspace address
`auth.test` reports), `reply_count` (a top-level message read from a channel's or group direct message's history: its
replies when read, `0` for none), `body` (the message text, only when a rule lists `body`), `title`, `channel_name` and
`author_name` (above). Rules match on the ids; the names are for reading. No state fields: Slack has no object state
Beacon reads.

**Text is read on the machine.** Slack returns a message's text with the message, whatever the scope. Beacon reads it
to find mentions, review wording and links, and to match `seal.owner` words, with the thread root's text when the pass
read it (DEC-33); it leaves only as `body`, when a rule lists it. A body from a direct message, group direct message
or private channel leaves only sealed (DEC-32); a public channel's may leave plain, and an item there that matches
`seal.owner` is held as `sensitive_shared`. A message item's `native` is `slack:message:{channel}:{ts}` (DEC-29),
on that item's subject: an own message, a direct message, a mention, a thread reply, a review request and a channel
message. It is the channel id and `ts`, never the text. A deletion keeps the opaque `<channel>:<ts>` and is not
that act, so Signal does not fold it into the send. Beacon does not look the act up.

**References (DEC-17).** A GitHub pull request link becomes `github:pr:<owner>/<repo>#<n>`, and a Jira link
`https://<site>.atlassian.net/browse/KEY-1` becomes `jira:KEY-1`. They come from the text, and leave only when a rule
lists `references`; the starter rules list them only for one-to-one direct messages.

**Identity.** `person.identities.<name>` is `slack:user:<user id>`. Own messages carry it as `by`. Others are
`slack:user:<id>` in `metadata.actor` when a rule lists `actor`, and their name in `author_name` when a rule lists it.
