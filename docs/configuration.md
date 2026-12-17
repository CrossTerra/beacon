# Configuration

For the MCP session playbook and machine inventory, see [agent runs and checkouts](go-approvals.md#session-playbook).

The collector reads one YAML file. It holds no secrets: credentials are in the unattended vault. Unknown keys are errors.

The file is found at `--config PATH`, else `$BEACON_CONFIG`, else `config.yaml` in the user config directory
(`~/Library/Application Support/beacon/` on macOS and `${XDG_CONFIG_HOME:-$HOME/.config}/beacon/` on Linux).
`beacon init` writes it. The [approval service](go-approvals.md) has its own JSON settings and journal.

```yaml
signal:
  url: https://signal.example.com    # https, or http to a loopback address
  keychain_account: signal           # optional; default signal:<host>:<port>
person:
  handle: "@winton"                  # your Signal actor: @handle or act_…
  identities:                        # your own identity in each source, keyed by source name
    github: github:user:winton
    gmail: email:winton@example.com  # email:, never mailto:
    calendar: email:winton@example.com
    drive: email:winton@example.com
    slack: slack:user:U0123ABCD
rules: rules.yaml                    # relative paths are relative to this file
state: state
mode: dry-run                        # dry-run or send
lease:
  period: 15m                        # optional; at least 1m
poll_interval: 1m                    # optional; a fixture's interval and the base of the wait after a failure
seal:                                # optional: raise items to owner on this machine (DEC-33)
  owner:
    words: [salary, offer, "background check", {exact: PIP}]
    senders: [rippling.com, counsel@law.example]
    labels: [Confidential]
sources:
  - kind: fixture
    path: fixture.json
```

| Key | Meaning |
| --- | --- |
| `signal.url` | The Signal base URL, with no path. `http` is allowed only to `localhost` or a loopback address. |
| `signal.keychain_account` | Historical field name for the collector key's slot in the unattended vault. |
| `person.handle` | The person Beacon serves. Asks name it in `to` (DEC-27). With a Google or Slack source it must be an `@handle`: personal subjects carry it without the `@` (DEC-10). |
| `person.identities` | The person's own identity per source. An own act carries `by` with this identity (DEC-27). Signal must have it attached to the person's actor, and Beacon's key must have a `relay` prefix that covers it. |
| `rules` | The rules file. Its grammar is in [`rules.md`](rules.md). |
| `rules_sha256` | Beacon-managed SHA-256 of the exact rules bytes for a paired collector, authenticated by the config seal. Do not set it by hand. Older paired configs without it still load until a consented publication pins the rules. |
| `state` | The state directory: outbox, hold queue, dropped record, instance id. |
| `mode` | `dry-run` until the person turns sending on. `beacon run --dry-run` forces a dry run in either mode. |
| `lease.period` | The lease period (DEC-25): how often the holder renews. It holds the lease for three periods in Signal's lease API (two with claim events), so another instance takes over within three periods of the holder stopping. Default `15m`. |
| `poll_interval` | A fixture source's interval, and the first wait after a pass that fails the run (doubling to 30 minutes). Default `1m`; at most half the lease period. Every other source has its own `interval` ([Sources](#sources)). |
| `seal.owner` | Words, senders and labels that seal an item at `owner`. See [Seal](#seal). |
| `sources` | Enabled sources. Kinds: `fixture`, `github`, `jira`, `hubspot`, `gmail`, `calendar`, `drive`, `slack`. See [Sources](#sources). |

## Seal

`seal.owner` raises an item to `owner` on the machine, after a rule decided `send` or `hold` (DEC-33,
[`rules.md`](rules.md#sealed-rules)). It never lowers a level, unseals, adds a field, or sends an item a rule dropped.

| Key | Matches |
| --- | --- |
| `words` | Whole words or phrases, case-insensitive (`salary` matches "Salary review", not "salaryman"; words in a phrase may be separated by any whitespace). `{exact: PIP}` is case-sensitive. Matched against mail subjects and bodies, calendar summaries and descriptions, Drive titles, bodies and meeting titles, and Slack text and thread roots. A body is matched only when the source read it (Google reads bodies only for a sealed rule that lists `body`). |
| `senders` | A lowercase address (`counsel@law.example`) or domain (`rippling.com`, which also covers `eu.rippling.com`). Matched against every from, to and cc in a Gmail thread, a calendar event's organiser and attendees, and a note's or transcript's meeting organiser and attendees. |
| `labels` | Gmail label names, compared without case, against every label on the thread. |

A blank word or label, or a sender that is not a lowercase address or domain, is an error. These lists stay
local and owner-only. They are never logged; `beacon explain` shows the owner which entry raised an item.
A paired collector authenticates the list as part of its config. [`beacon mcp`](commands.md#beacon-mcp)
returns neither entries nor counts. Beacon applies proposed edits locally; the replacement is stored in the private
approval journal. Exact changes and before/after counts are visible only in passkey-signed-in review, never sent to Signal.

At the first accepted paired source enrollment or when enabling paired email text, Beacon seeds an empty list with
generic sensitive terms (for example `salary`, `legal hold`, and `verification code`), HR and financial service domains,
and labels such as `Confidential` (DEC-63). If it needs to seed the list in a terminal it offers optional extra private
domains. An existing nonempty list is preserved; ordinary collectors are not seeded. These matches are a safeguard,
not a guarantee that all private messages will be recognized. On a shared subject, a match holds the item instead of
sending it.

## Approval record capabilities

In the approval service's private `action-providers.json` (not the collector YAML), the optional top-level
`signal_record_actions` array opts new proposals into delivery for action types that require newer Signal support:

```json
{"signal_record_actions":["github.pr.create","gmail.send"]}
```

`hubspot.email.draft` is local only and is rejected in `signal_record_actions`. To enable local HubSpot draft
discovery, set `hubspot` to `{"portal":123456,"account":"owner@example.test"}` in `action-providers.json`
and save the separate service keys as described in [action setup](action-setup.md#bind-hubspot). The optional
top-level `hubspot_drafts_per_hour` accepts an integer from 1 to 30 and defaults to 10. The cap survives restart.

`github.merge.when_ready` is a separate opt-in for [deferred merge records](protocol.md#deferred-github-merge-records),
not an action type or a change to immediate merge delivery. `agent.review_loop` opts a
[review loop](go-approvals.md#loop-records) and all its children into delivery, whatever the children's own types
say; loop records also need Signal to advertise `records.review_loop`. Omit the field or use `[]` to keep all four
opt-ins local.
List each supported name at most once; unknown names are
invalid. Enable a type only after the **receiving Signal instance** accepts its records. This is a delivery
setting, not provider setup or approval authority; it works with both paired and legacy Signal bindings.
Beacon reads it at startup and fixes the choice at proposal intake. It does not backfill local proposals,
rewrite existing records or clear a stopped outbox. Do not downgrade to a version that ignores the journal's
local-only flag. See [approval delivery](go-approvals.md#journal-and-record-delivery).

## Work loop settings

An optional `work_loop` object in the approval service's private `agent-runs.json` configures the
[work loop](work-loop.md):

```json
{"work_loop": {"checkout": "playbook", "model": "anthropic/claude-sonnet-5", "agent": "work-loop", "wake_minutes": 30}}
```

`checkout` and `model` must name a configured checkout and model. `agent` (optional) is a lowercase OpenCode agent
name. `wake_minutes` (optional, 0 to 1440, default 30; 0 turns interval wake-ups off). Unknown keys, or values
outside these rules, prevent the run configuration from loading. Beacon reads it at startup.

## Review loop settings

Two optional top-level fields of the approval service's private `agent-runs.json` (see
[agent runs](go-approvals.md#agent-runs-and-checkouts)) apply only to [review loops](go-approvals.md#review-loops):

```json
{"git": "/usr/bin/git", "active_loops": 2}
```

`git` is the absolute path of the Git executable loops run. Without it Beacon discovers Git on the service's `PATH`,
then in `/opt/homebrew/bin`, `/usr/local/bin` and `/usr/bin`. Either way it must pass the same ownership and write
checks as OpenCode, at settings load and before each use; missing or unsafe Git refuses loops with
`git_unavailable` and leaves agent runs working. `active_loops` (integer 1–5, default 3) is the most loops that can be
running or waiting for reapproval at once; Beacon also allows one loop per pull request and per worktree. A
malformed `git` or an out-of-range `active_loops` prevents the run configuration from loading. Beacon reads both at
startup.

## Command rules

The approval service keeps the [OpenCode gate's](opencode-gate.md) rules in its private `command-rules.json` and
logs each match to `command-matches.jsonl`, both `0600` in its state directory. The service creates the rules file with
the seed rules the first time a check needs it. See [command rules](opencode-gate.md#command-rules) for the format.

## The Signal key

This section describes an administrator-made collector, set up with `beacon init` or `beacon key set`. Pairing
such an installation later keeps its collector key and grant. A collector key issued by pairing on a new
installation, or checked by `beacon setup verify-signal`, instead needs exact identities attached to the person,
not wildcard prefixes (DEC-44); see [install](install.md#verify-signal-credentials-for-localhost-beacon).

For an administrator-made collector, Signal's admin gives each person's Beacon its own integration actor and key
(DEC-11): scopes `write` and `relay`, with `--identity-prefix` patterns that cover the person's identities
(`github:*`, `slack:*`, `email:*`, `hubspot:owner:*`). With a
Google or Slack source, the key also needs `read`: a send pass reads the restricted prefixes (`GET /api/restrictions`)
and sends nothing under `gmail:`, `calendar:`, `drive:` or `slack:dm:` until Signal's admin has restricted that prefix
([`sources.md`](sources.md#google)). Beacon reads nothing else with it. Without Google or Slack sources, no `read`
scope is needed.

`beacon init` reads the key from standard input, with echo off when it is a terminal, and stores it in the unattended
vault. `beacon key set` replaces that key, in the same slot, after `GET /api/me` accepts it and the actor is the
configured person or the agent the stored key already is (`--force` stores another actor). It reads from
standard input the same way and does not print the key. A refusal stores nothing. `beacon run` reads the key from
the vault when it sends. A dry run does not read it. The approval app's Signal key is a separate binding.

## Sources

`beacon source add` writes the source into this file and stores the credential in the unattended vault. It rewrites the
file, so a comment in it is not kept. Details of what each source reads are in [`sources.md`](sources.md).

```yaml
sources:
  - kind: github
    repos: ["acme/app", "acme/*"]   # owner/name or owner/*
    projects: ["ENG"]               # optional; Jira keys in titles and branches
    host: api.github.com            # optional; an enterprise host uses /api/v3
  - kind: jira
    site: acme                      # acme.atlassian.net; a label, not a hostname
    projects: ["ENG", "OPS"]
  - kind: hubspot
    portal: 123456                  # numeric Hub ID
    account: owner@example.com      # the person's HubSpot owner email
    objects: [deals, tickets, tasks, notes, marketing_emails] # omit for the default CRM types only
    properties:
      - {object: contacts, name: lifecycle_step}
      - {object: companies, name: agreement_end}
    upcoming_days: 60               # optional; first-run date horizon
  - kind: gmail                     # gmail, calendar and drive share the account's Google grant
    account: winton@example.com     # the Google account's primary address, lowercase
  - kind: calendar
    account: winton@example.com
  - kind: drive
    account: winton@example.com
  - kind: slack
    workspace: T0123ABCD            # the workspace id; beacon source add slack writes it
    user: U0123ABCD                 # the token's user id
    channels: member                # optional; every channel you are in, or ids: ["C0123REVW"], or both
```

`name` overrides the default, which is the kind, except for HubSpot, whose name is fixed to match its event keys.
Two sources may not share a name. `person.identities` uses that
name: `github:user:<login>`, `jira:account:<account id>`, `hubspot:owner:<owner id>`, `email:<address>` for `gmail`, `calendar` and
`drive`, and `slack:user:<user id>` for `slack`.

Every source may set `interval`, how long its loop waits after a pass before the next (DEC-41): at least `1s` and at
most half the lease period. Each source runs on its own loop, so a slow or failing source delays no other. Without
`interval` a source takes its kind's default:

| Kind | Default `interval` |
| --- | --- |
| `slack` | `15s` |
| `gmail` | `30s` |
| `github`, `jira` | `1m` |
| `calendar`, `drive`, `hubspot` | `2m` |
| `fixture` | `poll_interval` |

A default longer than half the lease period is cut to half of it, so a pass renews the lease in time.

The wait starts when a pass ends, so a source's passes are its pass time plus its interval apart. Each source's own
rate limiting is unchanged: Slack spaces its calls by each method's tier and Gmail by its quota across passes, so a
shorter interval cannot take a source over its API's limits; it only reads sooner. See
[commands](commands.md#beacon-run).

```yaml
sources:
  - kind: slack
    workspace: T0123ABCD
    user: U0123ABCD
    interval: 30s                   # optional; default 15s
```

A Google source takes `kind`, `name` and `account`, which is required. `beacon source add google --account` writes
them and stores the grant every Google source of that account shares: the person's OAuth client and the refresh
token, in the unattended vault as `google:<account>:client` and `google:<account>:refresh`. The source refuses a grant
whose signed-in account is another. The hosts and the API are fixed.

Managed paired Gmail records terminal email-text consent as `email_text: true` on the Gmail source in the
authenticated config. Do not edit it by hand. Managed Gmail refuses send or hold rules that list `body` without
both consent and a nonempty `seal.owner` list. The grant must still allow reading bodies, and personal bodies still
leave only under a sealed rule.

A Slack source takes `kind`, `name`, `workspace`, `user` and `channels`. `beacon source add slack` writes the
workspace and user ids `auth.test` reports for the token, and stores the token in the keychain as
`slack:<workspace>:<user>`. `channels` are channel ids (`C…`), not names; a direct message cannot be one. `member`, on
its own (`channels: member`) or in the list, adds every public and private channel the person is a member of, found
with `users.conversations` at most once an hour. The source reads those channels' messages and threads: review
requests, mentions, the person's own messages, and everyone else's as `channel_message`. `@here`, `@channel` and
`@everyone` count as mentions only in a channel named by id. A private channel is personal. The source refuses a token whose workspace or user is another. The host and the API are fixed.

A GitHub `projects` list, plus every Jira source's projects, limits which issue keys become `jira:<KEY>` references.

A [HubSpot source](sources.md#hubspot) takes `kind`, `portal`, `account`, and optional `objects`, `properties`,
`upcoming_days` and `interval`. An `objects` list must name at least one of `deals`, `tickets`, `tasks`, `contacts`,
`companies`, `notes` and `marketing_emails`, without repeats. The default includes the six CRM types only;
`marketing_emails` needs the extra `marketing.email.read` scope and must be listed explicitly.
Set `properties` in YAML (no CLI flag): at most ten distinct `{object, name}` pairs, with `object` either
`contacts` or `companies` and the HubSpot internal `name` matching `^[a-z0-9_]{1,100}$`. The list tracks those
properties even if their object type is not listed in `objects`; in that case it does not enable ownership events
for that type. Definitions must be `enumeration`, `date` or `datetime`; the source checks them each pass and
when `beacon source add hubspot` verifies an existing configuration for key replacement. The first-run date
window includes today through `upcoming_days` days from today in the portal time zone. Omit it or set `0` for 60;
the maximum is 366.
Note associations may refer to those record types even if they are not separately polled. `beacon source add hubspot`
writes the numeric owner identity and binds the service key to `source:<name>` at the fixed HubSpot API origin.
The key itself has portal-wide access for its granted types; the configuration does not narrow the grant.

## Fixture source

A fixture is a JSON file of recorded items, used by tests and to try rules:

```json
{
  "source": "fixture",
  "fields": ["title", "body", "repository", "url", "label"],
  "state_fields": ["status", "head"],
  "items": [
    {
      "subject": "fixture:pr:acme/app#1",
      "key": "fixture:pr1:1",
      "type": "review_requested",
      "occurred_at": "2026-11-07T09:01:00Z",
      "actor": "fixture:user:dana",
      "own": false,
      "addressed": true,
      "fields": {"title": "Add retries", "repository": "acme/app"},
      "references": [],
      "due_at": null,
      "state": {"status": "open"},
      "observed_at": "2026-11-07T09:01:30Z",
      "version": "1"
    }
  ]
}
```

`fields` is the source's fixed field list and `state_fields` its state field list (DEC-28); an item with any other
field or state field is refused. An item may set `event_title`, which is not a source field. Every service source sets
it to describe the change; a fixture that omits it keeps using `fields.title` as the event title.
`observed_at` and `version` are reserved and cannot be state fields. An item with
`state` needs `observed_at` and `version`, and `version` must be the last part of its key. The file holds one JSON
value. The item shape is described in
[`events.md`](events.md#items).
