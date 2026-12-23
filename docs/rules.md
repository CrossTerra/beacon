# Rules

The rules file is YAML that the person owns and reviews like code (DEC-5). The first matching rule decides the
item. An item no rule matches is `never` (DEC-3). The parser rejects unknown keys and conditions with no value.

## Write and review rules

For the paired collector, edit copies of its rules and private list and apply them with `beacon rules apply`, as
described in [Change rules on a paired collector](#change-rules-on-a-paired-collector). Source enrollment and
terminal Gmail reconsent also change the starter rule. Do not edit the managed `rules.yaml` or `config.yaml` in
place. Ordinary unmanaged rule files and fixture configs can still be edited and checked as described below.

1. Start at `never` (`rules: []` gives every item that default). Ask the person which changes matter and who may
   see each field. Use the configured source name and narrow matches on type, repository, sender or channel.
   Put specific exclusions first. A catch-all `match: {}` matches every remaining item, so put any catch-all
   `never` rule last. Check [Sources](sources.md) for fields and state before listing them.
2. Draft an exact diff with the smallest useful projection, written as the tier you intend. Review the two
   titles, state, references, identities and ask in addition to explicitly listed fields. For a personal
   subject, confirm the intended Signal restriction, sealing level and plain envelope. Do not use `hold` as a
   trial step: held items stay on the Mac in the full-item queue and are not sent until Phase 5 adds a way to
   release them. Use `hold` only for items you mean to keep local for now. `beacon status` and **Needs you** count
   them by source and reason.
3. Use the [fixture config](configuration.md#fixture-source) in a private test directory, mode `dry-run`, with
   synthetic matches and near misses, a sample missing a field and one that matches an earlier rule. Run
   `beacon rules check --config PATH`, `beacon run --config PATH --once --dry-run` and
   `beacon explain --config PATH KEY`. Compare the tier, matching rule, projected fields, sealed parts and
   plain envelope to the proposed policy. For a synthetic sealed fixture use `explain --bodies` to check what
   was sealed. Use a fixture-only config for these agent commands, because a live dry run reads provider
   data and `explain` can collect when it cannot find the key locally.
4. Show the person the diff and synthetic results, including which readers would see a plaintext body or link.
   Have them review `beacon run --first` or `beacon run --once --dry-run` in their own terminal. Keep live
   output on the Mac. Write a reviewed rule as `send` only with the person's agreement, and accept the first
   run and turn on sending through the [install workflow](../README.md#configure-and-try-ingestion).
   Existing pending entries may still send their stored bytes. Check them locally before resuming sends
   with tighter rules.

The starter rules include plaintext Slack public-channel bodies. Check the audience before adopting any of
their sends. Personal rules belong outside the fork. If a general rule example or grammar change would help
others, use synthetic examples, exercise [rules](../internal/rules), [projection](../internal/project) and
[runner](../internal/runner) tests as applicable, and get the person's yes to the exact upstream diff.

## Example

This narrow rule sends a review request with only its link and repository. It belongs above the fallback.

```yaml
rules:
  - name: review-requests
    match:
      source: github
      type: review_requested
      addressed: true
      fields:
        repo: acme/app
    tier: send
    fields: [url, repo]
    ask: me
    priority: high

  - name: everything-else
    match: {}
    tier: never
```

## A rule

| Key | Required | Meaning |
| --- | --- | --- |
| `name` | yes | Unique. Shown by `run`, `explain` and `outbox`. Never sent. |
| `match` | yes | The conditions. `match: {}` matches every item. |
| `tier` | yes | `send`, `hold` or `never` (DEC-4). A `hold` item stays in the local queue and is not sent until Phase 5 adds release. |
| `fields` | no | What the event carries (DEC-6). See [Fields](#fields). |
| `state` | no | Which of the source's state fields go in the event's state snapshot (DEC-28). See [State](#state). |
| `ask` | no | `me`: the event asks the person (DEC-21). Nobody else can be asked (DEC-12). |
| `priority` | no | `low`, `medium`, `high` or `urgent`, for the ask. Needs `ask`. Without it, an ask takes the source's own priority when it has one (a Jira issue's, [`sources.md`](sources.md#jira)). |
| `close_by_others` | no | `true`: when this rule sends another person's act, it closes the person's open asks on the same subject (DEC-20), or only those the item names when it sets `close_only`. |
| `close_when_resolved` | no | `true` on a plain `send` rule with `ask: me`: let Beacon close the asks that rule opened when GitHub or Jira reports they are resolved. |
| `seal` | no | `owner` or `owner+agents`: the event is sealed (DEC-30). See [Sealed rules](#sealed-rules). |
| `plain` | no | Fields of a sealed rule that stay outside `sealed`: a subset of `fields`, never `body` or `actor`. `references` may stay plain: they are subjects, and Signal relates threads only through plain ones (Signal DEC-284). Needs `seal`. |

A `never` rule takes none of `fields`, `state`, `ask`, `priority`, `close_by_others`, `close_when_resolved`, `seal` or `plain`.

The file holds one YAML document. A second document (after `---`) is an error, not ignored.

A seed file can drop a subject before these rules. See [`commands.md`](commands.md#beacon-seed-file). That drop is the built-in
rule `seed`; it is not in this file, and a rule here cannot override it.

### Close resolved asks

Set `close_when_resolved: true` on the **rule that asks**, not on a rule matching `resolved`. Beacon uses the
outbox to check that the ask was sent, is still locally open, and still matches the same, opted-in rule. If the
stored decision cannot establish the match, Beacon leaves the ask alone. Source resolution is not an ordinary
send: Beacon writes nothing unless it has an eligible ask to close, and includes no source fields with the close.
It does not close personal-subject or sealed asks through this option. It does not change what `close_by_others`
or a person's own act can close.

The starter ask rules for GitHub and Jira opt in. Existing rules are not rewritten; for a paired collector use a
passkey-reviewed rules proposal to opt in or out. An opted-in rule can cover asks it sent before the option was
added if the stored decision still proves the match. As with other sends, changing rules does not rewrite pending
outbox bytes. See [resolution events and the sweep](events.md#resolution-events).

## Conditions

Every condition in `match` must hold.

| Key | Tests |
| --- | --- |
| `source` | The source name. |
| `type` | The item type, without the source (`review_requested`). |
| `actor` | The identity of who caused the change. |
| `own` | A YAML boolean (`true`, `True`, `TRUE`, `false`, `False`, `FALSE`): whether the person caused it. |
| `addressed` | A YAML boolean: whether the person was asked or mentioned. |
| `fields` | A mapping of field name to matcher, on the source's fields. An item without the field does not match. |

`yes`, `no`, `on`, `off`, numbers and quoted strings are refused for `own` and `addressed` rather than guessed.

A matcher is a plain string (exact), or a mapping with exactly one of the forms below. A blank value (`source:`,
`source: ""`, `source: ~`) is an error. A value YAML reads as a number or a boolean must be quoted
(`label: "2024"`).

| Matcher | Matches |
| --- | --- |
| `{exact: "acme/app"}` | That value. |
| `{glob: "acme/*"}` | `*` is any run of characters (including `/`), `?` is one character. The whole value must match. |
| `{regex: "acme/(app\|api)"}` | An RE2 expression. The whole value must match: the expression is anchored at both ends. |

## Fields

`fields` names what leaves the machine. Anything not listed is not in the request body.

| Name | Goes to |
| --- | --- |
| `title` | The thread title (`open.title`): the object's title. Trimmed, and shortened to Signal's 300 characters. The service sources do not use this field as the event title. A source that sets no event title still uses it for both. For Slack it is the conversation's title, built from display names and the channel's name, never message text, and listing it also lets a send pass rename threads Beacon opened before ([`sources.md`](sources.md#slack)). |
| `summary` | `metadata.fields.summary`. When the rule lists it and did not list `title`, it is also the thread title. An issue's or a calendar event's summary is its title. |
| `subject` | `metadata.fields.subject`. When the rule lists it and lists neither `title` nor `summary`, it is also the thread title. A mail thread's subject is its title. |
| `body` | The event body. Full bodies leave only when a rule lists `body` (DEC-6), and from a personal subject only sealed (DEC-32). A body is never copied into a title. A Google source does not read a body unless a sealed `send` or `hold` rule that can match it lists `body`; a Slack source reads message text on the machine and sets `body` only when a rule lists it. |
| `actor` | `metadata.actor`: who caused the change, when it was not the person (DEC-27). On the person's own acts it is left out; their identity leaves only as `by`. |
| `references` | `metadata.references`: explicit references to other subjects (DEC-17). |
| any other source field | `metadata.fields.<name>`. |

GitHub, Jira, Gmail, Calendar and Drive events carry a title that describes the change (see [`sources.md`](sources.md)). It is not listed in `fields`, and it never includes comment, review or mail text. Without `title`, `summary` or `subject`, the thread has no object title, and Signal titles a new thread with the event title. A source that sets no event title still uses `title` for the event and the thread; without it, Signal titles both with the type.

## State

`state` names the source's state fields that go in the event's `state.fields` (DEC-28). `observed_at` and the
source's version marker sit beside `fields`, not inside it. Each source lists its state fields as it lists its
fields. A state field not listed is not sent, and an item without a snapshot carries no `state`. The shape is in
[`events.md`](events.md#the-request-body).

## Sealed rules

A rule with `seal` puts what it sends in the request's `sealed` part, which Signal encrypts at rest and opens only for
the callers the level allows (Signal DEC-250 to DEC-254). Beacon handles no keys: it sends over TLS as for any event.

```yaml
  - name: other-mail
    match: {source: gmail, type: received}
    tier: hold
    seal: owner+agents      # or owner
    plain: [subject]        # left outside sealed; never body or actor
    fields: [subject, body, actor, from]
```

- `owner` opens only for the person signed in to Signal's website; `owner+agents` also for agents that work for them
  and for a grant with `sealed: true`. Beacon's own key opens neither.
- Outside `sealed` a sealed event carries only the envelope, fixed in code (DEC-31): the subject, the type, the key,
  `by` on the person's own acts, `to`, `priority`, `due_at`, `closes`, `occurred_at`, `open.title` when its field is
  in `plain` (otherwise the thread's title goes in `sealed.open.title`, which Signal opens for the readers the level
  allows, Signal DEC-281), `metadata.fields` with the `plain` fields, `metadata.native` with the source's opaque id (no `@`; namespaced for an act, DEC-29),
  `metadata.references` when `plain` lists `references`, and the `unread` and `starred` state flags as booleans. The
  event title, the body, `actor`, `references` the rule does not leave plain, every other field and every other state
  field go in `sealed`. The shape is in [`events.md`](events.md#sealed-events).
- Signal seals only a person's own subjects: those under `gmail:`, `calendar:`, `drive:` and `slack:dm:`. A sealed rule
  that can match only shared subjects is an error in `beacon rules check`; at run time such an item is held as
  `sensitive_shared`.
- **Personal bodies leave only sealed (DEC-32).** A rule that lists `body` and can match an item under a personal
  stem needs `seal`: `beacon rules check` reports it as an error, and at run time such an item (with a body) is held
  as `body_needs_seal` rather than sent plain. A Slack rule matching only `channel_type: channel` (public channels)
  may send `body` plain.
- **The raise (DEC-33).** After a rule decides `send` or `hold`, an item is sealed at `owner`, from plain or from
  `owner+agents`, when a word, sender or label in the config's [`seal.owner`](configuration.md#seal) matches what the
  source read on the machine, whether or not the rule sends it: Gmail's subject, body, labels and thread
  participants; Calendar's summary, description, organiser and attendees; Drive's title and body, and for notes and
  transcripts their meeting's title, organiser and attendees; Slack's text and its thread root's text. The raise
  cannot lower a level, unseal, add a field or revive `never`. A raised item leaves nothing plain: its rule's `plain`
  fields are sealed too, since a plain subject could hold the word that raised it. A match on a shared subject (a
  public Slack channel) is held as `sensitive_shared`, since Signal could not seal it.
- **Notes take their meeting's level (DEC-35).** A note or transcript is `owner` when its meeting matches
  `seal.owner`, or when Beacon sent the meeting's calendar event at `owner`.
- **A subject never goes down (DEC-34).** Beacon keeps the highest level it sent per subject (as a hash, in
  `seal-floor.json` in the state directory) and seals every later item there at least that high, a rule that sends
  plain included; an item the floor raises leaves nothing plain either.
- A body over Signal's limits is cut to fit the 64 KiB of sealed parts and marked `truncated` inside `sealed`.

`beacon explain` shows an item's level and what raised it. The log counts sealed and raised items and never says why.
[`examples/rules-sealed.yaml`](../examples/rules-sealed.yaml) is a worked example.

## Change rules on a paired collector

The paired collector always runs the last applied policy: `signal-collector/rules.yaml` and the private list in its
sealed `config.yaml`, both pinned (DEC-66). An edit never stops collection and takes effect only when applied
(DEC-131).

1. `beacon rules edit` copies the applied policy to `signal-collector/edit/rules.yaml` and
   `signal-collector/edit/private.yaml` and prints their paths. Both are private (mode 600). `private.yaml` has the
   shape of `seal.owner`: `words` (strings, or `{exact: TEXT}` for a case-sensitive word), `senders` (lowercase
   addresses or domains) and `labels`. An existing edit is kept; `--reset` replaces it with the applied policy.
2. Edit the files. `beacon status` prints `rules_not_applied` and `beacon doctor` reports it until the edit is applied
   or reset. `beacon rules show` prints the applied rules and the private list's counts; `--private` also prints the
   entries, in an interactive terminal only.
3. Run `beacon rules apply` in an interactive terminal. It checks the edited files as a rules change is checked today
   (rule grammar, configured sources and their fields, Gmail consent, and a nonempty private list for Gmail body
   rules), then lists what changes and what may send more or protect less.
   - A change that only sends less (no warnings) applies after you answer `y`. Beacon checks again, under the
     collector setup lock, that the applied and edited files are the ones it showed you, then publishes with the
     same stage, commit and rename as an approved change. The supervised collector reloads on its next pass.
   - A change that may send more or protect less is never applied from the terminal (DEC-142). Beacon offers to
     propose it as a [`beacon.rules` action](go-approvals.md#paired-collector-rules) that needs your passkey, and
     prints the review link. It is applied only if you approve it there, and the approved change publishes to the
     applied policy. Running `beacon rules apply` again finds the same proposal while it is open. If Beacon stopped
     before it recorded the service's reply, it says a proposal may already be waiting; check **Needs you**, or use
     `--propose-again` to make a new one.

The warnings compare policies; they do not preview live items. Removing or reordering a rule counts as possibly
sending more, because a later rule may then match. Pending entries in the collector outbox still send their stored
bytes; tightening rules does not rewrite or recall them. If a source enrollment or reconsent changes the applied
rules after you made an edit, `beacon rules apply` shows the edit against the new policy; `beacon rules edit --reset`
starts again from it.

The terminal prompt checks presence only as far as a terminal can: a process running as you in a pseudo-terminal
can answer it, so it is limited to changes that send less. The pin catches edits made outside Beacon's commands; like
the seal, it does not stop a process running as you that reads the vault key ([trust model](trust-model.md)).

## `beacon rules check`

Validates the file and reports, for the enabled sources:

- rules that can never match: a `source` that matches no enabled source, a `fields` condition on a field none of
  its sources has, or an earlier rule that matches every item this one could (for example `{own: true}` before
  `{own: true, type: commented}`, or `{}` before anything);
- a name in `fields` or `state` that none of the rule's sources has;
- as a warning, a rule with `own: true` for a source with no entry in `person.identities`: those own acts are sent
  without `by`, so Signal records them as Beacon's acts rather than the person's (DEC-27);
- a rule that lists `body`, has no `seal`, and can match an item under a personal stem (DEC-32);
- a sealed rule that can match only shared subjects;
- as a warning, a `send` rule that sends plaintext personal content: an unsealed rule with fields or state, or a
  sealed rule with `plain` (DEC-36). The warning asks for a fixture dry run before sending, not a `hold` rule:
  held items are not sent until Phase 5 adds release.

A Slack rule can match personal items unless its `channel_type` condition matches none of `im`, `mpim` and `private`.
A fixture's subjects are not known to the check, so neither personal check applies to it; the run still holds.

The cover check is conservative: it reports only what it can prove. It exits 1 on an error or an unreachable rule,
and 0 when there are only warnings. `beacon run` refuses to start on a rules error, and starts with unreachable rules
and warnings.
