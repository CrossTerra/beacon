# Beacon's Signal protocol

This describes the wire boundary of the Beacon executable, not a complete Signal API. The
[call inventory](../contracts/signal-calls.json) lists methods, path templates, bearer roles,
query and body fields, parsed response fields, and Beacon's status and error handling.
[Public fixtures](../contracts/) pin the bytes and hashes that Beacon builds or checks.
See the [trust model](trust-model.md) for what Beacon protects and what it cannot prove about the other end.

## Origin and authority

Beacon uses the configured or independently confirmed Signal origin, over HTTPS (loopback HTTP for
fixtures where supported). It does not follow redirects or use proxy settings from the environment.
Each path uses its own bearer: collector, approval app, assistant, or one-use pairing code. Beacon
does not substitute another role after a refusal. The `required_scopes` in the inventory describe Beacon's grant checks, not the minimum permission an
individual route might accept. The legacy `key set` check tests whether the candidate key works; it
does not establish that a grant has the right scopes.

Every Beacon request to Signal carries `User-Agent: beacon-{role}/{version} ({commit}; contracts/{format})`.
The role labels are `collector`, `app`, `mcp` and `pair`. The header contains only build facts,
not a person, machine, client name or credential. An unstamped revision uses `0000000` (unknown);
an unversioned build uses `dev`. The server may retain the header as self-reported key-use metadata.

Signal responses do not give Beacon local approval authority. In particular, a published release or
an MCP instruction may influence what an assistant proposes; it cannot replace Beacon's local
approval or an already-open [approve-all window](go-approvals.md#approval-windows). The data sent
through the approval-app and assistant paths does not pass through the collector projection.

## Server capabilities

[Beacon's capability contract](../contracts/capabilities.json) names the server behavior Beacon
features depend on. Each entry has a `name` matching `^[a-z][a-z0-9_.]{0,63}$`, a `description`,
the `features` that need it, and a `required_for_pairing` flag. `calls` references exact `name`
values in the production [call inventory](../contracts/signal-calls.json), not fixture probes.
A feature's calls must fit within the union of its capabilities' calls. Capabilities can share an
inventory entry when they depend on different behavior on the same wire route, such as record
types on `/api/app-records` or released playbook tools on `/mcp`.
`features` are Beacon's own labels for its code and fixtures; they may change without a format
increase and grant no authority to the server. Features require all their mapped capabilities by
default (for example, answering requires the dedicated inbox and the answer route). The contract's
`any_of_features` field lists exceptions whose capabilities are alternative ways to provide the same
behavior: `send_lease` can use `collector.leases` or keyed claims under `collector.events`, with the
lease API preferred when advertised. Session playbook and personal reads each have their own requirements;
missing one section does not disable the other. An unsealed personal event
does not require sealing support, but still requires event delivery, restriction support and the normal
local checks. If Beacon already built a sealed payload, it withholds it rather than unsealing it.

A server claiming conformance must support the documented behavior and calls for every name it
advertises. It must explicitly list **every** other name it declines, with a reason for each.
Names are append-only within a contract `format`; removing a name or changing its `calls`,
`required_for_pairing`, or `description` requires a format increase. Capability names and contract
formats determine compatibility, not a comparison of server versions or commits.

Formats 2 and 3 still list `attention.read`, its `attention …` calls and the `reader` bearer for that reason.
Beacon no longer makes these calls (DEC-87) and reports no capability gap when a server omits
`attention.read`. Format 3 kept them so that it changes only the review loop's records; they can go at a
later format increase.

`attention.get` and `attention.owed` describe Signal's `get_attention` tool and its `GET` and `POST /api/attention`
routes, so that a server can advertise them. `attention.get` covers the tool and routes: what changed since the
caller's last look, with counts for the rest, optional text, look marks and continuation. `attention.owed` covers
filling the reply's `owed` section from the person's commitments; a server that declines it reports that section
as unavailable. Neither is required for pairing. No Beacon feature uses them yet: Beacon makes no `/api/attention`
call, an assistant's `get_attention` call is forwarded like any other tool call through `beacon mcp`, and
Beacon reports no capability gap when a server omits either name.

`story.get` describes Signal's `get_story` tool and `GET /api/story` route: an item's threads by prescribed rules,
each with its state, and one merged timeline (Signal plan 13.08). It is read-only and not required for pairing.
`beacon mcp` forwards `get_story` as a known read, so a client sees its read-only hint; Beacon reports no capability
gap when a server omits it.

A capability is an availability hint, never authority. Advertising one never relaxes a check,
widens egress, skips a passkey, enables an approval window, or changes what Beacon sends. Missing
support can only make a feature unavailable.

`GET /api/capabilities` is the bootstrap read, not itself a capability name. It carries no body or
selectors. Beacon reads it at the confirmed origin with the pairing bearer before the exchange, and
with the bound approval-app bearer at service startup and hourly (collector bearer only when no
approval-app role is configured). An unexpected 404 on an advertised route is recorded immediately;
it does not bypass the hourly discovery limit. A 404 on discovery itself leaves the list unknown and
preserves the old fallbacks. A failed check (including timeout, network failure, 429, 5xx or a malformed
reply) also leaves the current list unknown: Beacon records the failure separately, keeps previous
observations in history, and uses its existing behavior for an unknown list. The service retries after
one minute, doubling the delay up to 15 minutes until a check succeeds. Only a valid response decides
which capabilities are present or missing.

The reply carries `signal.version`, `signal.commit` (which may be null), `contracts.formats`,
`contracts.beacon.commit` and optional `contracts.beacon.tag`, and `capabilities`. Beacon accepts up to
64 distinct syntactically valid names, ignores unrecognized names, and rejects duplicate names or an
oversized reply. A failed check, incompatible contract format or missing pairing support stops setup
before exchanging the code; it remains usable within its original ten-minute window. Missing
feature support is reported as `signal_capability_missing` with the capability name; a known missing
owner queue, for example, is not polled. An advertised route that fails does not gain a fallback or
permission; an unexpected advertised 404 is also visible as `advertised_failed` in diagnostics.
When a compatible list advertises `collector.events` but not `collector.leases`, Beacon skips the
unadvertised API and uses the keyed event-claim path declared by `collector.events`.
An incompatible format blocks both lease routes and reports `signal_capability_missing: collector.leases`.

`beacon doctor` reads the private, origin-and-person-bound `signal-peer.json` locally. The record holds
up to 20 distinct observations, including the most recent check time, reported builds and formats,
and recognized names. It includes no credentials, request bodies or raw error text.

The fixed assistant status read belongs to `system.status`, and the separate collector snapshot write
belongs to `collector.status_snapshot`. The local `get_system_status` mismatch flag uses the same format
compatibility rule as discovery: at least one advertised format must be between 1 and Beacon's current
contract format, inclusive.

## Canonical JSON

For claims, hash the canonical UTF-8 bytes without a trailing newline. Hash fields use `sha256:`
then 64 lowercase hexadecimal digits unless noted otherwise. This is the subset implemented by
[`Canonical` and `ParseObject`](../internal/approval/json.go), not the encoding of every HTTP body:

- Sort each object's keys lexicographically by **UTF-16 code units**, including nested objects.
  A key that is a prefix sorts first. Array order is preserved. Insert no whitespace around punctuation.
- No Unicode normalization. Keep ordinary Unicode, bidi and zero-width characters, `<>&`, U+2028
  and U+2029 verbatim in UTF-8. Decode a valid escaped surrogate pair to its scalar value.
  Escape `"` and `\`; use `\b`, `\f`, `\n`, `\r`, `\t`, and lowercase `\u00xx` for the other
  U+0000–U+001F controls. Do not escape `/`.
- The only numbers are decimal integers between −9,007,199,254,740,991 and +9,007,199,254,740,991
  inclusive. A fraction or exponent is refused even if it denotes an integer. `-0` encodes as `0`.
  Booleans and `null` are lowercase. Empty string, empty array, empty object, `null` and a missing
  field are distinct; any omission or substitution is specific to the binding below.
- The strict decoder refuses invalid UTF-8, lone surrogates, duplicate decoded keys, bad JSON syntax,
  extra tokens after the value, and values at depth 64 (root at depth zero); `ParseObject` also
  requires an object at the root. The encoder enforces the same number, UTF-8 and depth limits on
  its input values. Not all reply projections use the strict decoder.

## What Beacon binds

| Digest | Canonical input and Beacon checks |
| --- | --- |
| `params_hash`, `approved_params_hash` | `{type, params, salt}`. Freeze uses the approved parameters (including the selected agent model, and optional `worktree` or `continue`). Local read-back state and display labels are not in the statement. |
| `approved_hash` | `{id, type, params, origin, account, destination, salt}`. `origin` is null for an agent run. Local runner setup, provider evidence mode and draft reasons are not hash inputs. |
| Window `statement_hash` | `{v:1, kind:"window", person, journal, scope:"all", not_after, approved, salt}`. `approved` is an ordered, possibly empty array of `{proposal, approved_hash}`. The end time is in UTC with milliseconds; Beacon grants at most three hours. An opening sheet is not a blanket assertion over later Signal messages. |
| Review loop `params_hash` | `{type:"agent.review_loop", params, salt}` over the normalized statement parameters the proposer sent (intake writes every default, as it normalizes a merge deadline). The limits texts are not parameters. |
| Review loop `approved_params_hash`, `approved_hash` | `approved_params_hash` is `{type, params, salt}` over the approved parameters, which differ from the proposal only by a model edit (`builder.model`, `reviewer.model`). `approved_hash` is `{id, type, params, limits, origin, account, destination, salt}`: `limits` is `{builder, review}`, the released limits texts bound at freeze; `origin` is the GitHub API origin; `account` is the write-token login; `destination` is `{repository_node, pr_node, base, branch, checkout_id, read_account, write_account}`, with `pr_node` null only for the compatibility-only `create` form (Beacon refuses it) and both tokens' `/user` IDs. Directory identities (device and inode) stay local and are never hashed or sent. See [review loop records](#review-loop-records). |
| `answer_hash` | `{question, answers}`. Each answer binds its prompt `header`, `selected` labels in order, and nonempty `custom` after JavaScript-style trimming. Even custom-only answers bind `selected:[]`. The wire answers omit `header`. Beacon freezes only answerable unsealed questions from the dedicated inbox, validates label membership and uniqueness and counts custom text against a 4,000 UTF-16-unit cap. |
| Draft `proposal_sha256` | `{subject, proposal, change, diff}`. `diff` must have exactly `before` and `after`. The canonical `change.item` must equal `diff.after`; a withdrawal has a before item and null after and can omit `change.item`. Beacon checks ID, scope, proposer, pending disposition and change fields before review. Optional envelope `provenance` is display-only and excluded. |
| `batch_sha256` | Array of `{proposal, proposal_sha256}` sorted by proposal ID, one to 50 distinct drafts in one scope, with no duplicate changed item. Outside-derived drafts require acknowledgement per draft; `sources_read` goes in the assertion, not the batch hash. |
| `decision_sha256` | `{v:1, kind, subject, …fields}`. For `playbook.decline`, the fields are `proposals` (1–50 distinct `{proposal, proposal_sha256}` sorted by proposal ID, one scope) and `reason` (trimmed, at most 500 Unicode scalars, or `null` when empty). For `playbook.withdraw`, the fields are `proposal` and `proposal_sha256`. The stored draft digest includes the draft's base version. See [decision vectors](../contracts/decision-hashes.json). |
| `manifest_sha256` (restore review) | Array of `{id, version, sha256}` in strictly ascending item ID order. Release zero has no event and an empty array. Names, scope, release number, and release event are not fields of the hashed array; Beacon checks the requested release and the manifest separately. |
| Instruction version `sha256` | `{subject, id, version, text, where, name}` for a named item, or use `category:"rule"` instead of `name`. Beacon checks the versions needed for the diff against their manifest references. For a restored routine it also checks exact equality with the release-pinned `document` after dropping the routine reply's `scope`. |
| `restore_sha256` | `{subject, op:"restore", target, base}`. Target is a release event ID or null for release zero; base is the current release event ID. Beacon reviews the differences and rechecks the base before issuing the challenge; acknowledgement covers reinstated outside-derived items. |
| FYI `restore_sha256` | The same restore statement, rebuilding it from the FYI's scope and restore metadata. `base` must equal the receipt ID; target must be null on release 1, otherwise a distinct valid event ID. Check the expected restore subject and type as well as the hash. |
| `owners_sha256` | `{subject, type, base, owners}`. `type` is `org.owners.set` or `role.owners.set`; base is the current owner-list event ID. `owners` is the resulting sorted list of actor IDs. Display names and handles are not hashed. Beacon won't remove the last owner, exceed 50 owners, or confirm a resulting inactive or unresolved owner. |

The playbook scopes used for these claims are `org` → `signal:organization` and `role:engineering`
→ `signal:role:engineering`. A question, playbook confirmation or decision spends a fresh, one-use,
session-bound challenge; Beacon's local lifetime is two minutes. Beacon syncs a local attempt marker
before a single send; the marker has no delivery sequence and is never replayed. The wire contains
`via:"approval_app"` and an assertion claim, not a WebAuthn signature. Assertion fields include
`credential_sha256` (SHA-256 of the **raw** credential ID bytes, lowercase hex without a prefix) and
`at` (verification time in UTC, formatted `YYYY-MM-DDTHH:MM:SS.mmmZ`, truncated to milliseconds).
It also contains the appropriate claim digest and, for a batch or restore, `sources_read`. Signal
decides whether the claim is fresh when it arrives. The vector field `challenge_lifetime_seconds`
describes only Beacon's local challenge, not an acceptance window at the receiving end. Beacon does
not check Signal's clock or infer that a claim succeeded from the fact that a request was sent.
Beacon reads answerable prompts and options from exact, case-sensitive JSON keys. If a required
`header`, `question`, or option `label` is missing or is not a string, Beacon may show a looser
display-only preview. It retains usable prompts and options even when siblings cannot be displayed.
Alternate-case keys can supply text for that preview, but never for a frozen answer.
For the optional `multiple`, `options`, and `description` fields, `null` has the same meaning as omission.

## Calls and replies

### Deferred GitHub merge records

Contract format **2** introduced the optional `records.merge_when_ready` capability. The `/api/app-records`
route, version-one envelope and immediate merge records do not change. Enable `github.merge.when_ready`
in `signal_record_actions` only after the receiving server accepts these records. The decision is fixed at intake.
When discovery returns a known list, deferred records require an advertised format between 2 and Beacon's
current format, inclusive, and both `app_records` and `records.merge_when_ready`. Format 1 remains compatible
with existing operations and record types, but not deferred merge records.

- `app.action.proposed` and `.approved` seal `when_ready: true` and the deadline normalized at intake in `params`.
  Both hashes bind them in the existing statements. The deadline is written as `YYYY-MM-DDTHH:MM:SS.mmmZ`,
  both in `sealed.metadata.params.deadline` and in `metadata.deadline` on individual and window approvals.
  It equals `metadata.expires_at` on the proposal. That approval means **waiting**, not that a write was attempted.
- From waiting, `.waiting` updates gate evidence, `.blocked` stops on a fixed reason, `.expired` stops at the
  deadline, `.declined` cancels, and `.needs_reapproval` lapses the grant without dispatch. The latter allows
  a new `.approved` record on the same proposal before its original deadline. It may repeat the hash but has a
  different sequence key. A `.needs_reapproval` record is not an attempted write.
- `.started` means the one-shot write barrier was crossed. The existing `.executed`, `.failed` and
  `.outcome_unknown` rules apply thereafter. A deferred `.started` may follow the end of the window named in
  `.approved`; window eligibility was checked at approval, not later at dispatch. A delivered `.started`
  requires a readable Bugbot check with `success`, including from the pinned commit's status rollup. Beacon will
  not start a merge with opted-in delivery on a review fallback. A `neutral` conclusion cannot start any merge.
- `gate_reasons`, when present, contains six fixed codes in order: head, CI, reviews, Bugbot check, Bugbot
  threads, merge state. Waiting updates and start include it; stops and results include it when evidence is
  available. Unreadable, review-only, and historical neutral or delegated Bugbot evidence use `not_evaluated`
  in the wire slot to preserve the existing vocabulary. No provider text or credential is sent. A wait whose
  Bugbot result is read with the write token uses the existing Bugbot codes; its local stop
  `bugbot_not_successful` is sent as `.blocked` with reason `gates_blocked` and the
  `bugbot_check_not_successful` gate. The local evidence mode appears only in the executed or failed record's
  sealed evidence note. The contract fixtures do not change.
  See the [schema](../contracts/records.schema.json) and
  [wire vectors](../contracts/merge-when-ready-records.json).

### Run refusals and queued runs

A run that Beacon closes before approval, because review or approve-all found a refusal that approving cannot
lift, uses the existing `app.action.declined` shape on its `agent-run:` subject. `metadata.reason` is the fixed
refusal code (`continue_unknown`, `continue_other_target` or `continue_no_session`) instead of `person_declined`,
and there is no sealed part. An approved run queued until its checkout is free adds no queue record. Its
`.started` must be recorded within ten minutes of `.approved` and before the proposal's `expires_at`. If
either deadline passes first, Beacon delivers `.expired` instead, with `start_window_passed` or
`proposal_expired`. A later start needs a fresh proposal and approval. A covered run waiting for its checkout
under approve-all does not commit approval until it is ready to start. No record shape or capability changes.

### Review loop records

Contract format **3** adds the optional `records.review_loop` capability for the phase 17 review loop
(`agent.review_loop`). The `/api/app-records` route and version-one envelope do not change, and there is no new
Signal route. Unlike existing record types, these records have no unknown-list fallback: each one, the loop's
and every child's, is sent only while a known discovery list advertises a format between 3 and Beacon's current
format, inclusive, and both `app_records` and `records.review_loop`. Otherwise it waits unsent, including when
the capability is withdrawn mid-loop. Formats 1 and 2 remain compatible with existing operations and record
types. Delivery is default-deny: only the loop's explicit opt-in, fixed at its intake, delivers the loop and its
children, which copy the loop's choice whatever their own action types would choose. The opt-in is `agent.review_loop` in
[`signal_record_actions`](configuration.md#approval-record-capabilities); without it every loop record stays local.
The service accepts `agent.review_loop` when it runs the loop engine ([review loops](go-approvals.md#review-loops)).

Because Signal does not accept review loop records yet, Beacon reports no capability gap when a server omits
`records.review_loop`, as it does for `attention.get` and `attention.owed`. That changes nothing about delivery:
loop records still require the capability as above. The change that follows Signal accepting loop records removes
this exception, so a server without `records.review_loop` is then a capability gap and loop records stay local.

- **The statement.** `app.action.proposed` seals the normalized parameters: `repo`, `base`, `branch`, exactly one
  of `pr` or `create` (`title`, `body`; compatibility-only: Beacon refuses a loop with `create` with `pr_required`
  and never sends one), `checkout`, `builder` (`worktree`, `create_at` or null, `model`,
  `prompt`), `reviewer` (`worktree`, `create_at` or null, `model`), `templates` (`review`, `fix`, `gate_fix`,
  `update`), `caps` (`review_rounds`, `gate_rounds`, `runs`), `fix_nits`, `bugbot_wait_minutes`, `merge`
  (`mode`, and `method` or null when `off`) and `deadline`. Its proposer is never a verified run.
  `app.action.approved` adds `deadline` and `edited` (a subset of `builder.model` and `reviewer.model`) and seals
  the approved `params`, `limits`, `origin`, `account`, `destination` and, after an edit, `original_models`
  (`builder`, `reviewer`), naming exactly the roles in `edited`. `pr_node` is a node ID with `pr` (null only with the compatibility-only `create`). The [hashes](#what-beacon-binds) bind all of them. Only the first freeze accepts model edits; a loop
  that needs reapproval reuses its persisted statement exactly, so its hashes do not change.
- **Independence.** The two models are not independent, and the statement is refused with
  `review_not_independent`, when any lowercased path segment other than the final model name of one equals
  any such segment of the other: `Anthropic/x` and `anthropic/x`, or `openrouter/anthropic/x` and
  `anthropic/y`. A reasoning-effort suffix does not separate them. This comparison normalizes nothing
  else: model IDs are hashed and recorded exactly (DEC-50).
- **The loop's lifecycle** is on `review-loop:{handle}:{proposal ID without apr_}`: `.proposed`, `.approved`,
  `.declined`, `.withdrawn` and `.expired` before it runs, and `.needs_reapproval` with reason `restart`.
  A running loop records no `.started`, `.executed` or `.failed`.
- **`app.loop.step`** carries plain `phase` (`prepare`, `build`, `open_pr`, `review`, `fix`, `gates`, `merge`,
  `merge_wait`; `open_pr` is compatibility-only and Beacon never records it), `round`, the pinned `head`, the last `verdict` (`approve`, `approve_with_nits`,
  `request_changes`) with the `verdict_head` it named, `gate_reasons` when read, `children` (the proposal IDs
  this step started or waits on) and `needs_person`. It carries no report text, prompt or path.
- **`app.loop.ended`** carries `outcome`: `merged` (with `head` and the merge `native` ID), `approved` (with
  `head`), `stopped` (with a stop `reason`), `expired` (reason `deadline`) or `declined` (reason `declined`,
  for Cancel loop). The stop reasons are `cap_review_rounds`, `cap_gate_rounds`, `cap_runs`, `run_failed`
  (Beacon's code in a separate `error`), `model_unavailable`, `worktree_failed`, `reviewer_worktree_dirty`,
  `partial_clone_unsupported`, `verdict_unreadable`, `verdict_head_mismatch`, `build_pushed_nothing`,
  `fix_pushed_nothing`, `history_rewritten`, `head_moved_externally`, `pr_closed`, `pr_merged_elsewhere`,
  `pr_draft`, `pr_not_created` (only for a statement recorded with `create`, which Beacon now refuses),
  `base_changed`, `identity_changed`, `changes_requested`, `bugbot_disputed`,
  `bugbot_not_run`, `bugbot_resolution_unavailable`, `checks_stalled`, `merge_expired` and `merge_blocked`.
  Intake and freeze refusals (for example `limits_unavailable` or `template_placeholder`) are local replies,
  never record fields.
- **Children** keep their own subjects and record types, with their own loop variants. Every child record names
  the loop's proposal ID: a proposal in `proposer.loop` (Beacon proposes it, with no session and `verified:
  false`), an approval in `loop` with `via: "loop"` and no edit, and every later record (start, result, runner
  update, deferred merge update) in `loop`. A child run always names its worktree and never
  continues a session; a child merge is always a when-ready merge with a deadline, so every record of it,
  including an outcome with no gate reasons, also needs `records.merge_when_ready`. The schema's PR creation child
  forms (never a draft, confirmed only by the reply) are compatibility-only: a loop makes no PR creation child.
- **`github.review_thread.resolve`** sends only results, on `github:pr:{lowercase repo}#{n}` with `loop`:
  `.executed` (`native` `github:review_thread:{thread node ID}`), `.failed` (`error`) and `.outcome_unknown`
  (`reason`). It writes and sends no thread text.
- **`docs_only`** is a Bugbot check code, defined now for the waiver's later slice. It is in the schema's
  `loopGateReasons`, used only by `app.loop.step` and loop child merges; ordinary merges keep `mergeGateReasons`
  without it. Local Bugbot evidence codes are sent as `not_evaluated` in steps, as in merge records.

See the [schema](../contracts/records.schema.json), the [statement hash vectors](../contracts/review-loop-hashes.json)
and the [wire vectors](../contracts/review-loop-records.json).

### Setup and identity

- `POST /api/beacon/pair` exchanges the one-use bearer for the requested roles: approval app,
  assistant and collector, omitting collector when keeping an existing one. Beacon validates a `200`
  reply's strict shape, separate actor and key IDs, scopes and relay list. It verifies the issued keys
  and confirms the intended person before committing local bindings. Invalid `200` is not a refusal.
  `401` asks for a new code; `409` handles known pairing refusals; other 4xx except `408` are refusals.
  A timeout, lost response or other unexpected result is unknown. Beacon does not replay the exchange.
- `GET /api/me` checks a collector candidate or verifies the claimed role against the key actually
  sent. `GET /api/actors/{id}` verifies actor capabilities and active person details. Role verification
  rejects wrong pins, inactive actors, extra scopes or extra capabilities as applicable. It stops on
  unreadable replies or non-`200`; a key check distinguishes refusal (`401`) from unavailability.
- `GET /api/api-keys?limit=100` checks the collector's specific active relay grant. Beacon requires
  exact attached identities, not wildcard grants, for verified pairing; a mismatch or missing key
  row stops verification. Beacon does not follow pagination here.

### Collector

- `POST /api/events` sends [rule-projected events](events.md#the-request-body), title maintenance,
  fallback lease events, coverage state and [Beacon build status](events.md#system-status). `201` needs an event ID; `200` also needs `replayed:true`.
  Success is recorded without resending. `401` stops sending. `429`, 5xx and transport failures get
  bounded retries of the stored bytes; failure to get a final reply leaves them pending. A `409` is
  final except `conflict` with `error.details.field` equal to `/by/identity`, which retries the same
  bytes. `idempotency_conflict` is terminal for the key. Other replies, including unusable success
  receipts, are treated as refusals. Operator reconsideration of eligible refusals still enforces
  the [outbox rules](events.md#the-outbox).
- `POST /api/leases` sends name, run and TTL for the send lease and source heartbeats. `200` must
  confirm a held lease with a parseable expiry; `409` means not held. `404` on the send lease selects
  the fallback claim event. `401` refuses the key; `429`, 5xx and transport failures get bounded
  retries. No other response grants a lease.
- `GET /api/restrictions` requires a complete `200` list and no outstanding cursor. `401` is refusal,
  `403` lacks read access, other unusable replies are unavailable. A reported restriction is not
  consent; local confirmation and the rules still govern personal sends.
- `GET /api/events/{id}` and `GET /api/threads/{id}` check opening details and the current title and
  merge status before an eligible retitle. `401` refuses the key, `404` is missing or not visible,
  and an unreadable or other unsuccessful reply cannot prove Beacon can retitle.

### Ordered records and question review

- `POST /api/app-records` sends the exact persisted versioned action, runner and window records
  in journal order. A valid event ID and status-matching `replayed` (`false` with `201`, `true`
  with `200`) are required for durable advancement. An uncertain reply keeps the head for exact
  replay. `409` stops the head. `429` retries with a bounded delay. `401`, `403` except on `/subject`,
  and `400` on `/occurred_at` keep the head eligible to retry. Other 4xx stop delivery on that head;
  only fixed reason codes or field names are surfaced. See [record delivery](go-approvals.md#journal-and-record-delivery).
- `GET /api/questions` supplies the open inbox. Only `404` falls back to `GET /api/queue` with
  `limit=1&text=false`. For legacy unsealed rows with validated thread IDs, `GET /api/threads/{id}`
  with `text=false` fills in titles when the returned ID matches. Fallback rows are never answerable;
  sealed rows omit question text; failed inbox polls discard the previous snapshot.
- `POST /api/questions/{id}` reports answered on `201`, closed on `409`, unconfirmed on `429`,
  5xx or transport failure, and refused otherwise. Beacon ignores the response body and does not retry.

### Playbook review

- `GET /api/queue` with `limit=1&text=false&person={id}` returns the owner inbox. Beacon requires
  the pinned person, validates all drafts and FYIs before clipping, and drops a failed snapshot.
  When `playbook.dispositions` is advertised, the same queue read must include `playbook_drafts[]`
  (at most 50, oldest first), with the open draft summary, author ID and `proposal_sha256`.
  Beacon does not use this list without an explicit advertisement and does not fall back to other reads.
- `GET /api/playbook` takes `scope` and optionally `proposal` for a draft or `release` for a pinned
  manifest; the scoped engineering read also supplies owners. Beacon checks hashes and shape for
  review as described above. Unavailable or partial draft reads cannot be confirmed. After verifying
  a batch assertion, Beacon re-reads its frozen drafts in separate confirmation slots. A changed draft
  or a failed recheck stops the claim before sending.
- `GET /api/log` is used only for organization owners: it filters by owner-list event type and
  subject, `text=false`, `limit=100`, starting at `log_0`. Beacon bounds pagination and abandons an
  incomplete list. `GET /api/actors/{id}` resolves only the relevant owner IDs. Unknown or inactive
  owners show by ID and can be removed but cannot remain in a confirmed resulting list.
- `GET /api/instructions/history?id={id}` and `GET /api/routine?name={name}&scope={scope}&release={release}`
  verify the prior and reinstated versions for a restore. An unexpected response blocks preparation;
  Beacon does not fetch sources or evidence links.
- `POST /api/playbook/fyi?id={id}` is an explicit open, not an inbox poll. `200` must match the
  receipt and pass the detail and restore-binding checks; `404` is not found; anything else is
  unavailable. A bad or lost reply does not undo opening at Signal.
- `POST /api/events` sends a one-shot `instruction.set` batch, `playbook.restored` restore, or owner
  change. `201` confirms publication without consuming the reply body. `409` is a conflict; `429`,
  5xx or transport loss are unconfirmed. Other statuses refuse the batch; for restore and owner
  changes a non-`201` status below `400` is also unconfirmed. Restore and owner changes surface only
  [allowlisted refusal codes](../contracts/signal-calls.json). No browser claim enters the collector
  outbox or ordered journal delivery.
- `POST /api/events` also sends a one-shot `instruction.declined` or `instruction.withdrawn` decision when
  `playbook.dispositions` is advertised. `subject`, `type`, `key` (`beacon:review:{nonce}`) and `metadata`
  are the only top-level fields. Metadata contains the decision binding fields other than `v`, `kind` and
  `subject`, plus `via:"approval_app"` and `assertion:{credential_sha256,at,decision_sha256}`.
  The local WebAuthn challenge is the SHA-256 of canonical `{v:1,kind,origin,instance,session,nonce,decision_sha256}`,
  with local kind `playbook_decline` or `playbook_withdraw`. The app sends no signature or source-acknowledgement flag.
  `201` confirms the decision, `409` requires re-review, and `429`, `5xx` or a transport error are unconfirmed.
  Other statuses refuse the decision. Beacon shows only fixed messages for
  [allowlisted refusal codes](../contracts/signal-calls.json), and never retries the claim.

### Assistant

- `POST /mcp` forwards the client's JSON-RPC (including batches, after applying Beacon's local
  tool handling) to the bound origin as the verified assistant. Replies can be JSON or event-stream.
  Beacon bounds and checks replies, redacts bearer echoes, adds its own discovery annotations and
  answers missing request IDs locally. A notification needs no answer; `202` for a request supplies
  none. A transport `401` latches refusal and evicts the pairing's offline cache. Other HTTP or RPC
  errors are relayed or mapped to local errors; local discovery can still be available on failure.
- `start_session` calls `get_playbook {}`. In personal scope it also sends `get_instructions {}`,
  `get_queue {status:"open",limit:10,text:false}`, `get_project {status:"active",limit:10,text:false}`
  and, with a usable handle from the instructions reply,
  `search {q:"is:open to:@HANDLE",viewer:"@HANDLE",group:"event",limit:10,text:false}`.
  It does not call `get_runners`: `now.runs` comes from the local journal. It clips and labels partial
  sections. Supervised or unknown scope withholds the personal digest.
  `get_routine` first reads the playbook and pins the returned organization release and any visible
  role release for its lookup; tool `404` means no such routine. Session reads validate the release
  shapes, scope, hash format and budgets, **not** the asserted hash against release text. Unreachable
  reads can use pairing-bound stale content; malformed replies and authorization refusals cannot.
- Local `get_system_status {}` uses the same verified assistant connection for one fixed server MCP
  `get_system_status {}` read, with no person selector, and reports its bounded projection under `signal_view`.
  An unusable reply does not replace local facts or make them unavailable. `start_session` uses observed
  server build metadata, if any, without making this extra call.
- `beacon_pr_status {repo, number}` is local MCP, not a Signal tool call. Only the same-user socket carries the
  request and the gate projection. The review service uses `GET /user`, `GET /repos/{owner}/{repo}/pulls/{number}/reviews`,
  `GET /repos/{owner}/{repo}/commits/{sha}/check-runs?filter=all`, `GET /repos/{owner}/{repo}/commits/{sha}/status`,
  and fixed read queries in `POST /graphql` at the configured GitHub API origin. Pagination uses local REST
  page numbers or a bounded GraphQL cursor variable, never a response URL. A confirmed merge or close can
  retire a matching pending merge locally, without a Signal record. No Signal call or approval is involved.

### Session byte budgets are not canonical claim JSON

The session joins released cores and then rules with two LF bytes. Its core prefix fits both 4,000
raw UTF-8 bytes and 4,300 bytes of Go JSON string encoding; a routine fits both 8,000 raw bytes and
7,488 encoded string bytes. Encoding size includes the quotes and Go's HTML and line-separator
escapes. Prefixes never split a UTF-8 character. `served_sha256` describes Beacon's bounded output,
not release authority: for a routine it hashes the raw served text; for the session it hashes Go
JSON of `{core,routines}` as served (sorted index, clipped, no provenance or truncation flags).
See [session playbook](go-approvals.md#session-playbook).
