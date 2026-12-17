# Phase 18 — Command permits for the OpenCode gate

Status: built. Slice 1: the plugin, command rules and `command-check`. Slice 2: `command.permit` approved with a
presence assertion. Slice 3: the window click, "Allow commands like this" and the rules in Settings. Live use
unverified: the plugin has not yet been added to the person's OpenCode configuration. DEC-112. Depends on
the approval service, approve-all windows (DEC-47, DEC-51), the question-answer passkey ceremony (DEC-69) and
`beacon act wait --until ended` (DEC-110). The durable description is [the OpenCode gate](../docs/opencode-gate.md).

## Slices

| Slice | Scope | Status |
| --- | --- | --- |
| 1 | The plugin in this repository with its corpus as a CI gate (scope 6), command rules with seeds (scope 4, without review-made rules), `command-check` (scope 5). A caught command without a rule is refused, because Beacon does not yet take `command.permit`. | built |
| 2 | `command.permit` intake, review display and passkey approval without PRF, individually and in batches (scope 1 to 3, without the window click). | built |
| 3 | The window click, "Allow commands like this" saving a rule with a passkey, and **Settings** listing and removing rules (scope 3 and 4). | built |

## Goal

An agent running with the person's own logins asks before it runs a command on the catch list (`gh`, `aws`,
`acli`, `gog`, `beacon`, `kubectl`, `terraform`, `psql`, `git push` and so on). The person answers in **Needs you**,
reading the command broken into its options, and can choose **Allow once**, **Allow commands like this** or
**Decline**. The command does not run until they answer.

## Why

Agents act through the shell, and OpenCode's permission globs miss absolute paths, `env`, `sh -c` and `eval`
(platform experiment E5). Prompts are not enforcement. A spike of an OpenCode server plugin (experiment E11, in
the playbook repository) showed that the permission `evaluate` hook can parse each command, hold the tool call for
minutes, in parallel calls and in subagents, and deny with a note the agent sees. It answered through files. This
phase makes Beacon the place the person answers, with Beacon's passkeys, windows, journal and notices, so there is
one place for every approval and one set of rules.

## How it fits

The plugin is the enforcement point. It runs inside OpenCode, in the person's own process, and lets a held tool
call run only when Beacon says the person allowed it. Beacon performs nothing outside itself for a permit: it
records the request, shows it, takes the person's answer and keeps the rules.

```
agent tool call ──► gate plugin (parse) ──► beacon act command-check ──► rule matches: allow, logged locally
                                       │
                                       └─► no rule: beacon act propose command.permit ──► Needs you
                                                    beacon act wait (loop) ◄── Allow once / Allow like this / Decline
```

## Scope

1. **A `command.permit` action type.** A local action, like `agent.run` and `beacon.rules`. Parameters, all
   hashed and validated at intake:
   - `program`: the program's base name;
   - `subcommand`: up to three lowercase words;
   - `arguments`: positional arguments;
   - `options`: an ordered list of `{name, value}`, with `value` null for a flag;
   - `embedded`: present when an interpreter runs code that names a caught program (`python3 -c`, `node -e`,
     `osascript`), with the code as `arguments`;
   - `as_written`: the full tool input, at most 32,000 characters;
   - `cwd`. The OpenCode session ID travels as `agent.session` and the requester's label as `agent.name`, as for
     any proposal.

   Its handler has no provider and no credentials. Executed means permitted, not that the command ran or
   succeeded. The type is omitted from MCP discovery: agents do not propose permits, the plugin does.

2. **Review shows the command parsed.** The **Needs you** row and detail page show the program and subcommand as
   a heading, then one line per argument and option (`--squash` shows as on), then the command as written, the
   folder, the session and how long it has waited. Text is escaped, and invisible formatting is made visible, as
   for other proposer content. An `embedded` request shows "runs code that names `gh`" and the code. Desktop
   notices use the existing counts and fixed type name only.

3. **Approval strength.**

   | Window | Allow once | Allow commands like this | Decline |
   | --- | --- | --- | --- |
   | None open | A fresh, user-verified, one-use passkey assertion bound to the frozen permit hash. No PRF and no write vault, as for question answers (DEC-69). Up to ten permits can share one assertion. | The same assertion, which also binds the rule shown | Session click, with an optional note (existing) |
   | Open | A click from a passkey session whose latest verified assertion was at or after the window opened, the bar **Try again** already uses. A `beacon open` session cannot allow. | The passkey assertion above. A rule outlives the window, so a click never saves one. | Session click (existing) |

   Permits never start by standing dispatch. A window lowers the bar from a passkey to a click; it does not
   remove the click. Clicks under a window are individual decisions and do not count toward the window's start
   limits. Incoming marks them **allowed under approve-all**.

4. **Rules.** "Allow commands like this" saves a rule in a private `command-rules.json` (`0600`) in the service
   state. Only the review service writes it, after an approved decision. No socket, MCP or Signal path adds or
   changes a rule. A rule has an ID, the program, the subcommand, and an option map in which each value is either
   pinned or `null` (any value). It also records when it was added and the proposal it came from. The review form
   starts from the request:
   - scope options (`--repo`, `-R`, `--region`, `--profile`, `--cluster`, `--namespace`, `-n`, `--context`,
     `--host`, `--site`) are pinned;
   - other values are `*`;
   - the person can change either before approving.

   A command matches when the program and subcommand are equal and every option it uses is in the rule with an
   allowed value. Positional arguments are not matched. An `embedded` request never matches and offers no rule.
   **Settings** lists rules with their use counts, counted from the match record. **Remove** narrows authority, so
   it needs only a session.

   **Seeded read-only rules.** When the service creates `command-rules.json`, it writes a fixed seed set marked
   `from: "seed"`, so reads do not ask from day one. A seed rule may end a subcommand word with `*` and may allow
   any options (`options: "*"`); rules saved from a review do neither. The seeds:
   - `gh pr view`, `gh pr list`, `gh pr diff`, `gh pr checks`, `gh pr status`;
   - `gh run view`, `gh run list`, `gh issue view`, `gh issue list`, `gh repo view`, `gh auth status`;
   - `aws <service> describe-*`, `aws <service> list-*`;
   - `acli jira workitem view`, `acli jira workitem search`;
   - `beacon act get`, `beacon act wait`, `beacon act types` (read-only status, DEC-110);
   - `gh --version` and `aws --version`, with no other options.

   Secret reads (`aws ssm get-parameter`, `aws secretsmanager get-secret-value`), `gh api` and `beacon act propose`
   (which can start an action under an approve-all window) are not seeded.
   Removing a seed rule makes those commands ask. Beacon never re-adds a removed seed rule.

5. **A `command-check` socket operation.** It takes the parsed command and answers `{rule: <id>}` or
   `{rule: null}`, for any admitted peer. On a match it appends the time, rule ID and command to a private
   `command-matches.jsonl`, which rotates at 10 MB. That file is a local record like the journal, not a log line
   (property 8). Rule matches are not journal proposals and are not sent to Signal in this phase. Matching is one
   Go function; the plugin no longer matches rules itself.

6. **The plugin ships in this repository** (`integrations/opencode-gate/`), in plain JavaScript, with its catch
   list, its parser and the E11 corpus as a CI gate (`node --test`, Node.js 20 or newer). It loads from OpenCode
   configuration (`"plugins": [...]`), both in sessions the driver starts and in interactive sessions. It calls the
   installed `beacon` CLI directly, not through a tool, so it does not hold itself. For each held shell call:
   - `command-check`; if no rule matches or the check fails, `propose`, then `beacon act wait --until ended` in
     24-hour waits, retrying every ten seconds while Beacon is unavailable;
   - `executed` allows the call. `declined` denies it with the person's note. `withdrawn` or a refusal denies it
     with Beacon's fixed reason;
   - an `expired` proposal (24 hours, `approval.Lifetime`), or one `failed` by a service restart before it was
     recorded, is proposed again, so an unanswered request waits
     indefinitely;
   - Beacon unavailable, the type disabled or the pending limit reached: deny with a message saying so. It fails
     closed;
   - when OpenCode exits, it withdraws its pending proposals. After a crash they stay until they expire.
     Allowing one then is harmless, because nothing is waiting on it.

   The plugin denies any tool call that touches its own files, Beacon's private state directory or the proposal
   socket.

7. **Docs.** [The OpenCode gate](../docs/opencode-gate.md). [Trust model](../docs/trust-model.md): command rules
   and, in slice 2, command permits under what Beacon authorizes locally, the match record under property 8, and a
   known limit. [Go approvals](../docs/go-approvals.md): the type, review, window click and the socket operation.
   [Commands](../docs/commands.md): `beacon act command-check`. [Configuration](../docs/configuration.md): the two
   private files.

## Trust model

- **What a permit authorizes.** Only that the plugin may let one tool call run in the person's own OpenCode
  process. Beacon releases no credential and calls no provider. The command runs with whatever the person's
  logins already allow.
- **What it is not.** A guard against an agent's tool calls, not a boundary. Same-user code could talk to the
  provider directly. A program that, once running, causes a side effect on its own is not seen. Both are known
  limits; the target is the agent's own attempts (E11: at least 99%).
- **Self-approval.** No socket, MCP or CLI operation approves. `beacon` is on the catch list, so `beacon open`
  from an agent is held. A `beacon open` session cannot allow under a window, because allowing needs a passkey
  session from this window. The plugin refuses tool calls that touch Beacon's state or socket.
- **Lasting authority.** A rule outlives any window. Only the person's approved decision creates one, and
  removing one is always possible.
- **Signal.** Nothing new reaches Signal in this phase. `command.permit` stays out of `signal_record_actions`
  until Signal supports the type; when opted in, its parameters are sealed. `as_written` can contain secrets
  such as tokens in options, so it is never sent plain.

## Out of scope

- Run records of every tool call sent to Signal (`tool.execute.after`). That is a later phase.
- MCP and web tools in the catch list. The hook supports them, but shell calls are the first slice.
- `beacon connect opencode --gate` to register the plugin. In this phase it is a configuration line.
- Detecting that the requesting session has gone away while its request waits.

## Tests

- Rule matching: a table of commands against rules, covering reordered options, pinned and `*` values, an
  extra option, a different subcommand, flags, `--opt=value` against `--opt value`, and `embedded`.
- Intake: field limits, an invalid program name, oversized `as_written`, a refused MCP proposal of the type.
- Review:
  - an assertion without PRF approves a permit and opens no vault;
  - a batch of permits shares one assertion;
  - a stale or reused assertion approves nothing.
- Window:
  - a click allows from a passkey session at or after the window opened;
  - a click from an earlier passkey session is refused;
  - a click from a `beacon open` session is refused;
  - a permit never starts by standing dispatch;
  - window start limits are unchanged.
- Rules:
  - the file is written only by an approved decision, with the rule shown at review;
  - no socket operation writes it;
  - **Remove** works from a session.
- `command-check`: a match logs and answers, a miss answers null, and an attributed run's peer gets the same answer.
- Plugin, against a fake `beacon` CLI in CI:
  - the E11 corpus;
  - allow, decline with a note, re-propose on expiry, and fail closed when Beacon is unavailable;
  - withdraw on exit;
  - protected paths.

## Exit gate

In a fixture environment (never the live service or the person's Keychain), the E11 end-to-end cases pass
through Beacon instead of files:
- hold, then allow once;
- decline with a note;
- allow like this, then reordered options run without asking;
- a different `--repo` is held;
- five bypass forms held at once;
- two parallel calls held for over three minutes;
- a subagent's call;
- a service restart while a request waits, with the request still answerable afterwards.

## Decisions (Winton, 15 Dec 2026)

1. Allow once is a click while a window is open and a passkey otherwise. Saving a rule always needs a passkey.
2. Unanswered requests wait indefinitely. Interactive sessions ask through Beacon too.
3. The plugin lives in this repository.
4. Rule matches stay local in this phase.
5. Read-only commands are seeded as rules; everything else on the catch list asks.
