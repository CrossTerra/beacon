# The OpenCode gate

The gate is an OpenCode server plugin shipped in [`integrations/opencode-gate/`](../integrations/opencode-gate/)
(DEC-112, [phase 18](../plans/phase-18.md)). Agents run with the person's own logins, so the gate checks each shell
command before it runs and holds the ones on its catch list until a rule or the person allows them. It is enforced
in code, inside OpenCode, rather than by instructions to the agent.

## What it does

Before OpenCode runs a shell tool call, it calls the plugin's permission `evaluate` hook. The plugin:

1. **Parses the command.** It unwraps leading assignments, wrappers (`env`, `sudo`, `command`, `exec`, `nohup`,
   `time`, `nice`, `timeout`, `xargs`, `caffeinate`, `doas`, `watch`, `stdbuf`, `unbuffer`), absolute paths,
   `sh -c` and `bash -c` strings, `eval`, `find -exec`, chains, pipes, subshells, and command and process
   substitution. A here-document's body is data, not commands, unless a shell reads it (`bash <<EOF`), when it is
   parsed as commands, or an interpreter does (`python3 <<EOF`), when it is held as code if it names a caught
   program. A body whose closing line is missing is parsed as commands. For each command it finds the program's base name, up to three subcommand words, its options
   (`--repo X`, `--repo=X`, `-R X`, grouped short flags) and its positional arguments. An option followed by a
   word takes it as its value, unless the catch list names the option in the program's `flags` (as it does for
   `git push -u` and `--force`). Code an interpreter or shell
   runs from an argument or standard input (`python3 -c`, `node -e`, `osascript`, `… | bash`) is held as a whole
   if it names a program on the catch list.
2. **Checks the catch list** in [`catch.json`](../integrations/opencode-gate/catch.json): `gh`, `aws`, `acli`,
   `gog`, `beacon`, `kubectl`, `argocd`, `terragrunt`, `tofu`, `terraform`, `psql` and `git push`. Everything else
   runs as OpenCode's own permissions allow.
3. **Asks Beacon** with [`beacon act command-check`](commands.md#beacon-act) whether one of the person's
   [command rules](#command-rules) allows each caught command. If every caught command matches a rule, the call
   runs as OpenCode's own permissions allow.
4. **Proposes a `command.permit`** for each caught command no rule allows, and waits with `beacon act wait
   --until ended`. Executed runs the call; declined refuses it with the person's note; expired proposes again, so
   an unanswered request waits indefinitely; withdrawn or failed refuses it. Beacon restarting while it waits is
   retried every ten seconds.
5. **Fails closed.** If Beacon refuses or cannot take the request, the call is refused with a message telling
   the agent not to try another way.

The proposal carries the parsed command, the tool input as written (up to 32,000 characters) and the folder,
with the OpenCode session as `agent.session`. See [answering a permit](#answering-a-permit).

The plugin also refuses any tool call, of any kind, whose input names its own directory, Beacon's state
directory, `act.sock`, `command-rules.json` or `command-matches.jsonl`. When OpenCode exits, it withdraws the
proposals it was waiting on.

## Answering a permit

A `command.permit` is a local action (DEC-112). It performs nothing outside Beacon and releases no credential:
executed means the person allowed the gate to run that one command in the session holding it.

- **Needs you**, and **Incoming** once answered, show "Allow a command · gh pr merge" with the arguments, options
  and folder on one line. The
  review shows the program and subcommand, then one line per argument and option (a flag shows as `(on)`), the
  folder, and the command as written, all escaped as untrusted text. An embedded command shows the code it runs.
- **Allow once** takes a fresh, user-verified passkey assertion bound to the frozen permit's hash. It is a
  presence assertion: no PRF and no write vault, as for question answers. Up to ten permits can share one
  assertion, but a permit never shares a batch with another type, which needs the vault.
- **Approve-all allows commands** (DEC-124). While an approve-all window is open, Beacon allows each permit
  proposed after the window opened, from any agent, including runs Beacon started and the work loop, with no
  click. The journal records the approval with the window and `window_auto`, and no credential; on replay it
  accepts it only if that window was open then and the permit was proposed after it opened. Approve-all allows at
  most 30 permits a minute and 600 an hour; the rest wait for you as below, and the window stays open. Permits
  pending before the window opened still wait (the window's opening sheet can include them). Incoming lists these
  permits with the window's dispatches.
- **Allow once with a click** is offered while an approve-all window is open, only in a passkey session whose
  latest assertion was made in that window, at or after it opened (the bar **Try again** uses). A `beacon open`
  session never qualifies. The journal records the approval with the session's passkey credential and the window
  (`click_window`), checks the window is still open, and on replay accepts it only if that window was open then.
  The click covers one permit, for a permit approve-all does not allow by itself (one pending before the window
  opened, or over its permit limits). It does not count toward the window's start limits.
- **Allow commands like this…** on a single permit's review shows the rule it would save: the same program and
  subcommand with these options in any order. Scope options (`--repo`, `-R`, `--region`, `--profile`,
  `--cluster`, `--namespace`, `-n`, `--context`, `--host`, `-h`, `--site`) keep their values; the others may be
  anything. The person can pin or free each option and update the rule before approving. The passkey assertion
  binds both the permit's hash and the rule's statement (`approve_permit_rule`), always as a passkey, never a
  click. Once the approval is recorded, the service saves exactly that rule, from that proposal. Code an
  interpreter runs is never offered a rule.
- **Settings** lists the command rules with how often each matched, from the match record, and **Remove** deletes
  one with a session: removing only narrows what runs without asking.
- **Decline** works as for any proposal, with an optional note. `beacon act get` and `beacon act wait` return the
  note on a declined permit, and the gate passes it to the agent.
- A permit from a run Beacon started belongs to that run, like its other proposals.
- If the service restarts while a permit is starting, it is recorded as failed (`restart_before_dispatch`), and
  the gate proposes it again. An approved permit that had not started expires at restart as other approvals do,
  and the gate proposes it again too.
- Permits are local only: Beacon never sends their records to Signal, and `signal_record_actions` cannot opt them
  in. They are left out of `beacon act types` and `beacon_act_types`, and `beacon_act_propose` refuses the type:
  only the gate proposes permits.

## Install

Beacon writes the gate it was built with, and an OpenCode configuration that loads it, before every `agent.run`
and the [work loop](work-loop.md#the-loops-environment): those sessions need no setup. For other sessions, such as
your own interactive OpenCode, add the plugin's directory to OpenCode's configuration
(`~/.config/opencode/opencode.json`, or a file named in `OPENCODE_CONFIG`):

```json
{ "plugins": ["/absolute/path/to/beacon/integrations/opencode-gate"] }
```

The plugin calls `~/.local/bin/beacon`, or `beacon` on `PATH` if that is missing. `BEACON_BIN` in OpenCode's own
environment overrides both, and `BEACON_STATE_DIR` names a state directory other than the default; Beacon sets
both for the sessions it starts. A shell command the agent runs cannot change them.

## Command rules

The approval service keeps the rules in its private state directory, in `command-rules.json` (`0600`). The first
time a check needs the file, the service creates it with the seed rules. Beacon never adds a seed rule back after
the owner removes it. The review service adds a rule only after an approved "Allow commands like this" (see
[answering a permit](#answering-a-permit)). No socket operation, MCP tool or Signal reply writes the file.

```json
{
  "version": 1,
  "seeded_at": "2026-12-15T12:00:00Z",
  "rules": [
    {"id": "seed-gh-pr-view", "program": "gh", "subcommand": ["pr", "view"], "options": {}, "any_options": true,
     "from": "seed", "added_at": "2026-12-15T12:00:00Z"}
  ]
}
```

A command matches a rule when the program and subcommand match and every option the command uses is listed in
`options` with an allowed value: the pinned string, or `null` for any value. A flag matches only an option listed
as `null`. Positional arguments are not matched. Code run by an interpreter never matches. Only seed rules may use
`any_options` or a subcommand word of `*` or ending in `*`.

The seed rules allow these read-only commands with any options and arguments:

- `gh pr view`, `gh pr list`, `gh pr diff`, `gh pr checks`, `gh pr status`, `gh run view`, `gh run list`,
  `gh issue view`, `gh issue list`, `gh repo view` and `gh auth status`;
- `aws <service> describe-*` and `aws <service> list-*`;
- `acli jira workitem view` and `acli jira workitem search`;
- `beacon act get`, `beacon act wait` and `beacon act types`;
- `gh --version` and `aws --version`, with no other options.

Secret reads (`aws ssm get-parameter`, `aws secretsmanager get-secret-value`), `gh api` and `beacon act propose`,
which can start an action under an approve-all window, are not seeded.

Each match is recorded in `command-matches.jsonl` (`0600`) with the time, the rule and the parsed command, before
the answer is returned. The record moves to `command-matches.jsonl.1` at 10 MB, replacing the older one. Matches are not
journal proposals and are not sent to Signal. A rules file or match record the service cannot read, parse or write never
matches: the check answers `unavailable` and the plugin asks instead.

## What it does not cover

The gate sees tool calls, not what a program does once it runs: a test script that sends an email on its own,
a Git alias that runs a shell command, or a script file run by an interpreter are not seen. Code running as the
same user can bypass it entirely. See [known limits](trust-model.md#known-limits).

## Tests

`scripts/gates.sh` runs the plugin's tests with Node.js 20 or newer (`node --test
integrations/opencode-gate/test/gate.test.js`), including the corpus of commands that must be held and must pass in
[`test/corpus.json`](../integrations/opencode-gate/test/corpus.json). CI requires Node.js; locally the gate is
skipped with a message if it is missing.
