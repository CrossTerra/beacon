# The work loop

The work loop is one long-lived OpenCode session that finds work and proposes it through Beacon (DEC-113,
[phase 19](../plans/phase-19.md)). Beacon starts it, shows it and stops it, and builds its environment: the
[OpenCode gate](opencode-gate.md), one `beacon mcp` server and the checkout's own `AGENTS.md`.

## Set it up

Add a `work_loop` object to the approval service's private `agent-runs.json` ([configuration](configuration.md#work-loop-settings)):

```json
{
  "models": ["anthropic/claude-sonnet-5"],
  "checkouts": [{"name": "playbook", "path": "/Users/you/Repos/playbook"}],
  "work_loop": {"checkout": "playbook", "model": "anthropic/claude-sonnet-5", "agent": "work-loop", "wake_minutes": 30}
}
```

- `checkout` names a configured checkout: the loop runs there, so OpenCode loads that checkout's `AGENTS.md`,
  skills and agent definitions. Use the playbook repository.
- `model` names a configured model.
- `agent` (optional) names an OpenCode agent the checkout defines. Without it, OpenCode's default agent runs.
- `wake_minutes` (optional, 0 to 1440, default 30) is how long an idle loop waits before Beacon wakes it with
  nothing new; 0 turns interval wake-ups off.

Tools the loop and its runs use, such as `gh`, must be on the run `PATH`: add their directory (for example
`/opt/homebrew/bin`) to the `path` list in `agent-runs.json` ([agent runs](go-approvals.md#agent-runs-and-checkouts)).

The loop runs as you, with OpenCode's own configuration and sign-in under your home directory, like an approved
run. Beacon passes no service environment variables. Model credentials must be in OpenCode's own sign-in, or, with
`login_shell` set, may come from your profile ([your terminal's environment](go-approvals.md#agent-runs-and-checkouts)).
Restart the service after editing the file.

## Start, watch, stop

The **Work loop** page (in the home menu) shows the settings, the loop's state, its cost so far and its
transcript, newest first.

- **Start the work loop…** records Beacon's own `agent.work_loop` proposal and opens its review: the checkout,
  branch, path, model and agent. One presence assertion with your passkey (no PRF, no write vault) approves it.
  It never joins a batch, an approve-all window or standing dispatch, and no socket peer or MCP tool can propose
  the type.
- Once approved, Beacon writes its OpenCode configuration (below), starts `opencode serve` on `127.0.0.1` with a
  free port as one supervised job, and waits for it to answer. It creates the session in the checkout with the
  configured model and agent, writes the fixed `beacon` instruction entry, and queues the opening message,
  "Start your work loop."
- The transcript records the agent's finished text, tool calls and their results, the messages Beacon posted
  (the opening message, your messages and its wake-ups), message deliveries and state
  changes. Reasoning and streaming deltas are not kept. Entries are agent output, escaped and labelled as untrusted.
  Beacon keeps the latest 500 in memory and appends them to `work-loop/<job>/transcript.jsonl` (`0600`, up to
  10 MB) in the state directory.
- **Send with passkey…** sends a message into the running loop (DEC-114): up to 4,000 characters, delivered as
  **Queue** (when the loop is idle) or **Steer** (into its current turn). It needs a passkey session; a
  `beacon open` session cannot send. Beacon freezes the text, the delivery and the loop's OpenCode session, and
  one presence assertion binds them (`work_loop_message`, with the text's SHA-256). Beacon journals the message
  locally before posting it, then journals whether OpenCode accepted it. A message is attempted once: a reused
  assertion, a changed text, or a loop that stopped or restarted since the review sends nothing, and a failed post
  is never retried. Messages stay on the machine; nothing is sent to Signal.
- **Stop the work loop** needs only a signed-in session: it interrupts the session and stops the job.
- One loop runs at a time. Its checkout is claimed while it runs, so no `agent.run` starts in the same directory.
- A service restart stops the loop like any run. It does not restart by itself: start it again.

## The loop's environment

Before every launch, of the work loop and of every `agent.run`, Beacon writes, under its private state directory:

- `opencode/gate/`: the gate plugin this Beacon binary was built with (it is embedded in the binary);
- `opencode/opencode.json`: `plugins` naming that directory, and one MCP server, `signal`, running this Beacon
  executable's `mcp --state-dir <state>`.

The process gets `OPENCODE_CONFIG` naming that file, which OpenCode merges over your own configuration, and
`BEACON_BIN` and `BEACON_STATE_DIR`, so the gate calls this Beacon and this state directory. The loop also gets
`OPENCODE_SERVER_PASSWORD`, 32 random bytes generated for each start and held only in memory; the server
refuses requests without it. Otherwise the environment is the fixed run environment or, with `login_shell` set,
your login shell's ([agent runs](go-approvals.md#agent-runs-and-checkouts), DEC-125).

Processes the loop starts, including the gate's `beacon act` calls and `beacon mcp`, are attributed to the loop's
job, so they have a supervised run's restrictions: their proposals are never covered by approve-all, never join
an ordinary batch (DEC-115), and `start_session` gives them the released playbook without your personal digest.
Command permits from the loop still batch with each other.

The loop may propose `agent.review_loop` (DEC-121) and `gmail.send` (DEC-123), which no other supervised run can.
Each Gmail send still needs your own passkey assertion and counts against the hourly send cap. Beacon records the loop's
job in the journal (`work_loop_job`, with only the two IDs) before the job can run, and checks it at intake and on
replay. Each review loop still needs its own passkey assertion.

## Wake-ups

When the loop is idle, Beacon checks about every ten seconds and queues one fixed message built only from its
own journal (DEC-116):

- proposals the loop made that have ended: their IDs, types and outcomes (a run's finish or failure, a review
  loop's outcome, or a final status such as `declined`), asking it to check them with `beacon_action_status`;
- questions the loop asked you that were answered or withdrawn: their IDs only, asking it to read them with
  `get_answer` (DEC-126). When the loop's `beacon mcp` relays a successful `ask_question`, it tells the service
  the question's ID; the service keeps it for the running loop's job. An answer you give in Beacon wakes the loop
  at once; one given in Signal, or a withdrawal, when Beacon's next read of your questions no longer lists it;
- otherwise, once the wake interval has passed with nothing new, a message that the time passed and to look for
  work.

No text from Signal, providers, notes or agents is copied into a wake-up. Command permits are left out: the loop
is waiting on those tool calls, and the gate hands it the answer.

## Instructions

The loop's instructions come in layers:

| Layer | Source |
| --- | --- |
| What Beacon enforces: propose every new piece of work with `approval_required`, never act or send directly, the shell is gated; then the configured checkouts with their paths and worktree roots, and the configured models, from `agent-runs.json` (DEC-127) | The `beacon` instruction entry Beacon writes into the session |
| How to do the work | The checkout's `AGENTS.md`, skills and the configured agent |
| The released playbook | `start_session` on the `signal` MCP server, which the `beacon` entry tells the loop to call first |

Writing your standing instructions and the released playbook into the session as instruction entries, so the
loop does not need to fetch them, is phase 19 scope 4 and not built yet.

## End-to-end test

`TestE2EWorkLoopOpenCode` in `internal/approvalserve` runs the loop with the real OpenCode and a model. It skips
unless its variables are set (see the test's comment): an empty private directory, a home where OpenCode is signed
in to the model's provider, the OpenCode and Beacon executables, a playbook checkout and a model. It never uses
your Beacon service, configuration or Keychain: the service runs in fixture state on a loopback port, runs get the
fixture home, and a synthetic passkey approves.

The test starts the loop through review, sends it a task with the passkey (fix a failing test in a fixture
repository with a local remote, push a branch, no pull request), approves the one coder run the loop proposes,
allows only `git push [-u] origin fix-add` permits and declines everything else. It passes when the pushed branch
passes its test, the push went through an allowed permit, and the loop was woken with the run's end and reported.
A run takes about a minute.

## Not built yet

Phase 19 continues with your standing instructions and the released playbook injected into the session as
instruction entries. Older Beacon builds
cannot read a journal that holds work loop messages; do not downgrade after sending one.
