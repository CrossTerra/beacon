# Phase 19 — The work loop

Status: slices 1 to 3 built (settings, the Beacon-built environment for the loop and every run, starting with a
passkey, the session and its fixed instructions, the transcript, the Work loop page, stop; messages with a passkey,
DEC-113; wake-ups, DEC-115; supervised runs' proposals out of batches, DEC-114; the loop may propose review loops, DEC-120). Slice 4, injecting the person's
instructions and the released playbook (scope 4), planned.
DEC-112 to DEC-115, DEC-120. Depends on phase 18 (the OpenCode gate), agent runs and
supervision (DEC-59, DEC-77), the session playbook (DEC-75) and question-answer presence assertions (DEC-69).

## Goal

The person starts one long-lived agent session, the **work loop**, from Beacon. It finds work and keeps
working, proposing every new piece of work through Beacon. The person watches it live in Beacon and sends it
messages, each confirmed with their passkey. It is the only agent environment anyone sets up, and Beacon sets
it up.

## Why

Today work starts from a person's terminal or from scripts (`bin/drive` in the playbook repository) that each
build their own OpenCode environment. The platform plan makes the driver one session that decides what to work
on next (Winton, 15 Dec 2026). Beacon already holds the approvals, the runs and the gate. Putting the loop's
start, view and messages in Beacon gives one place to see what agents are doing and one environment to get
right: the gate plugin, the `beacon` MCP server, the instructions.

Experiment E12 (platform experiments, 15 Dec 2026) showed OpenCode 2.2.6's server can do this:

| Need | OpenCode 2.2.6 |
| --- | --- |
| Run headless, authenticated | `opencode serve --hostname 127.0.0.1 --port N`, HTTP Basic with `OPENCODE_SERVER_PASSWORD` (not printed when set) |
| Create the session | `POST /api/session` with agent, model and folder |
| The person's instructions | `PUT /api/experimental/session/{id}/instructions/entries/{key}`, applied at once |
| Messages | `POST /api/session/{id}/prompt` with `delivery: "steer"` (into the running turn) or `"queue"` (when idle) |
| Watch | `GET /api/event`, server-sent events: text, tool calls and results, inbox, steps, usage |
| Interrupt | `POST /api/session/{id}/interrupt` |
| The gate | The plugin's `evaluate` hook runs inside the server |

2.2.6 has no scheduled prompts; Beacon wakes the loop itself (scope 7).

## Scope

1. **Settings.** The owner adds a `work_loop` block to private `agent-runs.json`: the checkout the loop runs
   in (a configured checkout name, normally the playbook repository, whose `AGENTS.md`, skills and agent
   definitions OpenCode loads), the optional OpenCode agent name, the model (from the configured model list) and
   the wake interval. Read at startup, vetted like run settings. Without it the Work loop page is not offered.

2. **Beacon builds the loop's environment.** At each start Beacon writes a private OpenCode configuration
   (`work-loop/opencode.json`, `0600`) and passes it in `OPENCODE_CONFIG`:
   - `plugins`: the gate, embedded in the Beacon binary and written to `opencode/gate/` in the state directory;
   - `mcp`: one server, `beacon mcp`, using the service's own executable;
   - the agent and model from settings.

   The process gets the explicit run environment (`PATH` additions per DEC-59, `HOME`, `PWD` set to the
   checkout), `OPENCODE_SERVER_PASSWORD` (32 random bytes, held only in memory) and nothing from the service
   environment. The loop keeps a shell: basic commands run, and catch-list commands go through the gate like any
   session's (Winton, 15 Dec 2026). Runs the loop proposes are launched by Beacon with the same plugin and MCP
   server.

3. **Start needs a passkey (DEC-112).** **Start work loop** on the Work loop page records a Beacon-made
   `agent.work_loop` proposal (like Beacon's resume proposals, DEC-89) and opens its review: checkout, path,
   agent, model, playbook directory and the configuration's hash. One individual presence assertion approves it;
   it never joins a batch, window or standing dispatch. The handler launches `opencode serve` through the reaper
   as one supervised job, waits for `/api/info`, creates the session, writes the instructions (scope 4) and sends
   a fixed opening prompt. One loop at a time. **Stop** (a session, since it only removes authority) interrupts the
   session and stops the job. A service restart stops the loop like any run; starting again needs a new
   assertion.

4. **Instructions are injected, not fetched (DEC-112).** After creating the session, Beacon writes instruction
   entries from the same bounded, verified reads `start_session` uses (DEC-75): `person` (standing instructions
   and voice), `playbook` (the released playbook) and `beacon` (fixed text: new work is proposed in Beacon with
   `approval_required`, nothing is sent directly, the gate holds catch-list commands). It rewrites an entry when
   its source changes. `start_session` stays available to the loop as a read tool.

5. **Watch.** Beacon subscribes to the session's event stream and keeps a bounded transcript in memory and in a
   private `work-loop/transcript.jsonl` (rotated at 10 MB): assistant text, tool calls with their status, inbox
   deliveries, step and usage totals. The Work loop page shows the state (starting, working, idle, stopped), the
   latest text and tool calls, the commands its gate is holding (links to Needs you), the proposals it made, and
   the cost so far. Text is escaped and labelled as agent output; pages refresh as run detail does (DEC-67).
   Reasoning text is not kept.

6. **Messages need a passkey (DEC-113).** The page's message box takes up to 4,000 characters and a choice of
   **Steer** or **Queue**. **Send with passkey** freezes the exact text, delivery and session; one presence
   assertion (no PRF) binds them with a new challenge kind, `work_loop_message`. Beacon records the message in
   the journal before posting it to the session, then records whether OpenCode accepted it. A message that cannot
   be delivered is never retried automatically.

7. **Wake-ups from Beacon's own data (DEC-115).** When the loop is idle, Beacon queues fixed-text messages built
   only from its journal: proposals the loop made that ended (IDs, types and outcomes), or a configurable interval
   (default 30 minutes) passed with nothing else. Held commands are left out: the loop waits on them and the gate
   hands it the answer. No text from Signal, providers or other agents is copied into a wake-up.

8. **New work always asks (DEC-114).** The supervisor attributes the gate's and `beacon mcp`'s socket
   connections to the loop's job, as for runs, and approve-all already excludes proposals from supervised runs
   (DEC-51). A proposal from any supervised run also never joins an ordinary batch, so each needs its own approval
   whatever `approval_required` says. The proposal's recorded peer is the evidence; no new mark is needed. Command
   permits still batch with each other.

9. **The loop proposes review loops (DEC-120).** DEC-100 refuses review loops from supervised runs; the work
   loop is one, and taking pull requests to green is its main job. Beacon journals the loop's job ID before the job
   runs, and accepts a review loop from that job only. Each loop still needs its own assertion.

10. **Docs.** A new `docs/work-loop.md`; the trust model (what the loop can do, the message and start
   assertions, what reaches it); go-approvals (the action, the page, the challenge kinds); supervision (the job);
   configuration (`work_loop`); the gate's install section.

## Trust model

- **What starting it delegates.** The loop runs as the person, with their files and OpenCode's sign-in, like an
  approved run. Its shell commands pass the gate; its Signal and Beacon access is the `beacon mcp` server's, with
  the restrictions of a supervised run (no Gmail sends, no rules changes, scoped status). Everything it starts
  goes through Beacon and asks.
- **What reaches it.** Text from Signal, pull requests and run reports can steer it, as for any assistant. Wake-ups
  carry only Beacon's own fixed facts. The person's messages are bound by their passkey.
- **The server.** It listens only on loopback with a per-start password held in Beacon's memory. Any same-user
  process can still connect to the port and try; without the password it gets 401. Same-user code is outside the
  boundary, as for the socket.
- **Records.** Starts, stops and messages are journaled locally. Nothing new reaches Signal in this phase.

## Out of scope

- A grant that lets later rounds of one approved piece of work continue without asking (the platform plan's
  "one approval per piece of work"). Review loops already have it; other runs need their own phase.
- Signal records for the loop's starts, messages and transcript.
- More than one loop, or loops for other people.
- Restarting the loop automatically after a service restart.

## Tests

- Settings: a missing or invalid `work_loop`; a model not in the list; a checkout not configured.
- Configuration: the written file's plugin, MCP and instructions paths; no service environment in the job; the
  password never on disk or in logs.
- Start: an individual presence assertion approves; batches, windows and standing dispatch refuse; a second
  start while one runs is refused; restart stops it and leaves it stopped.
- Against a fake OpenCode server: session creation, instruction entries written and rewritten, the opening
  prompt, event stream parsing into the transcript, interrupt and stop.
- Messages: the assertion binds the exact text and delivery; a changed text or reused assertion is refused; the
  journal records before posting; a failed post is recorded and not retried.
- Wake-ups: built only from journal data; not sent while the loop is working.
- Attribution: a proposal from the loop's job is marked and kept out of batches, windows and standing dispatch,
  including after replay.

## Exit gate

In a fixture environment with a real OpenCode 2.2.6: start the loop with a synthetic passkey, see its transcript
on the page, steer it mid-turn and queue a message with passkey assertions, watch a catch-list command held and
answered through Needs you, watch a proposal it makes wait for individual approval during an open window, and
stop it.
