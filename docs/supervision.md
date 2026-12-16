# Go service supervision

`beacon serve` starts a reaper from the same binary (`serve --reaper`, an internal mode with inherited
descriptors). It owns the collector when a collector config exists, and owns separately approved
[agent runs](go-approvals.md#agent-runs-and-checkouts). The
[installer](install.md) runs `serve` in a user service, not as root. The worker processes take no environment
from the service other than the explicit allow-list for that job.

## Startup, stop and recovery

1. `serve` takes `instance.lock` in its private state directory and shares that locked file descriptor with
   the reaper. The reaper is the sole parent of supervised processes. It holds the lock through cleanup even
   if `serve` has been killed, so a replacement cannot race it.
2. Under the lock, the reaper sweeps a previous `supervisor.session` before the service replays its journal
   or binds a listener. The file is owner-only (`0600`) and contains a random session ID bound to the device
   and inode of that state directory and of `instance.lock`, not PIDs. A copy of the directory has a different
   lock, so it is not a session this process may sweep: startup stops rather than signaling the original jobs.
   An unreadable, malformed, unbound or unresolved session prevents startup. The sweep runs to its own TERM
   and KILL deadlines even if the recovering service dies. It replaces the session only after two fresh
   censuses find nothing, and keeps the marker if any run expires during the drain. The reaper checks that
   the service is still alive before publishing a new session. The new session ID is synced and published
   before any jobs start. Neither this sweep nor journal replay restarts a prior approval. After them, Beacon may
   record proposals to [resume runs its own shutdown stopped](go-approvals.md#resume-interrupted-runs); each still
   needs a passkey assertion. Runs this sweep finds after a crash are never offered.
3. Each job is its own process group, with no inherited service environment. It receives the job's explicit
   environment plus `BEACON_SUPERVISOR=<session>:<job>`. A fixed job's standard input is a pipe whose only
   writer is the reaper. The collector command sets `BEACON_SUPERVISED=1`
   and exits on stdin EOF, the same guard as `beacon run`. That writer closes if the reaper dies, so a
   supervised collector exits on EOF instead of surviving the reaper or exiting at once on `/dev/null`.
   `Command.Stdin` is not used for a fixed job. A failed collector or watch restarts after its entire tree
   is gone, with 1, 2, 4, 8, 16, then at most 30 seconds between attempts. Clean exits and runs do not
   restart. A leader that exits stays unreaped until a later census has seen the tree gone, reserving the
   group ID. The census that first sees the leader gone does not release the group: a child forked as the
   leader exited may not be visible yet.
4. `SIGTERM` or Ctrl-C makes `serve` close the lifetime pipe's sole writer. If `serve` dies, the kernel
   closes it. EOF cancels pending starts and restarts. The reaper concurrently sends TERM to jobs' groups
   and tracked processes, sends KILL after 15 seconds, and gives up after five more seconds if it cannot
   confirm cleanup. A run that has already reached that give-up is reported immediately; its session marker
   stays. Other jobs are drained only until the deadlines they already have. Drain does not grant another
   full grace. Zombies are already dead, but the reaper still waits for and reaps its own leaders.
   `serve` waits at most 23 seconds for the reaper, and reports an unconfirmed stop rather than hanging.
   The instance lock records a reaper only after a successful descriptor handoff. Startup or journal replay
   failure attempts to stop and wait for that reaper before closing the lock, just as normal shutdown does.
   If the reaper has not been waited for, closing drops only the service's descriptor. With no handoff or
   a waited-for reaper, closing explicitly unlocks, so a concurrent macOS fork cannot delay reacquisition.
5. Only confirmed cleanup removes the session file. If the reaper itself is killed, `serve` stops serving
   and exits with an error; it cannot claim the jobs are gone. The next start does the marker sweep before
   serving. A sweep uses process identities discovered in the current process table, never a saved numeric PID.

The reaper checks the same user's process table every 100 ms while jobs are active. Group members and
descendants of tracked processes are tracked by PID and start time, even after they detach. Cleanup also
checks for the session's exact marker, including processes that detached and became orphaned before a scan.
Linux reads `/proc/PID/stat` and `/proc/PID/environ`, and the process UID from `/proc/PID/status`, so a
non-dumpable process of this user is not dropped because `stat` is root-owned. A missing table entry is not
leader death: exit is confirmed with `waitid` `WNOWAIT`, which does not reap. An already-tracked process
that disappears from the table stays pending until death or PID reuse is confirmed; otherwise cleanup fails
at its deadline. `waitid` only sees the reaper's own children. Any other tracked process, such as a detached
descendant or an orphan found by the startup sweep, is reaped by its own parent or init: on Linux it is
confirmed gone when `kill(pid, 0)` reports `ESRCH`, or when the PID's `/proc/PID/stat` shows another start
time. A PID that still exists but cannot be read stays pending. The reaper does not reap a leader until a previous census confirmed the exit. macOS uses `kern.proc` and
`KERN_PROCARGS2`, without cgo. Only a matching marker is retained from those environment queries. There is
no new network egress.

The reaper has a separate process group so launchd's cleanup of the service group does not kill it first.
On Linux, the systemd user unit uses `KillMode=control-group` and `TimeoutStopSec=30`. The cgroup
also catches processes that escaped group and marker tracking. The reaper does not treat systemd's group-wide
TERM as a clean exit: it still waits for the lifetime pipe.

## Run handoff

Trusted service code uses `Supervisor.PrepareRun` with an approved run ID and explicit command. The reaper
installs the process group and its ownership before returning `Run.PGID()`. A trusted bootstrap waits for a
permit on a private pipe: it has not loaded the target executable or received its environment. The handler
durably records the registered group and claims the permit before release. The bootstrap's readiness,
permit write and exec-status read share the request's deadline; a late start does not grant a new timeout.
A failed exec writes an error on a close-on-exec status pipe. Silent EOF alone could be bootstrap death.
macOS requires a kernel exec notification; Linux requires the target's executable identity and new argument
vector, not an exit code. An unobserved image or timeout after the permit is unconfirmed.
The reaper reveals the permit's nonce in a synced receipt only after positive exec evidence. Shutdown, `Run.Stop()` or five seconds
without release cancels a prepared launch without executing the target. The leader's exit is reported without
reaping it; `Run.Wait` confirms the whole tree is gone or returns a cleanup/launch error. There is no retry.

When supplied, the service passes the checkout descriptor from freeze to the reaper over a private Unix
socket pair. The bootstrap enters by descriptor and rechecks both the approved path and HEAD just before
exec. `PWD` is the approved path; `OLDPWD` is not inherited. The reaper stages the complete prompt on an
anonymous file descriptor before preparing the bootstrap. Every non-stdio descriptor is closed on exec.
Run outputs are created exclusively and measured via the same pinned descriptors the child writes. Fixed
job logs append. The handler, not the reaper, owns approval and construction of the command and environment.
Do not pass Beacon credentials to a child.

The proposal socket resolves the kernel peer PID once, at connect time. Group membership or tracked ancestry
can identify a run; an environment marker alone cannot. An empty run ID means the peer was read and is not
in a supervised group. An unreadable, vanished or zombie peer is rejected, not treated as that empty result. If the
reaper is unavailable, the socket rejects the connection rather than letting the peer fall back to the
unattributed identity.

A slow reply is not a reaper exit. A request that times out fails on its own, and a late reply cannot satisfy
the next request. Beacon waits for the old reply before sending another request. After a minute without a
reply, it treats the reaper as unresponsive and starts bounded shutdown. An uncertain release is not retried;
output bounds and **Stop run** still apply to its tracked job. If the release reply misses the deadline,
the proposal stays `outcome_unknown` during that service session, even if the reaper later reports the leader's
exit. Beacon does not record that run's outcome or mark it closed in the journal during that session, but
confirmed cleanup still frees the checkout. On restart, Beacon can confirm the launch from a matching exec
receipt after the startup sweep; it does not recover the leader's original outcome.

Diagnostics are `reaper_timeout op=…` for a missed deadline, `reaper_unresponsive op=…` for the one-minute
ceiling, and `reaper_exit code=…` for an unexpected exit. A broken pipe or invalid protocol still fails
closed. Ending or expiring an approval window does not involve the reaper or interrupt a run.

## Git for review loops

A [review loop](go-approvals.md#review-loops) runs each Git command as its own supervised job, through the same
`PrepareRun` and release, with a fresh job ID that is not a journal run and no exec receipt. The command is the
vetted Git executable, rechecked by the bootstrap before exec, with Beacon's fixed prefix (`-c core.hooksPath=/dev/null
-c core.fsmonitor=false -c submodule.recurse=false`) and one command from the
[fixed list](../internal/actionexec/loop_git.go). Its environment is fixed: `HOME`, `USER` and `LOGNAME` of the
service user, `LANG=C`, `TERM=dumb`, a `PATH` of Git's own directory and the system directories,
`GIT_TERMINAL_PROMPT=0`, `GIT_NO_LAZY_FETCH=1`, `GIT_OPTIONAL_LOCKS=0`, `GCM_INTERACTIVE=never`, and
`GIT_CEILING_DIRECTORIES` set to the parent of the directory the command runs in, so Git never looks for a
repository above that directory. No service
variable or Beacon credential is passed. The handler pins the directory the command runs in (the checkout or a loop
worktree) and passes Beacon's own reading of its `HEAD`; the bootstrap enters by descriptor and refuses to exec if the
directory or `HEAD` changed. Standard output and error go to private files that are unlinked before the job starts and
read through the pinned descriptors, at most 64 KiB of output. A command gets one minute, a fetch five; at the limit
Beacon stops the job's tree. Only a leader exit with the job's tree confirmed gone counts as a result; anything else
stops the loop's step with `worktree_failed`. The reaper's startup sweep covers these jobs like any other.

## The work loop

The [work loop](work-loop.md) runs `opencode serve --hostname 127.0.0.1 --port N` as one supervised job, through
the same `PrepareRun` and release, with a fresh job ID that is not a journal run and no exec receipt. It is not a
fixed job: nothing restarts it, and the service's shutdown stops it like any run. Its environment is the fixed run
environment plus `OPENCODE_CONFIG`, `BEACON_BIN`, `BEACON_STATE_DIR` and the per-start `OPENCODE_SERVER_PASSWORD`;
the bootstrap pins and rechecks the checkout and branch before exec. Its standard output and error go to private
files under `work-loop/<job>/`. Every process it starts, including the gate's `beacon act` calls and `beacon mcp`,
is attributed to the job.

## Limits and tests

Supervision is not isolation. Without systemd's cgroup, a descendant can escape if it leaves its group and
ancestry tracking misses it, and it removes the marker or the kernel hides its environment (as macOS does
for platform binaries). A PID can still be reused between the final identity check and a signal. If the
reaper is killed, its in-memory ancestry is lost; recovery needs the marker, a still-marked ancestor or a
still-marked group leader. The Linux cgroup also ends descendants when the unit is stopped.

`go test -race ./...` in the macOS and Linux CI matrix includes the supervision fixtures: a summary-only
collector, a restarting watch, and runner trees with a TERM-ignoring child and a detached grandchild holding
a loopback listener. They cover service stop, SIGKILL of the service or the reaper, the next start's sweep,
pending restarts, the run handshake, socket attribution and bounded failure. They install nothing, run no
real job, and use no Keychain.
