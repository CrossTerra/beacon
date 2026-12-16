package approval

import (
	"crypto/sha256"
	"errors"
	"math"
	"regexp"
	"slices"
	"time"
)

type RunnerKind string

const (
	RunnerWorking  RunnerKind = "runner_working"
	RunnerWaiting  RunnerKind = "runner_waiting"
	RunnerStalled  RunnerKind = "runner_stalled"
	RunnerFinished RunnerKind = "runner_finished"
	RunnerFailed   RunnerKind = "runner_failed"
	RunnerClosed   RunnerKind = "runner_closed"
)

func (k RunnerKind) terminal() bool { return k == RunnerFinished || k == RunnerFailed }

// RunSummary is the journal's display projection, without prompt, report, or binding details.
type RunSummary struct {
	ID, RunnerID, Checkout, Model, State string
	LaunchedAt, At                       time.Time
	SpendUSD                             float64 // zero means no reported spend
	seq                                  int64   // order of the displayed state when timestamps tie
	order                                int
}

// Running reports whether a confirmed launch has no recorded finish or failure.
func (r RunSummary) Running() bool {
	switch r.State {
	case "executed", string(RunnerWorking), string(RunnerWaiting), string(RunnerStalled):
		return true
	}
	return false
}

func (s *proposalState) runSummary() (RunSummary, bool) {
	if s.Type != Run {
		return RunSummary{}, false
	}
	state := s.Status
	switch state {
	case "executed":
		if s.RunOutcome.Kind.terminal() {
			state = string(s.RunOutcome.Kind)
		} else if s.RunnerState != "" {
			state = string(s.RunnerState)
		}
	case "outcome_unknown", "failed":
	default:
		return RunSummary{}, false // proposals and starts with no launch result are not runs
	}
	return RunSummary{ID: s.ID, RunnerID: s.RunnerID, State: state, At: s.runAt, seq: s.runSeq, order: s.order,
		LaunchedAt: s.runLaunchedAt, SpendUSD: s.RunOutcome.SpendUSD,
		Checkout: runDisplayParam(s.Frozen.Params, "checkout"), Model: runDisplayParam(s.Frozen.Params, "model")}, true
}

// RecentRuns lists confirmed launches that are still running or whose finish or failure was
// recorded within the given period before at, newest launch first. It reads committed state
// only: no sweep, run files or processes, and no journal write.
func (j *Journal) RecentRuns(at time.Time, period time.Duration) ([]RunSummary, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if !j.healthy() {
		return nil, ErrJournalUnhealthy
	}
	cutoff := at.Add(-period)
	var out []RunSummary
	for _, s := range j.order {
		run, ok := s.runSummary()
		if !ok || s.Status != "executed" || !ValidID(run.RunnerID, "run") || run.LaunchedAt.IsZero() {
			continue // never launched, or launch not confirmed
		}
		if run.Running() || RunnerKind(run.State).terminal() && !run.At.Before(cutoff) {
			out = append(out, run)
		}
	}
	slices.SortStableFunc(out, func(a, b RunSummary) int {
		if c := b.LaunchedAt.Compare(a.LaunchedAt); c != 0 {
			return c
		}
		return b.order - a.order
	})
	return out, nil
}

func runDisplayParam(params Object, key string) string {
	// Replay doesn't enforce today's intake schema. Show only valid checkout and model labels.
	value := text(params, key)
	if !paramsSchemas[Run][key].matches(value) {
		return ""
	}
	return value
}

// RunnerEvent follows a confirmed launch. Text is untrusted runner output, not an instruction.
type RunnerEvent struct {
	Kind      RunnerKind `json:"kind"`
	Text      string     `json:"text,omitempty"`
	Error     string     `json:"error,omitempty"`
	SpendUSD  float64    `json:"spend_usd,omitempty"`  // local display only; not a Signal record field
	SessionID string     `json:"session_id,omitempty"` // local launch input; not a Signal record field
	// Restart marks a stopped_at_quit failure the service recorded during its own shutdown,
	// because the run's leader was still running when it began stopping runs (DEC-89). Local
	// only; not a Signal record field. Recovery after a crash never sets it.
	Restart bool `json:"restart,omitempty"`
}

// RunStoppedAtQuit is the failure code for a run the service stopped during its shutdown.
const RunStoppedAtQuit = "stopped_at_quit"

// OpenCode generates a descending 12-hex-digit prefix followed by 14 alphanumeric characters.
const openCodeSession = `ses_[0-9a-f]{12}[A-Za-z0-9]{14}`

var (
	openCodeSessionID     = pattern(openCodeSession)
	openCodeSessionInText = regexp.MustCompile(openCodeSession)
)

func ValidRunSessionID(id string) bool { return openCodeSessionID.matches(id) }

// RedactRunSessionIDs removes session IDs echoed in runner text, before it is capped or delivered.
func RedactRunSessionIDs(text string) string {
	return openCodeSessionInText.ReplaceAllString(text, "[OpenCode session ID]")
}

// RunContinuation looks up a prior launch in this journal, never in OpenCode's state.
// Callers must supply the current target's verified directory identity, not a path or proposer input.
// A refusal no later journal state can lift is a FinalRefusal; continue_running is not final.
func (j *Journal) RunContinuation(params Object, checkoutID string) (session, model string, ended time.Time, err error) {
	if text(params, "continue") == "" {
		return "", "", time.Time{}, nil
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	if !j.healthy() {
		return "", "", time.Time{}, ErrJournalUnhealthy
	}
	prior := j.runsByID[text(params, "continue")]
	err = checkContinuation(prior, params)
	if err != nil {
		return "", "", time.Time{}, err
	}
	switch {
	case prior.Frozen == nil:
		err = finalRefusal("continue_no_session") // it ended without ever being approved
	case checkoutID == "" || checkoutID != text(prior.Frozen.Destination, "checkout_id"):
		err = finalRefusal("continue_other_target")
	case prior.Status != "executed" || !prior.RunOutcome.Kind.terminal() || !ValidRunSessionID(prior.RunOutcome.SessionID):
		err = finalRefusal("continue_no_session")
	default:
		return prior.RunOutcome.SessionID, runDisplayParam(prior.Frozen.Params, "model"), prior.runAt, nil
	}
	return "", "", time.Time{}, err
}

// CheckRunContinuation refuses, before anything is recorded, a continue that no later state of this
// journal can make valid: an earlier run not visible in the caller's scope, one proposed for
// another checkout or worktree name, or one that ended without a usable OpenCode session.
// Directory identity is left to review and launch, which pin the directory.
func (j *Journal) CheckRunContinuation(params Object, peer PeerLabel) error {
	if text(params, "continue") == "" {
		return nil
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	if !j.healthy() {
		return ErrJournalUnhealthy
	}
	prior := j.runsByID[text(params, "continue")]
	if prior != nil && prior.Peer.RunID != peer.RunID {
		return finalRefusal("continue_unknown")
	}
	err := checkContinuation(prior, params)
	var final FinalRefusal
	if err != nil && !errors.As(err, &final) {
		return nil // the earlier run can still close; review decides
	}
	if err == nil && (prior.Frozen == nil || prior.Status != "executed" || !prior.RunOutcome.Kind.terminal() ||
		!ValidRunSessionID(prior.RunOutcome.SessionID)) {
		err = finalRefusal("continue_no_session")
	}
	return err
}

// checkContinuation checks the earlier run without a directory. A refusal here is final except
// continue_running. On success the earlier run has settled and names the same target.
func checkContinuation(prior *proposalState, params Object) error {
	switch {
	case prior == nil:
		return finalRefusal("continue_unknown")
	case text(params, "checkout") != text(prior.Params, "checkout") || text(params, "worktree") != text(prior.Params, "worktree"):
		// Review can change only a proposal's model, so these names never change.
		return finalRefusal("continue_other_target")
	case !prior.runSettled():
		return Refusal{Code: "continue_running", Detail: "The earlier run has not been confirmed closed."}
	}
	return nil
}

// runSettled reports whether a run proposal can never launch or record another outcome.
func (s *proposalState) runSettled() bool {
	switch s.Status {
	case "executed":
		return s.RunnerState == RunnerClosed
	case "pending", "approved", "started", "outcome_unknown", "waiting", "needs_reapproval":
		return false
	}
	return true // declined, withdrawn, expired, refused or failed before launch
}

// MaxRunSpendUSD bounds runner-reported step costs and the total stored in the journal.
const MaxRunSpendUSD = 1e6

func (r RunnerEvent) check() error {
	if r.SessionID != "" && (!r.Kind.terminal() || !ValidRunSessionID(r.SessionID)) {
		return Invalid("/runner/session_id")
	}
	if r.SpendUSD != 0 && (!r.Kind.terminal() || r.SpendUSD < 0 || r.SpendUSD > MaxRunSpendUSD || math.IsNaN(r.SpendUSD)) {
		return Invalid("/runner/spend_usd")
	}
	if r.Restart && (r.Kind != RunnerFailed || r.Error != RunStoppedAtQuit) {
		return Invalid("/runner/restart")
	}
	words := field{max: maxText}
	switch r.Kind {
	case RunnerWorking, RunnerClosed:
		if r.Text == "" && r.Error == "" {
			return nil
		}
	case RunnerWaiting, RunnerStalled, RunnerFinished:
		if r.Error == "" && words.matches(r.Text) {
			return nil
		}
	case RunnerFailed:
		if statusCode.matches(r.Error) && (r.Text == "" || words.matches(r.Text)) {
			return nil
		}
	}
	return Invalid("/runner")
}

func runnerTransition(s *proposalState, kind RunnerKind) bool {
	return s != nil && s.Type == Run && s.Status == "executed" && ValidID(s.RunnerID, "run") &&
		s.RunnerState != RunnerClosed && (kind == RunnerClosed) == s.RunnerState.terminal()
}

// ClaimRunDispatch records the attribution installed by PrepareRun and the one-shot permit to
// release it. No target image may execute until this local frame is durable. Recovery never uses
// the PID as authority to signal or as evidence that the image actually executed.
func (j *Journal) ClaimRunDispatch(id string, pgid int, at time.Time) (string, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if !j.healthy() {
		return "", ErrJournalUnhealthy
	}
	if j.isStopping() {
		return "", ErrStopping
	}
	s := j.states[id]
	if !j.dispatchable(s) || s.Type != Run || pgid <= 1 || s.Loop != "" && (!j.loopChildLive(s, at) || !j.loopRunsLeft(s)) {
		return "", ErrTransition
	}
	token := nonce()
	// The preimage goes only to the reaper over the private control pipe. Reading
	// a permit from disk is not enough to synthesize its matching exec receipt.
	commitment := sha256.Sum256([]byte(receiptBody(s.RunnerID, pgid, token)))
	if err := j.commit(frame{Kind: "run_permit", ID: id, PGID: pgid, RunCommitment: commitment[:], At: at.UnixMilli()}); err != nil {
		return "", err
	}
	return token, nil
}

func (j *Journal) RecordRunner(id string, event RunnerEvent, at time.Time) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.recordRunner(j.states[id], event, at)
}

func (j *Journal) recordRunner(s *proposalState, event RunnerEvent, at time.Time) error {
	if err := event.check(); err != nil {
		return err
	}
	if !runnerTransition(s, event.Kind) {
		return ErrTransition
	}
	return j.action(frame{ID: s.ID, Kind: string(event.Kind), Runner: &event}, at)
}

// RecoverRuns is called only after the reaper's startup sweep. A missing permit proves a target
// never ran. A permit alone does not prove launch, and an unknown launch is never dispatched again.
// readSession, if set, reads retained output in a verified private run directory for a confirmed
// launch with no recorded outcome. It must not call back into the journal.
func (j *Journal) RecoverRuns(at time.Time, readSession func(runDir string) string) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	for _, s := range j.order {
		if s.Type != Run {
			continue
		}
		switch {
		case s.Status == "outcome_unknown" && s.RunPGID == 0:
			if err := j.action(frame{ID: s.ID, Kind: "failed", Result: &Result{ConfirmedBy: "read_back", Error: "not_launched"}}, at); err != nil {
				return err
			}
		case s.Status == "outcome_unknown" && hasRunExec(j.dir, s.RunnerID, s.runCommitment):
			if err := j.action(frame{ID: s.ID, Kind: "executed", Result: &Result{ConfirmedBy: "read_back"}}, at); err != nil {
				return err
			}
		}
		if s.Status == "executed" && s.RunnerState != RunnerClosed {
			if !s.RunnerState.terminal() {
				event := RunnerEvent{Kind: RunnerFailed, Error: "interrupted"}
				if readSession != nil {
					if dir, err := privateRunDir(j.dir, s.RunnerID); err == nil {
						if id := readSession(dir); ValidRunSessionID(id) {
							event.SessionID = id
						}
					}
				}
				if err := j.recordRunner(s, event, at); err != nil {
					return err
				}
			}
			if err := j.recordRunner(s, RunnerEvent{Kind: RunnerClosed}, at); err != nil {
				return err
			}
		}
	}
	return nil
}
