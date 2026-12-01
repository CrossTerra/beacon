package approval

import (
	"cmp"
	"crypto/sha256"
	"math"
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
	ID, Checkout, Model, State string
	LaunchedAt, At             time.Time
	SpendUSD                   float64 // zero means no reported spend
	seq                        int64   // order of the displayed state when timestamps tie
}

// RunSummaries returns confirmed, nonterminal runs and past runs or launch attempts, each newest
// recorded state first. It does not consult the reaper or inspect run files.
func (j *Journal) RunSummaries() (active, past []RunSummary, err error) {
	j.mu.Lock()
	if !j.healthy() {
		j.mu.Unlock()
		return nil, nil, ErrJournalIO
	}
	for _, s := range j.order {
		row, ok := s.runSummary()
		if !ok {
			continue
		}
		if row.Running() {
			active = append(active, row)
		} else {
			past = append(past, row)
		}
	}
	j.mu.Unlock()
	newest := func(a, b RunSummary) int {
		if order := b.At.Compare(a.At); order != 0 {
			return order
		}
		return cmp.Compare(b.seq, a.seq)
	}
	slices.SortFunc(active, newest)
	slices.SortFunc(past, newest)
	return active, past, nil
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
	return RunSummary{ID: s.ID, State: state, At: s.runAt, seq: s.runSeq,
		LaunchedAt: s.runLaunchedAt, SpendUSD: s.RunOutcome.SpendUSD,
		Checkout: runDisplayParam(s.Frozen.Params, "checkout"), Model: runDisplayParam(s.Frozen.Params, "model")}, true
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
	Kind     RunnerKind `json:"kind"`
	Text     string     `json:"text,omitempty"`
	Error    string     `json:"error,omitempty"`
	SpendUSD float64    `json:"spend_usd,omitempty"` // local display only; not a Signal record field
}

// MaxRunSpendUSD bounds runner-reported step costs and the total stored in the journal.
const MaxRunSpendUSD = 1e6

func (r RunnerEvent) check() error {
	if r.SpendUSD != 0 && (!r.Kind.terminal() || r.SpendUSD < 0 || r.SpendUSD > MaxRunSpendUSD || math.IsNaN(r.SpendUSD)) {
		return Invalid("/runner/spend_usd")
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
	if j.stopping {
		return "", ErrStopping
	}
	s := j.states[id]
	if !j.dispatchable(s) || s.Type != Run || pgid <= 1 {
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
func (j *Journal) RecoverRuns(at time.Time) error {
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
				if err := j.recordRunner(s, RunnerEvent{Kind: RunnerFailed, Error: "interrupted"}, at); err != nil {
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
