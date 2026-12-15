package approval

import "time"

// ResumePrompt is the fixed prompt of a run Beacon proposes to resume one a restart stopped (DEC-89).
// It replaces the original brief, which the resumed OpenCode session already holds.
const ResumePrompt = "Beacon restarted and stopped this run before it finished. Continue the same task from where you stopped. " +
	"First check the branch, HEAD and working tree, then carry on and report as the original brief asked."

// ResumeAgent is the claimed agent label on Beacon's own resume proposals.
const ResumeAgent = "beacon"

const resumeCheckedKind = "runs_resume_checked"

// ResumeReason names the proposal's origin: Beacon, resuming the earlier runner.
func ResumeReason(runnerID string, interrupted time.Time) string {
	return "Beacon is resuming " + runnerID + ", which a Beacon restart stopped at " +
		interrupted.UTC().Format(time.RFC3339) + "."
}

// InterruptedRun is a confirmed launch the service stopped during its own shutdown. It carries no
// OpenCode session ID: only RunContinuation reads that, at review and before launch.
type InterruptedRun struct {
	RunnerID, Checkout, Worktree, Model string
	CheckoutID                          string // verified directory identity recorded at approval
	EndedAt                             time.Time
}

// resumeCandidate holds the journal's part of DEC-89: a confirmed launch closed after a
// stopped_at_quit failure the service recorded during its own shutdown (never a run a
// startup sweep closed after a crash), with a captured session,
// ended since the last startup check, and not already proposed for resumption. The
// owner's settings and the directory identity are checked by the run handler.
func (j *Journal) resumeCandidate(s *proposalState) bool {
	// A loop child is resumed only by its loop's reapproval, never offered on its own (DEC-108).
	return s != nil && s.Type == Run && s.Loop == "" && s.Status == "executed" && ValidID(s.RunnerID, "run") && !s.runLaunchedAt.IsZero() &&
		s.RunnerState == RunnerClosed && s.RunOutcome.Kind == RunnerFailed && s.RunOutcome.Restart &&
		ValidRunSessionID(s.RunOutcome.SessionID) && s.Frozen != nil && s.runEndIndex > j.resumeChecked && !j.resumed[s.RunnerID] &&
		runDisplayParam(s.Frozen.Params, "checkout") != "" && runDisplayParam(s.Frozen.Params, "model") != "" &&
		text(s.Frozen.Destination, "checkout_id") != ""
}

// InterruptedRuns lists the runs the last restart stopped that may still be resumed, in
// journal order. Call it at startup, after RecoverRuns.
func (j *Journal) InterruptedRuns() ([]InterruptedRun, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if !j.healthy() {
		return nil, ErrJournalUnhealthy
	}
	var out []InterruptedRun
	for _, s := range j.order {
		if !j.resumeCandidate(s) {
			continue
		}
		out = append(out, InterruptedRun{RunnerID: s.RunnerID, Checkout: text(s.Frozen.Params, "checkout"),
			Worktree: text(s.Frozen.Params, "worktree"), Model: text(s.Frozen.Params, "model"),
			CheckoutID: text(s.Frozen.Destination, "checkout_id"), EndedAt: s.runAt})
	}
	return out, nil
}

// AddResume records Beacon's own agent.run proposal to resume r through the normal intake
// checks, hashing and expiry. It has no socket peer, so no window covers it.
func (j *Journal) AddResume(r InterruptedRun, at time.Time) (Proposal, error) {
	params := Object{"checkout": r.Checkout, "model": r.Model, "prompt": ResumePrompt, "continue": r.RunnerID}
	if r.Worktree != "" {
		params["worktree"] = r.Worktree
	}
	p, err := j.newProposal(Request{Type: Run, Params: params, Reason: ResumeReason(r.RunnerID, r.EndedAt), Agent: ResumeAgent},
		PeerLabel{}, at, nil, nil, nil, nil)
	if err != nil {
		return Proposal{}, err
	}
	p.BeaconResume = true
	return j.add(p)
}

// MarkResumesChecked records that this startup considered every run a restart stopped,
// so a later restart never offers them. It writes nothing when there is nothing new.
func (j *Journal) MarkResumesChecked(at time.Time) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if !j.healthy() {
		return ErrJournalUnhealthy
	}
	if j.isStopping() {
		return ErrStopping
	}
	for _, s := range j.order {
		if s.Type == Run && s.RunOutcome.Restart && s.runEndIndex > j.resumeChecked {
			return j.commit(frame{Kind: resumeCheckedKind, At: at.UnixMilli()})
		}
	}
	return nil
}

// ResumedRunInfo describes the earlier run a resume proposal continues, for review display
// and for grouping by directory. It never carries the OpenCode session ID.
type ResumedRunInfo struct {
	Model      string
	Ended      time.Time
	CheckoutID string // verified directory identity recorded at the earlier approval
}

// ResumedRun looks up the earlier run a resume proposal continues.
func (j *Journal) ResumedRun(runnerID string) (ResumedRunInfo, bool) {
	j.mu.Lock()
	defer j.mu.Unlock()
	s := j.runsByID[runnerID]
	if s == nil || s.Frozen == nil || !s.RunOutcome.Restart {
		return ResumedRunInfo{}, false
	}
	return ResumedRunInfo{Model: runDisplayParam(s.Frozen.Params, "model"), Ended: s.runAt,
		CheckoutID: text(s.Frozen.Destination, "checkout_id")}, true
}

func validResumeProposal(p Proposal) bool {
	return p.BeaconResume && p.Type == Run && !p.ApprovalRequired && ValidID(text(p.Params, "continue"), "run") &&
		text(p.Params, "prompt") == ResumePrompt && p.Agent == ResumeAgent &&
		p.Peer.PID == 0 && p.Peer.Executable == "" && p.Peer.RunID == "" && p.Peer.Window == nil
}
