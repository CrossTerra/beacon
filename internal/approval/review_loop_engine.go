package approval

import (
	"reflect"
	"slices"
	"strings"
	"time"
)

// A review loop's own statuses beyond the shared proposal lifecycle. An approved loop is
// running while its grant is live; a restart moves it to needs_reapproval; its end is recorded
// once, with an outcome, and leaves it ended (phase 17, DEC-101 to DEC-108).
const (
	LoopRunning = "running"
	LoopEnded   = "ended"

	// LoopWaitingBuild is the state an earlier build held a loop in after prepare. Replay still
	// accepts it; the engine continues from it to the build.
	LoopWaitingBuild = "build_unavailable"
	// LoopWaitingMerge is the state an include loop holds in once its head is approved and its
	// gates pass: this build makes no merge. The deadline, Cancel loop or a restart ends the wait.
	LoopWaitingMerge = "merge_unavailable"

	// DefaultActiveLoops and MaxActiveLoops bound the owner's active_loops setting.
	DefaultActiveLoops = 3
	MaxActiveLoops     = 5

	// LoopRestart is the needs_reapproval reason a restart gives a running loop.
	LoopRestart = "restart"

	// LoopAgent is the agent label on the proposals a loop makes for its own steps.
	LoopAgent = "beacon"

	loopWorktreeCreating = "creating"
	loopWorktreeCreated  = "created"
)

// LoopWorktree is the recorded state of a worktree the loop creates: "creating" is committed
// before `worktree add`, and "created" with the directory identity once the new worktree is
// verified. A worktree left at "creating" is never adopted.
type LoopWorktree struct {
	State    string `json:"state"`
	Identity string `json:"identity,omitempty"`
}

// LoopState is a loop's engine state, folded from its journal frames. It is local: only the
// step and end records project parts of it to Signal.
type LoopState struct {
	Phase, Head, Verdict, VerdictHead string
	Round                             int64
	Gates                             *MergeGates
	NeedsPerson                       bool
	Children                          []string // every child, in creation order
	StepChildren                      []string // children named by the latest step
	Runs                              int64    // agent.run launches counted toward caps.runs
	Worktrees                         map[string]LoopWorktree
	Waiting                           string
	Review                            *LoopReview // the latest parsed review
	BuildFrom                         string      // the remote head before the build ran ("" when absent)
	BuildFromRead                     bool        // BuildFrom was read and recorded
	Findings                          string      // the findings of the latest readable review of its pinned head
	Reviews                           int64       // readable verdicts that named their pinned head
	Unreadable                        int64       // unreadable answers for UnreadablePin
	UnreadablePin                     string
	GateRounds                        int64    // gate-fix and update rounds started, counted toward caps.gate_rounds
	GateThreads                       []string // the Bugbot threads the latest gate-fix round listed, until a later builder round
	GateThreadsPin                    string   // the head that gate-fix round was pinned to
	Outcome, Reason, Error, Native    string
	EndedAt                           time.Time
}

func (l *LoopState) clone() *LoopState {
	if l == nil {
		return nil
	}
	c := *l
	c.Children, c.StepChildren, c.GateThreads = slices.Clone(l.Children), slices.Clone(l.StepChildren), slices.Clone(l.GateThreads)
	c.Review = l.Review.clone()
	if l.Gates != nil {
		g := *l.Gates
		c.Gates = &g
	}
	if l.Worktrees != nil {
		c.Worktrees = make(map[string]LoopWorktree, len(l.Worktrees))
		for k, v := range l.Worktrees {
			c.Worktrees[k] = v
		}
	}
	return &c
}

// LoopChildStatus is one child of a loop as the loop's status shows it.
type LoopChildStatus struct {
	Type     Action
	ID       string
	Status   string
	RunnerID string
}

// loopFrame is the payload of the loop's frames. loop_step and loop_ended carry a step or an
// end and queue a record; loop_local carries exactly one local engine fact and none.
type loopFrame struct {
	Step      *LoopStep     `json:"step,omitempty"`
	End       *LoopEnd      `json:"end,omitempty"`
	Role      string        `json:"role,omitempty"`
	Worktree  *LoopWorktree `json:"worktree,omitempty"`
	Waiting   string        `json:"waiting,omitempty"`
	Review    *LoopReview   `json:"review,omitempty"`     // the parsed result of one review run
	BuildFrom *string       `json:"build_from,omitempty"` // the remote head before the build ("" when absent)
	// GateThreads are the Bugbot thread IDs the current gate-fix round's child was given.
	GateThreads []string `json:"gate_threads,omitempty"`
}

func loopFrameKind(kind string) bool {
	return kind == "loop_step" || kind == "loop_ended" || kind == "loop_local"
}

// SetActiveLoopLimit sets the owner's limit on loops that are running or need reapproval.
func (j *Journal) SetActiveLoopLimit(n int) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if n >= 1 && n <= MaxActiveLoops {
		j.activeLoops = n
	}
}

func activeLoop(s *proposalState) bool {
	return s.Type == ReviewLoop && (s.Status == LoopRunning || s.Status == "needs_reapproval")
}

// loopTarget names what one loop holds: its pull request (or the branch it will open one from)
// and its worktrees. A worktree is held by its worktree root's directory identity and its name
// (names are lowercase, so on any file system one name is one directory), so checkouts that share a
// root collide; once it exists, also by its own directory identity, bound at freeze or recorded when
// the loop created it.
func loopTarget(params Object, dirs *ReviewLoopDirectories, state *LoopState) (pr string, worktrees []string) {
	repo := strings.ToLower(text(params, "repo"))
	pr = repo + ":" + text(params, "branch")
	if dirs == nil {
		return pr, nil
	}
	for _, role := range []string{"builder", "reviewer"} {
		name, _ := ReviewLoopWorktree(params, role)
		worktrees = append(worktrees, "in:"+dirs.Root+"/"+name)
		if id := map[string]string{"builder": dirs.Builder, "reviewer": dirs.Reviewer}[role]; id != "" {
			worktrees = append(worktrees, "dir:"+id)
		}
		if state != nil && state.Worktrees[role].Identity != "" {
			worktrees = append(worktrees, "dir:"+state.Worktrees[role].Identity)
		}
	}
	return pr, worktrees
}

// loopCapacity holds DEC-108's bounds on concurrency: at most the owner's number of active loops,
// one per pull request and one per worktree. dirs are the candidate's directory identities when
// known.
func (j *Journal) loopCapacity(id string, params Object, dirs *ReviewLoopDirectories) error {
	pr, worktrees := loopTarget(params, dirs, nil)
	n, _ := params["pr"].(int64)
	active := 0
	for _, s := range j.order {
		if s.ID == id || !activeLoop(s) {
			continue
		}
		active++
		var theirDirs *ReviewLoopDirectories
		if s.Frozen != nil {
			theirDirs = s.Frozen.Directories
		}
		other, theirs := loopTarget(s.Params, theirDirs, s.LoopState)
		m, _ := s.Params["pr"].(int64)
		sameRepo := strings.EqualFold(text(s.Params, "repo"), text(params, "repo"))
		if other == pr || n != 0 && n == m && sameRepo || slices.ContainsFunc(theirs, func(w string) bool { return slices.Contains(worktrees, w) }) {
			return Refusal{Code: "loop_busy", Detail: "Another active loop holds this pull request or one of its worktrees."}
		}
	}
	if active >= j.activeLoops {
		return Refusal{Code: "loop_limit", Detail: "The configured number of loops is already active."}
	}
	return nil
}

// LoopCapacity checks, before a loop is recorded, that it would fit the active-loop bounds now,
// with the directory identities intake read (nil when it read none). Approval checks again under
// the same lock as its commit.
func (j *Journal) LoopCapacity(params Object, dirs *ReviewLoopDirectories) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.loopCapacity("", params, dirs)
}

// sameLoopStatement reports whether a reapproval freezes exactly the persisted statement, with
// only the proposal version advanced (DEC-108: a resume extends and changes nothing).
func sameLoopStatement(persisted, next Frozen) bool {
	if next.Version <= persisted.Version {
		return false
	}
	next.Version = persisted.Version
	return reflect.DeepEqual(persisted, next)
}

// loopGrantLive reports whether a loop is running under that exact approval.
func (j *Journal) loopGrantLive(id string, grant int64) bool {
	s := j.states[id]
	return s != nil && s.Type == ReviewLoop && s.Status == LoopRunning && s.Frozen != nil && grant > 0 && s.Frozen.Version == grant
}

// loopLive reports whether a loop's grant is live at at: running under that exact approval and
// before its deadline, whether or not a sweep has recorded the deadline yet.
func (j *Journal) loopLive(id string, grant int64, at time.Time) bool {
	return j.loopGrantLive(id, grant) && at.Before(j.states[id].ExpiresAt)
}

// loopChildLive is the live-parent rule: a child may claim dispatch only while the loop grant it
// was approved under is live. Replay applies it at each claim frame's own time.
func (j *Journal) loopChildLive(s *proposalState, at time.Time) bool {
	return s.Loop != "" && s.loopGrant != 0 && j.loopLive(s.Loop, s.loopGrant, at)
}

// loopRunsLeft reports whether a loop child run may claim a launch under its loop's caps.runs.
func (j *Journal) loopRunsLeft(s *proposalState) bool {
	parent := j.states[s.Loop]
	if parent == nil || parent.LoopState == nil {
		return false
	}
	caps, _ := parent.Params["caps"].(Object)
	n, _ := caps["runs"].(int64)
	return parent.LoopState.Runs < n
}

// LoopLive reports whether a loop is running under grant at at, under the journal lock.
func (j *Journal) LoopLive(id string, grant int64, at time.Time) bool {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.healthy() && !j.isStopping() && j.loopLive(id, grant, at)
}

func (j *Journal) runningLoop(id string, grant int64, at time.Time) (*proposalState, error) {
	if !j.healthy() {
		return nil, ErrJournalIO
	}
	if j.isStopping() {
		return nil, ErrStopping
	}
	s := j.states[id]
	if s == nil {
		return nil, ErrNotFound
	}
	if !j.loopLive(id, grant, at) {
		return nil, ErrTransition
	}
	return s, nil
}

// ClaimLoopGit is the dispatch check before each of a loop's Git commands: the loop must be
// running under this grant. It takes the journal lock Cancel loop takes, so a command claimed
// here was claimed before the cancel, and none is claimed after it.
func (j *Journal) ClaimLoopGit(id string, grant int64, at time.Time) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if err := j.sweep(at); err != nil {
		return err
	}
	_, err := j.runningLoop(id, grant, at)
	return err
}

// RecordLoopStep commits one engine step before its effect.
func (j *Journal) RecordLoopStep(id string, grant int64, step LoopStep, at time.Time) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if _, err := j.runningLoop(id, grant, at); err != nil {
		return err
	}
	if _, err := step.metadata(); err != nil {
		return err
	}
	return j.action(frame{Kind: "loop_step", ID: id, Loop: &loopFrame{Step: &step}}, at)
}

// EndLoop records a running loop's end, as the engine decides it.
func (j *Journal) EndLoop(id string, grant int64, end LoopEnd, at time.Time) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	s, err := j.runningLoop(id, grant, at)
	if err != nil {
		return err
	}
	return j.endLoop(s, end, at)
}

// StopLoopAtReapproval ends a loop that needs reapproval when the checks before its fresh
// assertion find a substituted identity: the loop stops instead of being offered again.
func (j *Journal) StopLoopAtReapproval(id string, end LoopEnd, at time.Time) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if !j.healthy() {
		return ErrJournalIO
	}
	s := j.states[id]
	if s == nil || s.Type != ReviewLoop || s.Status != "needs_reapproval" || end.Outcome != "stopped" {
		return ErrTransition
	}
	return j.endLoop(s, end, at)
}

func (j *Journal) endLoop(s *proposalState, end LoopEnd, at time.Time) error {
	if _, err := end.metadata(); err != nil {
		return err
	}
	return j.action(frame{Kind: "loop_ended", ID: s.ID, Loop: &loopFrame{End: &end}}, at)
}

// RecordLoopWorktree records a worktree the loop creates: "creating" before `worktree add`, then
// "created" with the verified directory identity. Each role is recorded once.
func (j *Journal) RecordLoopWorktree(id string, grant int64, role string, w LoopWorktree, at time.Time) error {
	return j.loopLocal(id, grant, loopFrame{Role: role, Worktree: &w}, at)
}

// RecordLoopReview records the parsed result of one of the loop's review runs, from its uncapped
// final message, before the run's finish is recorded. Each run is parsed once.
func (j *Journal) RecordLoopReview(id string, grant int64, review LoopReview, at time.Time) error {
	review.Threads = review.clone().Threads
	return j.loopLocal(id, grant, loopFrame{Review: &review}, at)
}

// RecordLoopBuildFrom records the remote head the build starts from ("" when the branch does not
// exist yet), once, before the first build launch: the build must advance past it.
func (j *Journal) RecordLoopBuildFrom(id string, grant int64, head string, at time.Time) error {
	return j.loopLocal(id, grant, loopFrame{BuildFrom: &head}, at)
}

// RecordLoopGateThreads records the Bugbot threads a gate-fix round's child was given, once, after
// the step that names the child: a thread can be resolvable only if that round listed it (DEC-109).
func (j *Journal) RecordLoopGateThreads(id string, grant int64, threads []string, at time.Time) error {
	return j.loopLocal(id, grant, loopFrame{GateThreads: slices.Clone(threads)}, at)
}

// HoldLoop records the waiting state the loop holds in.
func (j *Journal) HoldLoop(id string, grant int64, waiting string, at time.Time) error {
	return j.loopLocal(id, grant, loopFrame{Waiting: waiting}, at)
}

func (j *Journal) loopLocal(id string, grant int64, l loopFrame, at time.Time) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	s, err := j.runningLoop(id, grant, at)
	if err != nil {
		return err
	}
	if !j.loopLocalAllowed(s, &l, at) {
		return ErrTransition
	}
	if err := j.commit(frame{Kind: "loop_local", ID: id, At: at.UnixMilli(), Loop: &l}); err != nil {
		return err
	}
	j.notify()
	return nil
}

// CancelledLoop lists what Cancel loop leaves to its caller: the children runs to stop.
type CancelledLoop struct {
	Runs []string
}

// CancelLoop ends a running loop or one that needs reapproval as declined, in one journal
// transaction with every child claim, so either the cancel or a claim wins. An unstarted merge
// child is declined; a started one is reported by its own records, not undone.
func (j *Journal) CancelLoop(id string, at time.Time) (CancelledLoop, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	var out CancelledLoop
	if j.isStopping() {
		return out, ErrStopping
	}
	if err := j.sweep(at); err != nil {
		return out, err
	}
	s := j.states[id]
	if s == nil || s.Type != ReviewLoop {
		return out, ErrNotFound
	}
	if !activeLoop(s) {
		return out, ErrTransition
	}
	if err := j.endLoop(s, LoopEnd{Outcome: "declined", Reason: "declined", Head: s.LoopState.Head}, at); err != nil {
		return out, err
	}
	for _, childID := range s.LoopState.Children {
		c := j.states[childID]
		switch {
		case c == nil:
		case c.Type == Merge && (c.Status == "pending" || c.Status == "waiting" || c.Status == "needs_reapproval"):
			if err := j.action(mergeGateFrame(c.ID, "declined", "person_declined", c.GateReasons), at); err != nil {
				return out, err
			}
		case c.Type == Run && (c.Status == "started" && c.dispatched || c.Status == "executed" && c.RunnerState != RunnerClosed && !c.RunOutcome.Kind.terminal()):
			out.Runs = append(out.Runs, c.ID) // a permit claimed before the cancel, or a launched run
		}
	}
	return out, nil
}

func (j *Journal) loopChildCheck(parent *proposalState, p Proposal) error {
	if !p.validLoopChild() || p.Type == PRCreate {
		return Invalid("/type") // this build's loops never open a pull request (DEC-100)
	}
	if p.WhenReady() && p.MergeDeadline().After(parent.ExpiresAt) {
		return Invalid("/params/deadline") // a loop merge's deadline is no later than the loop's (DEC-107)
	}
	return nil
}

// LoopInterrupted is Beacon's code, with run_failed, for a loop a restart caught with a run of its
// own that had not settled: the run is never continued or relaunched (DEC-108).
const LoopInterrupted = "interrupted"

// lapseLoop applies DEC-108 at a restart: a passed deadline ends the loop, a child that had not
// settled stops it with run_failed and the code interrupted and no reapproval offer, and otherwise
// it needs a fresh assertion. No authority survives.
func (j *Journal) lapseLoop(s *proposalState, at time.Time) error {
	l := s.LoopState
	stopped := func(reason, code string) error {
		return j.endLoop(s, LoopEnd{Outcome: "stopped", Reason: reason, Error: code, Head: l.Head}, at)
	}
	if !at.Before(s.ExpiresAt) {
		return j.endLoop(s, LoopEnd{Outcome: "expired", Reason: "deadline", Head: l.Head}, at)
	}
	for _, id := range l.Children {
		if c := j.states[id]; c != nil && !loopChildSettled(c) {
			return stopped("run_failed", LoopInterrupted)
		}
	}
	return j.transition(s.ID, "needs_reapproval", LoopRestart, at)
}

// loopChildSettled reports whether a child has a final outcome a resumed loop can act on: a run
// whose finish or failure of its own was recorded, and a finished PR creation. A child made,
// approved, started, launched or unconfirmed has not settled, nor has a run a shutdown or restart
// stopped, whether its stop was recorded before or after the loop lapsed.
func loopChildSettled(c *proposalState) bool {
	if c.failedStopping {
		return false
	}
	switch c.Status {
	case "pending", "approved", "started", "outcome_unknown":
		return false
	case "executed":
		return c.Type != Run || c.RunOutcome.Kind.terminal() && !slices.Contains(loopShutdownStops, c.RunOutcome.Error)
	case "failed":
		return c.Type != Run || c.Outcome == nil || c.Outcome.Error != "stopped" // stopped before dispatch by the shutdown
	}
	return true
}

// loopShutdownStops are the run failures a shutdown or restart causes, never the run's own.
var loopShutdownStops = []string{RunStoppedAtQuit, "supervisor_ended", "interrupted"}

// AddLoopChild records a proposal the loop makes for its own step while its grant is live. The
// child names the loop, copies its delivery choice and has no socket peer (DEC-100).
func (j *Journal) AddLoopChild(loopID string, grant int64, r Request, at time.Time) (Proposal, error) {
	r.Agent, r.Session, r.ApprovalRequired = LoopAgent, "", false
	p, err := j.newProposal(r, PeerLabel{}, at, nil, nil, nil, nil)
	if err != nil {
		return Proposal{}, err
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	parent, err := j.runningLoop(loopID, grant, at)
	if err != nil {
		return Proposal{}, err
	}
	p = parent.Proposal.LoopChild(p)
	if err := j.loopChildCheck(parent, p); err != nil {
		return Proposal{}, err
	}
	return j.addLocked(p)
}

// ApproveLoopChild approves a child through its loop: the loop's assertion covers it, so the
// frame carries the loop grant instead of a credential. It commits only while that grant is live.
func (j *Journal) ApproveLoopChild(f Frozen, grant int64, at time.Time) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.isStopping() {
		return ErrStopping
	}
	if err := j.sweep(at); err != nil {
		return err
	}
	s := j.states[f.ID]
	if s == nil {
		return ErrNotFound
	}
	if s.Loop == "" || s.Status != "pending" || !at.Before(s.ExpiresAt) || at.Before(s.ProposedAt) {
		return ErrTransition
	}
	if _, err := j.runningLoop(s.Loop, grant, at); err != nil {
		return err
	}
	bound, err := freezeApproval(s.Proposal, f.Binding, "", f.MergeEvidence)
	if err != nil || !reflect.DeepEqual(f, bound) {
		return ErrStale
	}
	return j.action(frame{ID: f.ID, Kind: "approved", Frozen: &bound, LoopGrant: grant}, at)
}

// loopLocalAllowed checks one local engine fact against the journal without applying it, live and
// on replay alike. Each worktree role is recorded once as creating and once as created.
func (j *Journal) loopLocalAllowed(s *proposalState, l *loopFrame, at time.Time) bool {
	if s == nil || s.Type != ReviewLoop || s.Status != LoopRunning || s.LoopState == nil || l == nil || l.Step != nil || l.End != nil {
		return false
	}
	st, set := s.LoopState, 0
	for _, present := range []bool{l.Worktree != nil, l.Waiting != "", l.Review != nil, l.BuildFrom != nil, l.GateThreads != nil} {
		if present {
			set++
		}
	}
	if set != 1 || l.Worktree == nil && l.Role != "" {
		return false
	}
	switch {
	case l.Worktree != nil:
		if _, createAt := ReviewLoopWorktree(s.Params, l.Role); createAt == "" || l.Role != "builder" && l.Role != "reviewer" {
			return false
		}
		prior := st.Worktrees[l.Role]
		switch l.Worktree.State {
		case loopWorktreeCreating:
			return prior.State == "" && l.Worktree.Identity == ""
		case loopWorktreeCreated:
			return prior.State == loopWorktreeCreating && directoryIdentity.matches(l.Worktree.Identity)
		}
		return false
	case l.Waiting != "":
		return l.Waiting == LoopWaitingBuild || l.Waiting == LoopWaitingMerge
	case l.BuildFrom != nil:
		// Read once, before the first build launch.
		return !st.BuildFromRead && (*l.BuildFrom == "" || fullSHA.matches(*l.BuildFrom))
	case l.GateThreads != nil:
		// Once, for the gate round child the current step names, before any later step.
		if st.Phase != "gates" || len(st.StepChildren) != 1 || st.GateThreads != nil || len(l.GateThreads) == 0 || len(l.GateThreads) > 100 {
			return false
		}
		for i, id := range l.GateThreads {
			if !githubNodeID.matches(id) || slices.Contains(l.GateThreads[:i], id) {
				return false
			}
		}
		return true
	case l.Review != nil:
		// A review is parsed once, for the run child the loop's current step names, whose launch was
		// confirmed, at the head that step pinned.
		c := j.states[l.Review.Child]
		return l.Review.valid() && c != nil && c.Type == Run && c.Loop == s.ID && c.Status == "executed" &&
			slices.Contains(st.StepChildren, c.ID) && l.Review.Pin == st.Head && (st.Review == nil || st.Review.Child != l.Review.Child)
	}
	return false
}

// foldLoopLocal applies one local engine fact.
func (j *Journal) foldLoopLocal(e frame, s *proposalState) bool {
	if e.Seq != 0 || e.Nonce != "" || !j.loopLocalAllowed(s, e.Loop, time.UnixMilli(e.At)) {
		return false
	}
	l, st := e.Loop, s.LoopState
	switch {
	case l.Worktree != nil:
		if st.Worktrees == nil {
			st.Worktrees = map[string]LoopWorktree{}
		}
		st.Worktrees[l.Role] = *l.Worktree
	case l.Waiting != "":
		st.Waiting = l.Waiting
	case l.BuildFrom != nil:
		st.BuildFrom, st.BuildFromRead = *l.BuildFrom, true
	case l.GateThreads != nil:
		st.GateThreads, st.GateThreadsPin = slices.Clone(l.GateThreads), st.Head
	default:
		st.Review = l.Review.clone()
		switch {
		case l.Review.Unreadable && st.UnreadablePin == l.Review.Pin:
			st.Unreadable++
		case l.Review.Unreadable:
			st.UnreadablePin, st.Unreadable = l.Review.Pin, 1
		case !l.Review.Mismatched():
			st.Reviews, st.Findings = st.Reviews+1, l.Review.Findings
		}
	}
	s.Version++
	return true
}

// foldLoopRecord applies a loop_step or loop_ended frame.
func (j *Journal) foldLoopRecord(e frame, s *proposalState) bool {
	if s == nil || s.Type != ReviewLoop || e.Loop == nil || e.Loop.Worktree != nil || e.Loop.Role != "" || e.Loop.Waiting != "" ||
		e.Loop.Review != nil || e.Loop.BuildFrom != nil || e.Loop.GateThreads != nil || e.Reason != "" || e.Result != nil || e.Frozen != nil || e.Gates != nil {
		return false
	}
	st := s.LoopState
	switch e.Kind {
	case "loop_step":
		step := e.Loop.Step
		if s.Status != LoopRunning || step == nil || e.Loop.End != nil {
			return false
		}
		if _, err := step.metadata(); err != nil {
			return false
		}
		st.Phase, st.Round, st.Head, st.Verdict, st.VerdictHead = step.Phase, step.Round, step.Head, step.Verdict, step.VerdictHead
		st.NeedsPerson, st.StepChildren, st.Gates = step.NeedsPerson, slices.Clone(step.Children), nil
		if len(step.Children) != 0 {
			// A new builder round ends what the last gate-fix round listed; a gate round counts
			// toward caps.gate_rounds once, at the step that makes its child.
			if step.Phase == "gates" {
				st.GateRounds++
			}
			if step.Phase != "review" {
				st.GateThreads, st.GateThreadsPin = nil, ""
			}
		}
		if step.Gates != nil {
			g := *step.Gates
			st.Gates = &g
		}
		st.Waiting = ""
	case "loop_ended":
		end := e.Loop.End
		if !activeLoop(s) || end == nil || e.Loop.Step != nil {
			return false
		}
		if _, err := end.metadata(); err != nil {
			return false
		}
		s.Status = LoopEnded
		st.Outcome, st.Reason, st.Error, st.Native, st.EndedAt = end.Outcome, end.Reason, end.Error, end.Native, time.UnixMilli(e.At).UTC()
		st.Waiting = ""
		delete(j.active, s.ID)
	default:
		return false
	}
	s.Version++
	return true
}

// foldLoopChild links a recorded child to its loop. A child exists only under a running loop.
func (j *Journal) foldLoopChild(p *Proposal) bool {
	if p.Loop == "" {
		return true
	}
	parent := j.states[p.Loop]
	if parent == nil || parent.Type != ReviewLoop || parent.Status != LoopRunning || !p.validLoopChild() ||
		p.LoopRecords != parent.LoopRecords || p.Agent != LoopAgent || p.ApprovalRequired || p.BeaconResume {
		return false
	}
	parent.LoopState.Children = append(parent.LoopState.Children, p.ID)
	return true
}

// view snapshots a proposal and, for a loop, the status of each of its children.
func (j *Journal) view(s *proposalState) View {
	v := s.snapshot()
	if s.Type != ReviewLoop || s.LoopState == nil {
		return v
	}
	for _, id := range s.LoopState.Children {
		if c := j.states[id]; c != nil {
			status := c.Status
			if run, ok := c.runSummary(); ok {
				status = run.State
			}
			v.LoopChildren = append(v.LoopChildren, LoopChildStatus{Type: c.Type, ID: c.ID, Status: status, RunnerID: c.RunnerID})
		}
	}
	return v
}

// LoopSummary is one loop as now.loops lists it: identifiers, a phase, a round and whether it
// waits on the person. No report, prompt or path.
type LoopSummary struct {
	ID       string
	PR       int64 // zero until a pull request is bound
	Phase    string
	Round    int64
	Status   string
	NeedsYou bool
	At       time.Time // the latest recorded change
	active   bool
	order    int
}

// RecentLoops lists loops that are active or ended within period before at, active ones
// first, then newest first. It reads committed state only.
func (j *Journal) RecentLoops(at time.Time, period time.Duration) ([]LoopSummary, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if !j.healthy() {
		return nil, ErrJournalUnhealthy
	}
	var out []LoopSummary
	for _, s := range j.order {
		if s.Type != ReviewLoop || s.LoopState == nil {
			continue
		}
		l := s.LoopState
		if s.Status == LoopEnded && l.EndedAt.Before(at.Add(-period)) {
			continue
		}
		pr, _ := s.Params["pr"].(int64)
		changed := s.approvedAt
		if n := len(s.incomingSteps); n != 0 {
			changed = s.incomingSteps[n-1].At
		}
		out = append(out, LoopSummary{ID: s.ID, PR: pr, Phase: l.Phase, Round: l.Round, Status: s.Status,
			NeedsYou: s.Status == "needs_reapproval" || s.Status == LoopRunning && l.NeedsPerson, At: changed,
			active: activeLoop(s), order: s.order})
	}
	slices.SortStableFunc(out, func(a, b LoopSummary) int {
		if a.active != b.active {
			if a.active {
				return -1
			}
			return 1
		}
		return b.order - a.order
	})
	return out, nil
}

// LoopStopReasonCode reports whether code is a fixed stop reason of a running loop.
func LoopStopReasonCode(code string) bool { return slices.Contains(ReviewLoopStopReasons, code) }
