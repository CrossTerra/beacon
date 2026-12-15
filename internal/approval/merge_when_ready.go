package approval

import (
	"errors"
	"reflect"
	"time"
)

const MergeWhenReadyRecords Action = "github.merge.when_ready" // delivery opt-in, not an action type

// BugbotCheckDelegated is local evidence of an app-pinned GitHub requirement,
// not a claim that Beacon read the individual run's conclusion.
const BugbotCheckDelegated = "bugbot_check_enforced_by_github"
const BugbotCheckReview = "bugbot_review_successful"
const legacyBugbotCheckNeutral = "bugbot_check_neutral"

// Fixed reasons for write-token Bugbot evidence. A completed non-success stops
// the wait; pending or absent never starts a merge and keeps the wait polling.
const (
	BugbotNotSuccessful = "bugbot_not_successful"
	BugbotPending       = "bugbot_pending"
)

// WaitingOnWriteTokenBugbot reports whether a waiting approval frozen with
// write-token evidence has not yet read a completed Bugbot run.
func WaitingOnWriteTokenBugbot(v View) bool {
	if !v.WhenReady() || v.Status != "waiting" || v.Frozen == nil || v.Frozen.MergeEvidence != MergeEvidenceWriteTokenCheckRuns {
		return false
	}
	switch v.GateReasons[3] {
	case "", "not_evaluated", "bugbot_check_pending", "bugbot_check_missing":
		return true
	}
	return false
}

// ErrDeferredMergeRecordEvidence means the approved wait cannot start with
// these gates because its delivery contract requires a direct Bugbot success.
var ErrDeferredMergeRecordEvidence = errors.New("deferred merge record requires direct check evidence")

func ValidMergeNative(native string) bool { return mergeNative.matches(native) }

func ValidMergeDeadline(value string) bool { return !parseMergeDeadline(value).IsZero() }

func (r Request) WhenReady() bool { return r.Type == Merge && r.Params["when_ready"] == true }

// Approvable reports whether the proposal's state accepts an approval. A loop child's approval
// still comes only through its loop (ApproveLoopChild), never an assertion of its own.
func (p Proposal) Approvable() bool {
	return p.Status == "pending" || p.Status == "needs_reapproval" && (p.WhenReady() || p.Type == ReviewLoop)
}

// ReadBackAllowed reports whether an unclear outcome may be settled by read-back. A loop never
// adopts a pull request: its PR creation is settled only by its own reply, never read back (DEC-100).
func (p Proposal) ReadBackAllowed() bool { return p.Type != PRCreate || p.Loop == "" }

// IndividuallyApprovable reports whether the person can approve this proposal on its own.
func (p Proposal) IndividuallyApprovable() bool { return p.Approvable() && p.Loop == "" }

func parseMergeDeadline(value any) time.Time {
	s, _ := value.(string)
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil || (s != timestamp(t) && s != t.UTC().Format(time.RFC3339)) {
		return time.Time{}
	}
	return t
}

func (p Proposal) MergeDeadline() time.Time { return parseMergeDeadline(p.Params["deadline"]) }

func validMergeDeadline(p Proposal) bool {
	d := p.MergeDeadline()
	// Intake accepts whole seconds, but stored parameters bind the exact wire
	// spelling in the proposal and approval hashes. Do not normalize on replay.
	return p.Params["deadline"] == timestamp(d) && d.After(p.ProposedAt) && !d.After(p.ProposedAt.Add(Lifetime)) && d.Equal(p.ExpiresAt)
}

// MergeGates is the fixed-order, content-free result of an evaluation. A zero
// value means no snapshot. No strings taken from GitHub are stored here.
type MergeGates [6]string

func (g MergeGates) Valid() bool {
	for i, code := range g {
		if code == "not_evaluated" {
			continue
		}
		if !mergeGateCodes[i].matches(code) {
			return false
		}
	}
	return true
}

var mergeGateCodes = [...]field{
	pattern(`head_verified|head_moved|invalid_target|pull_request_unavailable|pull_request_recheck_unavailable|pull_request_changed`),
	pattern(`checks_passed_or_skipped|check_runs_unavailable|commit_statuses_unavailable|no_checks|check_run_failed|commit_status_failed|checks_pending`),
	pattern(`no_changes_requested|changes_requested|reviews_unavailable`),
	pattern(`bugbot_check_successful|check_runs_unavailable|bugbot_check_missing|bugbot_check_pending|bugbot_check_not_successful|` + BugbotCheckDelegated + `|` + BugbotCheckReview + `|` + legacyBugbotCheckNeutral + `|` + BugbotResultNotReadable),
	pattern(`no_unresolved_bugbot_threads|bugbot_thread_unresolved|bugbot_threads_unavailable|head_moved`),
	pattern(`clean|has_hooks|not_open|draft|unstable|behind|blocked|dirty|merge_state_unavailable|conflicting|mergeability_unknown|base_changed`),
}

func (g MergeGates) ReadyFor(mode MergeEvidence) bool {
	bugbot := g[3] == "bugbot_check_successful" ||
		g[3] == BugbotCheckReview && (mode == MergeEvidenceBugbotReview || mode == MergeEvidenceWorkflowRuns) ||
		g[3] == BugbotCheckDelegated && mode == MergeEvidenceWorkflowRuns // historical starts only
	return g[0] == "head_verified" && g[1] == "checks_passed_or_skipped" && g[2] == "no_changes_requested" &&
		bugbot && g[4] == "no_unresolved_bugbot_threads" && (g[5] == "clean" || g[5] == "has_hooks")
}

// Interpret historical starts without letting their evidence authorize a new one.
func (g MergeGates) readyRecordedStart(mode MergeEvidence) bool {
	if g[3] == legacyBugbotCheckNeutral {
		g[3] = "bugbot_check_successful"
	}
	return g.ReadyFor(mode)
}

func (g MergeGates) Wire() []any {
	out := make([]any, 0, len(g))
	for _, code := range g {
		out = append(out, code)
	}
	return out
}

// signalWire maps local-only Bugbot evidence codes, which carry no individual conclusion, to
// not_evaluated so the wire keeps Signal's existing vocabulary.
func (g MergeGates) signalWire() []any {
	switch g[3] {
	case BugbotCheckDelegated, BugbotCheckReview, legacyBugbotCheckNeutral, BugbotResultNotReadable:
		g[3] = "not_evaluated"
	}
	return g.Wire()
}

func ValidMergeStopReason(code string) bool {
	switch code {
	case "deadline_passed", "restart_before_dispatch", "gates_blocked", "head_moved", "final_checks_refused",
		"read_unavailable", "repository_changed", "base_changed", "stopped", "rejected", "forbidden", "not_found", "not_mergeable", "merged_otherwise", "not_merged",
		"destination_changed", "account_mismatch", "not_a_user", "unauthorized", "changes_requested",
		"person_declined", "proposer_withdrew", "app_restarted", "reply_lost", "server_error", "reply_unclear", BugbotNotSuccessful:
		return true
	}
	return githubMergeStatus.matches(code)
}

var githubMergeStatus = pattern(`github_4[0-9]{2}`)

// ObserveMerge commits only changed waiting snapshots or a terminal stop. The
// worker's approval version prevents an older worker touching a new grant.
func (j *Journal) ObserveMerge(id string, grant int64, gates MergeGates, reason string, at time.Time) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	s, err := j.waitingMerge(id, grant, at)
	if err != nil {
		return err
	}
	if gates != (MergeGates{}) && !gates.Valid() || reason != "" && !ValidMergeStopReason(reason) {
		return ErrTransition
	}
	if reason == "" && (gates == s.GateReasons || gates == (MergeGates{})) {
		return nil
	}
	kind := "waiting"
	if reason != "" {
		kind = "blocked"
		if reason == "deadline_passed" {
			kind = "expired"
		}
	}
	if gates == (MergeGates{}) {
		gates = s.GateReasons
	}
	return j.action(mergeGateFrame(id, kind, reason, gates), at)
}

func mergeGateFrame(id, kind, reason string, gates MergeGates) frame {
	f := frame{Kind: kind, ID: id, Reason: reason}
	if gates != (MergeGates{}) {
		f.Gates = &gates
	}
	return f
}

// ClaimReadyMerge syncs the existing start record at the actual write barrier.
// Unlike ordinary starts, there is no gap for provider reads after this claim.
func (j *Journal) ClaimReadyMerge(id string, grant int64, gates MergeGates, at time.Time) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	s, err := j.waitingMerge(id, grant, at)
	if err != nil {
		return err
	}
	if at.Before(s.approvedAt) || !gates.ReadyFor(s.Frozen.MergeEvidence) {
		return ErrTransition
	}
	if gates[3] == BugbotCheckDelegated || gates[3] != "bugbot_check_successful" && s.Proposal.queuesSignalRecord("started") {
		return ErrDeferredMergeRecordEvidence
	}
	if err := j.action(mergeGateFrame(id, "started", "", gates), at); err != nil {
		return err
	}
	s.dispatched = true
	return nil
}

func (j *Journal) waitingMerge(id string, grant int64, at time.Time) (*proposalState, error) {
	if j.isStopping() {
		return nil, ErrStopping
	}
	if err := j.require(id, "waiting", at); err != nil {
		return nil, err
	}
	s := j.states[id]
	if !s.WhenReady() || s.Frozen == nil || s.Frozen.Version != grant || !s.asserted && s.WindowSequence == 0 && !j.loopChildLive(s, at) ||
		s.Loop != "" && !j.loopChildLive(s, at) {
		return nil, ErrTransition
	}
	return s, nil
}

func (j *Journal) lapseMerge(s *proposalState, at time.Time) error {
	if !at.Before(s.ExpiresAt) {
		return j.action(mergeGateFrame(s.ID, "expired", "deadline_passed", s.GateReasons), at)
	}
	return j.action(mergeGateFrame(s.ID, "needs_reapproval", "restart_before_dispatch", s.GateReasons), at)
}

func validateMergeApproval(s *proposalState, e frame) bool {
	at := time.UnixMilli(e.At)
	f, err := freezeApproval(s.Proposal, e.Frozen.Binding, "", e.Frozen.MergeEvidence)
	return err == nil && reflect.DeepEqual(f, *e.Frozen) && validMergeDeadline(s.Proposal) &&
		!at.Before(s.ProposedAt) && at.Before(s.ExpiresAt) && len(e.BatchChallenge) == 0 &&
		(len(e.CredentialID) != 0 || e.WindowSeq != 0 || e.LoopGrant != 0)
}
