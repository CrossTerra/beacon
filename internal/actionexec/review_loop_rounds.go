package actionexec

import (
	"context"
	"errors"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/keychain"
	"github.com/CrossTerra/beacon/internal/supervisor"
)

// The review loop's rounds (phase 17): the build, the loop's own pull request, fresh reviews of
// each head, fix rounds, and the gates, which this build fakes at a fixed pass. Every run is a
// fresh agent.run child with no session continuation, approved only through the loop; every
// transition is a step committed before its effect.

// loopNext is the phase the engine enters next, at a pinned head, with the verdict that led there.
type loopNext struct {
	phase, head, verdict string
}

// loopRound is one run of a round: the step it records and the template its child is filled from.
type loopRound struct {
	phase   string
	round   int64
	head    string // the pinned head the step records
	role    string // builder or reviewer
	path    string // builder.prompt or templates.<name>
	values  map[string]string
	data    map[string]approval.LoopPromptData
	verdict string // the step's verdict word; its head is the pinned head when set
	fresh   bool   // a retry: never reuse the step's finished child
}

var loopRunReasons = map[string]string{
	"build":  "Review loop build.",
	"review": "Review loop review.",
	"fix":    "Review loop fix round.",
}

// rounds advances a prepared loop until it ends, holds or pauses, from the phase its journal
// records. Each phase returns the next one; a resumed loop continues the recorded phase at its
// recorded head.
func (r *loopRun) rounds(ctx context.Context) (loopStop, error) {
	if err := r.reload(); err != nil {
		return loopStop{}, err
	}
	next := loopNext{phase: r.state.Phase, head: r.state.Head, verdict: r.state.Verdict}
	if next.phase == "prepare" {
		next = loopNext{phase: "build"}
	}
	for {
		if r.state.Waiting == approval.LoopWaitingMerge {
			return loopStop{}, nil
		}
		var stop loopStop
		var err error
		switch next.phase {
		case "build":
			next, stop, err = r.build(ctx)
		case "open_pr":
			next, stop, err = r.openPR(ctx, next.head)
		case "review":
			next, stop, err = r.review(ctx, next.head)
		case "fix":
			next, stop, err = r.fix(ctx, next.head, next.verdict)
		case "gates":
			return r.gates(ctx, next.head, next.verdict)
		default:
			return loopStop{}, nil // a phase a later build adds: hold
		}
		if stop.stopped() || err != nil {
			return stop, err
		}
		if err := r.reload(); err != nil {
			return loopStop{}, err
		}
	}
}

// reload reads the loop's state again; a loop no longer running under this grant is gone.
func (r *loopRun) reload() error {
	v, _, err := r.e.journal.Get(r.id, r.h.now())
	if err != nil {
		return err
	}
	if v.Status != approval.LoopRunning || v.Frozen == nil || v.Frozen.Version != r.grant || v.LoopState == nil {
		return errLoopGone
	}
	r.state = v.LoopState
	return nil
}

func (r *loopRun) param(key string) string { s, _ := r.f.Params[key].(string); return s }

func (r *loopRun) cap(key string) int64 {
	caps, _ := r.f.Params["caps"].(approval.Object)
	n, _ := caps[key].(int64)
	return n
}

func (r *loopRun) creates() bool { _, ok := r.f.Params["create"]; return ok }

// prBound reports whether the loop has a pull request: from the statement, or its own create.
func (r *loopRun) prBound() bool { return !r.creates() || r.state.PRNode != "" }

// values are the plain placeholders, from the statement, the bound pull request and the loop.
func (r *loopRun) values(head, previous string, round int64) map[string]string {
	pr := ""
	if n, ok := r.f.Params["pr"].(int64); ok {
		pr = strconv.FormatInt(n, 10)
	} else if r.state.PR > 0 {
		pr = strconv.FormatInt(r.state.PR, 10)
	}
	return map[string]string{"repo": r.param("repo"), "pr": pr, "base": r.param("base"), "branch": r.param("branch"),
		"head": head, "previous_head": previous, "round": strconv.FormatInt(round, 10)}
}

// findings is the last readable review's report after line 1, as reviewer data.
func (r *loopRun) findings() map[string]approval.LoopPromptData {
	return map[string]approval.LoopPromptData{"findings": {Source: approval.LoopDataReviewer, Text: r.state.Findings}}
}

// build runs the builder from the commit its worktree's branch is at, then requires the branch it
// pushed to be a strict descendant of that commit.
func (r *loopRun) build(ctx context.Context) (loopNext, loopStop, error) {
	start := r.state.Head
	if r.state.Phase != "build" {
		var stop loopStop
		if start, stop = r.builderTip(); stop.stopped() {
			return loopNext{}, stop, nil
		}
	}
	// The remote head before the first build launch, or its absence: the build must advance past it
	// as well as past the local commit it starts from, so an unchanged remote is never a push.
	if !r.state.BuildFromRead {
		from, stop, err := r.currentHead(ctx)
		if stop.stopped() || err != nil {
			return loopNext{}, stop, err
		}
		if err := r.e.journal.RecordLoopBuildFrom(r.id, r.grant, from, r.h.now()); err != nil {
			return loopNext{}, loopStop{}, journalGone(err)
		}
		if err := r.reload(); err != nil {
			return loopNext{}, loopStop{}, err
		}
	}
	if _, stop, err := r.runRound(ctx, loopRound{phase: "build", head: start, role: "builder", path: "builder.prompt",
		values: r.values(start, "", 0)}); stop.stopped() || err != nil {
		return loopNext{}, stop, err
	}
	head, stop, err := r.pushed(ctx, "build_pushed_nothing", start, r.state.BuildFrom)
	if stop.stopped() || err != nil {
		return loopNext{}, stop, err
	}
	if !r.prBound() {
		return loopNext{phase: "open_pr", head: head}, loopStop{}, nil
	}
	return loopNext{phase: "review", head: head}, loopStop{}, nil
}

// builderTip is the commit the builder worktree's branch is at, read with Beacon's own reader; the
// worktree must be on the statement's branch.
func (r *loopRun) builderTip() (string, loopStop) {
	name, _ := approval.ReviewLoopWorktree(r.f.Params, "builder")
	pin, err := r.pinWorktree(name)
	if err != nil {
		return "", loopStop{reason: "worktree_failed"}
	}
	defer pin.Close()
	branch := r.param("branch")
	head, err := pin.Branch()
	tip, ok, tipErr := pin.BranchCommit(branch)
	if err != nil || tipErr != nil || !ok || head != branch || !sha40.MatchString(tip) {
		return "", loopStop{reason: "worktree_failed"}
	}
	return tip, loopStop{}
}

// review runs a fresh review of head in the reviewer worktree detached there, and acts on its
// verdict: one retry of an unreadable answer, a stop on a second one or on a verdict for another
// head, a fix round or the gates.
func (r *loopRun) review(ctx context.Context, head string) (loopNext, loopStop, error) {
	round := loopRound{phase: "review", round: r.state.Round, head: head, role: "reviewer", path: "templates.review",
		values: r.values(head, r.state.VerdictHead, r.state.Round), data: r.findings(), verdict: r.state.Verdict}
	for {
		child, stop, err := r.runRound(ctx, round)
		if stop.stopped() || err != nil {
			return loopNext{}, stop, err
		}
		if err := r.reload(); err != nil {
			return loopNext{}, loopStop{}, err
		}
		if review := r.state.Review; review == nil || review.Child != child.ID {
			// The run finished without a parse: an unreadable answer.
			if err := r.e.journal.RecordLoopReview(r.id, r.grant, approval.LoopReview{Child: child.ID, Pin: head, Unreadable: true}, r.h.now()); err != nil {
				return loopNext{}, loopStop{}, journalGone(err)
			}
			if err := r.reload(); err != nil {
				return loopNext{}, loopStop{}, err
			}
		}
		review := r.state.Review
		switch {
		case review.Unreadable && r.state.Unreadable >= 2:
			return loopNext{}, loopStop{reason: "verdict_unreadable"}, nil
		case review.Unreadable:
			round.fresh = true // one retry: a new review run of the same head
			continue
		case review.Mismatched():
			return loopNext{}, loopStop{reason: "verdict_head_mismatch"}, nil
		}
		spent := r.state.Round >= r.cap("review_rounds")
		switch review.Verdict {
		case "request_changes":
			if spent {
				return loopNext{}, loopStop{reason: "cap_review_rounds"}, nil
			}
			return loopNext{phase: "fix", head: head, verdict: review.Verdict}, loopStop{}, nil
		case "approve_with_nits":
			nits := r.param("fix_nits")
			if !spent && (nits == "always" || nits == "first_round" && r.state.Reviews == 1) {
				return loopNext{phase: "fix", head: head, verdict: review.Verdict}, loopStop{}, nil
			}
		}
		return loopNext{phase: "gates", head: head, verdict: review.Verdict}, loopStop{}, nil
	}
}

// fix runs a builder round on the reviewed head with the review's findings, then requires a new
// head that is a strict descendant of it.
func (r *loopRun) fix(ctx context.Context, head, verdict string) (loopNext, loopStop, error) {
	n := r.state.Round
	if r.state.Phase != "fix" || r.state.Head != head {
		n++
	}
	if verdict == "" {
		verdict = r.state.Verdict
	}
	if _, stop, err := r.runRound(ctx, loopRound{phase: "fix", round: n, head: head, role: "builder", path: "templates.fix",
		values: r.values(head, head, n), data: r.findings(), verdict: verdict}); stop.stopped() || err != nil {
		return loopNext{}, stop, err
	}
	next, stop, err := r.pushed(ctx, "fix_pushed_nothing", head)
	if stop.stopped() || err != nil {
		return loopNext{}, stop, err
	}
	return loopNext{phase: "review", head: next}, loopStop{}, nil
}

// gates checks every identity and the head again before accepting the gates' verdict, which this
// build fakes at a fixed pass, and again before ending approved. With include the loop then holds:
// this build makes no merge.
func (r *loopRun) gates(ctx context.Context, head, verdict string) (loopStop, error) {
	if verdict == "" {
		verdict = r.state.Verdict
	}
	if stop, err := r.checkHead(ctx, head); stop.stopped() || err != nil {
		return stop, err
	}
	if r.e.gates != nil {
		if stop, err := r.e.gates(ctx, head); stop.stopped() || err != nil {
			return stop, err
		}
	}
	if r.state.Phase != "gates" || r.state.Head != head {
		step := approval.LoopStep{Phase: "gates", Round: r.state.Round, Head: head, Verdict: verdict, VerdictHead: head}
		if err := r.e.journal.RecordLoopStep(r.id, r.grant, step, r.h.now()); err != nil {
			return loopStop{}, journalGone(err)
		}
	}
	if merge, _ := r.f.Params["merge"].(approval.Object); merge["mode"] == "include" {
		return loopStop{}, journalGone(r.e.journal.HoldLoop(r.id, r.grant, approval.LoopWaitingMerge, r.h.now()))
	}
	if stop, err := r.checkHead(ctx, head); stop.stopped() || err != nil {
		return stop, err
	}
	err := r.e.journal.EndLoop(r.id, r.grant, approval.LoopEnd{Outcome: "approved", Head: head}, r.h.now())
	if err != nil {
		return loopStop{}, journalGone(err)
	}
	return loopStop{}, nil
}

// currentHead checks every identity and reads the head: the pull request's, or before the loop's
// own pull request exists, the branch's ("" when it does not exist).
func (r *loopRun) currentHead(ctx context.Context) (string, loopStop, error) {
	if stop, err := r.checkIdentities(ctx); stop.stopped() || err != nil {
		return "", stop, err
	}
	if r.prBound() {
		return r.seen.head, loopStop{}, nil
	}
	head, err := loopRead(r, ctx, func(ctx context.Context) (string, error) { return r.h.github.branchHead(ctx, r.f.Params) }, "head_missing")
	if refusalIs(err, "head_missing") {
		return "", loopStop{}, nil
	}
	return head, loopStop{}, err
}

// checkHead requires the head to be the pin: between runs, a moved head stops the loop.
func (r *loopRun) checkHead(ctx context.Context, pin string) (loopStop, error) {
	head, stop, err := r.currentHead(ctx)
	if stop.stopped() || err != nil {
		return stop, err
	}
	if head != pin {
		return loopStop{reason: "head_moved_externally"}, nil
	}
	return loopStop{}, nil
}

// pushed reads the head after a builder round and requires a strict descendant of each pin ("" is
// no pin), by GitHub's comparison: a round that pushed nothing stops the loop with nothing, any
// other history with history_rewritten.
func (r *loopRun) pushed(ctx context.Context, nothing string, pins ...string) (string, loopStop, error) {
	head, stop, err := r.currentHead(ctx)
	if stop.stopped() || err != nil {
		return "", stop, err
	}
	if head == "" || slices.Contains(pins, head) {
		return "", loopStop{reason: nothing}, nil
	}
	for _, pin := range pins {
		if pin == "" {
			continue
		}
		status, err := loopRead(r, ctx, func(ctx context.Context) (string, error) { return r.h.github.compare(ctx, r.f.Params, pin, head) }, "not_found")
		switch {
		case refusalIs(err, "not_found"):
			return "", loopStop{reason: "history_rewritten"}, nil
		case err != nil:
			return "", loopStop{}, err
		case status == "identical":
			return "", loopStop{reason: nothing}, nil
		case status != "ahead":
			return "", loopStop{reason: "history_rewritten"}, nil
		}
	}
	return head, loopStop{}, nil
}

func refusalIs(err error, code string) bool {
	var refused approval.Refusal
	return errors.As(err, &refused) && refused.Code == code
}

// loopRead runs a GitHub read, again every 30 seconds until the deadline while it is unavailable.
// A refusal with one of the definite codes is returned at once.
func loopRead[T any](r *loopRun, ctx context.Context, read func(context.Context) (T, error), definite ...string) (T, error) {
	deadline, _ := time.Parse(time.RFC3339Nano, r.param("deadline"))
	for {
		v, err := read(ctx)
		var refused approval.Refusal
		if err == nil || errors.As(err, &refused) && slices.Contains(definite, refused.Code) {
			return v, err
		}
		if ctx.Err() != nil {
			return v, ctx.Err()
		}
		if !r.h.now().Add(loopReadRetry).Before(deadline) || !r.e.wait(ctx, loopReadRetry) {
			return v, errLoopPaused
		}
	}
}

// runRound returns the finished run of a round: the step's own child when the loop already
// recorded this step (a resumed loop, whose children a restart left settled), or a fresh run.
// Nothing is ever relaunched: a step child that did not finish stops the loop. A restart that
// catches a child before it settles stops the loop at the restart itself (DEC-108).
func (r *loopRun) runRound(ctx context.Context, round loopRound) (approval.View, loopStop, error) {
	current := ""
	if !round.fresh && r.state.Phase == round.phase && r.state.Round == round.round && r.state.Head == round.head && len(r.state.StepChildren) == 1 {
		current = r.state.StepChildren[0]
	}
	if current != "" {
		v, _, err := r.e.journal.Get(current, r.h.now())
		if err != nil {
			return approval.View{}, loopStop{}, err
		}
		if v.Status == "executed" && v.RunnerState != approval.RunnerClosed {
			if v, err = r.waitRun(ctx, current); err != nil {
				return approval.View{}, loopStop{}, err
			}
		}
		if loopRunFinished(v) {
			return v, loopStop{}, nil
		}
		return approval.View{}, r.failure(v, round.role), nil
	}
	child, stop, err := r.newRun(ctx, round)
	if stop.stopped() || err != nil {
		return approval.View{}, stop, err
	}
	if stop, err := r.launch(ctx, child, round); stop.stopped() || err != nil {
		return approval.View{}, stop, err
	}
	v, err := r.waitRun(ctx, child.ID)
	if err != nil {
		return approval.View{}, loopStop{}, err
	}
	if loopRunFinished(v) {
		return v, loopStop{}, nil
	}
	return approval.View{}, r.failure(v, round.role), nil
}

func loopRunFinished(v approval.View) bool {
	return v.Status == "executed" && v.RunnerState == approval.RunnerClosed && v.RunOutcome.Kind == approval.RunnerFinished
}

// failure is the stop for a run that did not finish. A provider refusal of a model that has not yet
// finished a run in this loop is model_unavailable; anything else is run_failed with Beacon's code.
func (r *loopRun) failure(v approval.View, role string) loopStop {
	code := v.RunOutcome.Error
	switch {
	case v.Status == "outcome_unknown":
		code = "launch_unconfirmed"
	case v.Status != "executed" && v.Outcome != nil:
		code = v.Outcome.Error
	}
	if code == approval.ReviewLoopModelUnavailable && !r.modelUsed(role) {
		return loopStop{reason: "model_unavailable"}
	}
	if code == "" {
		code = "failed"
	}
	return loopStop{reason: "run_failed", code: code}
}

// modelUsed reports whether a run of role's model has finished in this loop.
func (r *loopRun) modelUsed(role string) bool {
	name, _ := approval.ReviewLoopWorktree(r.f.Params, role)
	for _, id := range r.state.Children {
		v, _, err := r.e.journal.Get(id, r.h.now())
		if err == nil && v.Type == approval.Run && v.Params["worktree"] == name && v.RunOutcome.Kind == approval.RunnerFinished {
			return true
		}
	}
	return false
}

// newRun makes the round's child and commits its step before any effect: the run cap, the pinned
// head for every round but the build, then the prompt filled once from the approved template with
// the frozen limits appended, recorded verbatim on the child.
func (r *loopRun) newRun(ctx context.Context, round loopRound) (approval.Proposal, loopStop, error) {
	if r.state.Runs >= r.cap("runs") {
		return approval.Proposal{}, loopStop{reason: "cap_runs"}, nil
	}
	if round.phase != "build" {
		if stop, err := r.checkHead(ctx, round.head); stop.stopped() || err != nil {
			return approval.Proposal{}, stop, err
		}
	}
	prompt, err := approval.ReviewLoopPrompt(r.f.Params, round.path, *r.f.Limits, round.values, round.data)
	if err != nil {
		return approval.Proposal{}, loopStop{reason: "run_failed", code: "prompt_unavailable"}, nil
	}
	name, _ := approval.ReviewLoopWorktree(r.f.Params, round.role)
	child, err := r.e.journal.AddLoopChild(r.id, r.grant, approval.Request{Type: approval.Run, Reason: loopRunReasons[round.phase],
		Params: approval.Object{"checkout": r.param("checkout"), "worktree": name, "model": approval.ReviewLoopModel(r.f.Params, round.role),
			"prompt": prompt}}, r.h.now())
	if err != nil {
		return approval.Proposal{}, loopStop{}, journalGone(err)
	}
	step := approval.LoopStep{Phase: round.phase, Round: round.round, Head: round.head, Children: []string{child.ID}}
	if round.verdict != "" {
		step.Verdict, step.VerdictHead = round.verdict, round.head
		if round.phase == "review" {
			step.VerdictHead = r.state.VerdictHead // the last verdict, carried to the next review
		}
	}
	if err := r.e.journal.RecordLoopStep(r.id, r.grant, step, r.h.now()); err != nil {
		return approval.Proposal{}, loopStop{}, journalGone(err)
	}
	return child, loopStop{}, r.reload()
}

// launch approves a run child through the loop and launches it. A review first detaches the
// reviewer worktree at the pinned head under its directory claim, which binds to the child without
// release. Every identity is checked again before the launch.
func (r *loopRun) launch(ctx context.Context, child approval.Proposal, round loopRound) (loopStop, error) {
	if round.phase != "build" {
		// Every identity check from here to the launch, including those before each Git command of
		// the reviewer's detach, also requires the remote head to still be the pin.
		r.pin = round.head
		defer func() { r.pin = "" }()
	}
	owner, want := "", r.param("branch")
	if round.role == "reviewer" {
		hold, stop, err := r.detachReviewer(ctx, round.head)
		if stop.stopped() || err != nil {
			return stop, err
		}
		defer r.dropHold(hold)
		owner, want = r.id, "detached:"+round.head
	}
	if stop, err := r.checkIdentities(ctx); stop.stopped() || err != nil {
		return stop, err
	}
	resolved, err := r.h.runs.resolve(ctx, child, owner)
	if err != nil {
		return runRefusal(err), nil
	}
	defer resolved.Pin.Close()
	pin, _ := resolved.Pin.(*supervisor.Directory)
	if pin == nil || resolved.Destination["branch"] != want {
		return loopStop{reason: "worktree_failed"}, nil
	}
	f, err := approval.Freeze(child, resolved.Binding, "")
	if err != nil {
		return loopStop{}, err
	}
	if err := r.e.journal.ApproveLoopChild(f, r.grant, r.h.now()); err != nil {
		return loopStop{}, journalGone(err)
	}
	release := func() {}
	if owner != "" {
		err = r.h.runs.bindClaim(&f, pin, owner)
	} else {
		release, err = r.h.runs.Reserve(&f, pin)
	}
	if err != nil {
		return runRefusal(err), nil
	}
	defer release()
	if _, err := r.e.journal.Start(child.ID, r.h.now()); err != nil {
		return loopStop{}, journalGone(err)
	}
	v, _, err := r.e.journal.Get(child.ID, r.h.now())
	if err != nil {
		return loopStop{}, err
	}
	r.h.runs.onFinish(child.ID, r.finisher(child.ID, round))
	if err := r.e.launch(ctx, v); err != nil {
		// A launch that returned before recording anything is failed here, unclaimed.
		_ = r.e.journal.FailUnclaimed(child.ID, approval.Result{ConfirmedBy: "pre_dispatch", Error: "launch_failed"}, r.h.now())
	}
	return loopStop{}, nil
}

// runRefusal maps a refused run approval to the loop's stop.
func runRefusal(err error) loopStop {
	var refused approval.Refusal
	if !errors.As(err, &refused) {
		return loopStop{reason: "worktree_failed"}
	}
	switch refused.Code {
	case approval.ReviewLoopModelUnavailable:
		return loopStop{reason: "model_unavailable"}
	case "checkout_busy", "supervisor_not_ready", "opencode_missing", "opencode_unsafe":
		return loopStop{reason: "run_failed", code: refused.Code}
	}
	return loopStop{reason: "worktree_failed"}
}

// finisher is the loop's read of its run's outcome before it is recorded: a provider refusal is
// recorded as a model_unavailable failure, even after exit 0, and a review's verdict is parsed
// from the uncapped final message.
func (r *loopRun) finisher(child string, round loopRound) runFinish {
	return func(event approval.RunnerEvent, message string, refused bool) approval.RunnerEvent {
		if refused {
			// A recognised refusal is terminal whatever the exit code: the run never counts as finished.
			return approval.RunnerEvent{Kind: approval.RunnerFailed, Error: approval.ReviewLoopModelUnavailable, Text: event.Text,
				SpendUSD: event.SpendUSD, SessionID: event.SessionID}
		}
		if round.role == "reviewer" && event.Kind == approval.RunnerFinished {
			review := approval.ParseReviewLoopReport(message, round.head, nil)
			review.Child = child
			_ = r.e.journal.RecordLoopReview(r.id, r.grant, review, r.h.now())
		}
		return event
	}
}

// waitRun waits until a launched run is closed or failed. A loop that ends while it waits (its
// deadline) stops the run.
func (r *loopRun) waitRun(ctx context.Context, id string) (approval.View, error) {
	for {
		v, changed, err := r.e.journal.Get(id, r.h.now())
		if err != nil {
			return approval.View{}, err
		}
		switch v.Status {
		case "executed":
			if v.RunnerState == approval.RunnerClosed {
				return v, nil
			}
		case "started":
		default:
			return v, nil
		}
		if !r.e.journal.LoopLive(r.id, r.grant, r.h.now()) {
			_ = r.e.stopRun(id)
			return approval.View{}, errLoopGone
		}
		t := time.NewTimer(time.Minute)
		select {
		case <-ctx.Done():
			t.Stop()
			if !r.e.journal.LoopLive(r.id, r.grant, r.h.now()) {
				_ = r.e.stopRun(id) // the deadline passed while the run worked
			}
			return approval.View{}, ctx.Err()
		case <-changed:
		case <-t.C:
		}
		t.Stop()
	}
}

// dropHold releases the reviewer claim once its review settled; a claim bound to a launched run
// is the run's, and the release leaves it.
func (r *loopRun) dropHold(hold *reviewerHold) {
	r.e.mu.Lock()
	if r.e.holds[r.id] == hold {
		delete(r.e.holds, r.id)
	}
	r.e.mu.Unlock()
	hold.release()
}

// openPR opens the loop's pull request through the github.pr.create handler, with its adoption,
// read-back and recovery bypassed: the PR is bound only from a successful response to the loop's
// own POST carrying the node ID, and any other outcome stops the loop with pr_not_created.
func (r *loopRun) openPR(ctx context.Context, head string) (loopNext, loopStop, error) {
	switch {
	case r.state.PRNode != "":
		return loopNext{phase: "review", head: head}, loopStop{}, nil
	case r.state.PRCreateClaimed, r.h.github.pr == nil:
		return loopNext{}, loopStop{reason: "pr_not_created"}, nil
	}
	if r.state.Phase == "open_pr" && len(r.state.StepChildren) == 1 {
		return loopNext{}, loopStop{reason: "pr_not_created"}, nil // a create is never retried
	}
	if stop, err := r.checkHead(ctx, head); stop.stopped() || err != nil {
		return loopNext{}, stop, err
	}
	create, _ := r.f.Params["create"].(approval.Object)
	child, err := r.e.journal.AddLoopChild(r.id, r.grant, approval.Request{Type: approval.PRCreate, Reason: "Review loop pull request.",
		Params: approval.Object{"repo": r.param("repo"), "head": r.param("branch"), "head_sha": head, "base": r.param("base"),
			"title": create["title"], "body": create["body"], "draft": false}}, r.h.now())
	if err != nil {
		return loopNext{}, loopStop{}, journalGone(err)
	}
	step := approval.LoopStep{Phase: "open_pr", Head: head, Children: []string{child.ID}}
	if err := r.e.journal.RecordLoopStep(r.id, r.grant, step, r.h.now()); err != nil {
		return loopNext{}, loopStop{}, journalGone(err)
	}
	resolved, err := loopRead(r, ctx, func(ctx context.Context) (approval.Resolved, error) { return r.h.github.pr.Resolve(ctx, child) },
		"pr_exists", "head_moved", "head_missing", "repository_not_configured", "repository_changed", "base_missing", "account_mismatch", "not_a_user")
	switch {
	case refusalIs(err, "head_moved"), refusalIs(err, "head_missing"):
		return loopNext{}, loopStop{reason: "head_moved_externally"}, nil
	case refusalIs(err, "account_mismatch"), refusalIs(err, "not_a_user"), refusalIs(err, "repository_changed"):
		return loopNext{}, loopStop{reason: "identity_changed"}, nil
	case errors.Is(err, errLoopPaused), errors.Is(err, context.Canceled):
		return loopNext{}, loopStop{}, err
	case err != nil:
		return loopNext{}, loopStop{reason: "pr_not_created"}, nil
	}
	f, err := approval.Freeze(child, resolved.Binding, "")
	if err != nil {
		return loopNext{}, loopStop{}, err
	}
	if err := r.e.journal.ApproveLoopChild(f, r.grant, r.h.now()); err != nil {
		return loopNext{}, loopStop{}, journalGone(err)
	}
	if _, err := r.e.journal.Start(child.ID, r.h.now()); err != nil {
		return loopNext{}, loopStop{}, journalGone(err)
	}
	v, _, err := r.e.journal.Get(child.ID, r.h.now())
	if err != nil {
		return loopNext{}, loopStop{}, err
	}
	// The dispatch check before the write: every identity, then the head again.
	if stop, err := r.checkHead(ctx, head); stop.stopped() || err != nil {
		_ = stopBeforeDispatch(r.e.journal, child.ID, r.h.now())
		return loopNext{}, stop, err
	}
	_, err = r.h.github.pr.runLoop(ctx, r.e.journal, v, r.e.writeToken(r.id, r.grant, r.h.now()))
	r.e.dropToken(r.id) // the loop's only write is this attempt, whatever its outcome
	if err != nil {
		if refusalIs(err, "account_mismatch") || refusalIs(err, "not_a_user") || refusalIs(err, "repository_changed") {
			return loopNext{}, loopStop{reason: "identity_changed"}, nil
		}
		if errors.Is(err, context.Canceled) {
			return loopNext{}, loopStop{}, err
		}
		return loopNext{}, loopStop{reason: "pr_not_created"}, nil
	}
	return loopNext{phase: "review", head: head}, loopStop{}, nil
}

// heldToken is a loop's write token in its own locked page, with the watcher that erases it.
type heldToken struct {
	locked   *keychain.LockedSecret
	deadline time.Time     // the grant's fixed deadline
	done     chan struct{} // closed when the page is erased
	once     sync.Once
}

// holdToken keeps a loop's write token in a locked page until its create attempt. It installs the
// page only while the loop's grant is live, before its fixed deadline and before the service began
// shutting down, under the lock Cancel loop erases it under, so a cancel either finds and erases
// the page or makes the install refuse. A watcher armed against that fixed deadline and the
// shutdown signal erases the page the moment either fires, whatever the engine is doing then.
func (e *loopEngine) holdToken(id string, grant int64, write keychain.Secret, deadline time.Time) {
	if write.Empty() {
		return
	}
	locked, err := write.LockedCopy()
	if err != nil {
		return // the loop's GitHub write then fails before dispatch
	}
	held := &heldToken{locked: locked, deadline: deadline, done: make(chan struct{})}
	e.mu.Lock()
	if e.shuttingDown() || !e.now().Before(deadline) || !e.journal.LoopLive(id, grant, e.now()) {
		e.mu.Unlock()
		e.erase(id, held)
		return
	}
	previous := e.tokens[id]
	e.tokens[id] = held
	remaining := deadline.Sub(e.now()) // from the fixed deadline, after the copy and the checks
	e.mu.Unlock()
	if previous != nil {
		e.erase(id, previous)
	}
	go func() {
		t := time.NewTimer(remaining)
		defer t.Stop()
		select {
		case <-t.C:
		case <-e.shutdown:
		case <-held.done:
		}
		e.erase(id, held)
	}()
}

// shuttingDown reports whether the service began shutting down.
func (e *loopEngine) shuttingDown() bool {
	select {
	case <-e.shutdown:
		return true
	default:
		return false
	}
}

// writeToken is a copy of the loop's write token for its one write, while the loop's grant is
// live, before its deadline and before shutdown began, and the page has not been erased; empty
// otherwise. The caller clears the copy.
func (e *loopEngine) writeToken(id string, grant int64, at time.Time) keychain.Secret {
	if !e.journal.LoopLive(id, grant, at) {
		e.dropToken(id)
		return keychain.Secret{}
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if held := e.tokens[id]; held != nil && !e.shuttingDown() && e.now().Before(held.deadline) {
		return held.locked.DispatchCopy()
	}
	return keychain.Secret{}
}

// dropToken erases a loop's write token.
func (e *loopEngine) dropToken(id string) {
	e.mu.Lock()
	held := e.tokens[id]
	e.mu.Unlock()
	if held != nil {
		e.erase(id, held)
	}
}

// erase clears one held page, under the lock writeToken copies it under, and ends its watcher.
func (e *loopEngine) erase(id string, held *heldToken) {
	e.mu.Lock()
	if e.tokens[id] == held {
		delete(e.tokens, id)
	}
	held.locked.Clear()
	e.mu.Unlock()
	held.once.Do(func() { close(held.done) })
}
