package actionexec

import (
	"context"
	"errors"
	"slices"
	"strconv"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/supervisor"
)

// The review loop's rounds (phase 17): the build, fresh reviews of each head, fix rounds, and
// the gate rounds of review_loop_gates.go. Every run is a fresh agent.run child with no session
// continuation, approved only through the loop; every transition is a step committed before its
// effect.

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
	verdict string   // the step's verdict word; its head is the pinned head when set
	fresh   bool     // a retry: never reuse the step's finished child
	threads []string // the Bugbot thread IDs the child is given: a review answers them, a gate-fix round lists them
	// before, when set, prepares the round just before a fresh child is made for it.
	before func(*loopRound) (loopStop, error)
}

var loopRunReasons = map[string]string{
	"build":  "Review loop build.",
	"review": "Review loop review.",
	"fix":    "Review loop fix round.",
	"gates":  "Review loop gate round.",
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
		case "review":
			next, stop, err = r.review(ctx, next.head)
		case "fix":
			next, stop, err = r.fix(ctx, next.head, next.verdict)
		case "gates":
			next, stop, err = r.gates(ctx, next.head, next.verdict)
			if next.phase == "" && !stop.stopped() && err == nil {
				return loopStop{}, nil // ended approved, or holds
			}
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

// values are the plain placeholders, from the statement and the loop.
func (r *loopRun) values(head, previous string, round int64) map[string]string {
	pr, _ := r.f.Params["pr"].(int64)
	return map[string]string{"repo": r.param("repo"), "pr": strconv.FormatInt(pr, 10), "base": r.param("base"), "branch": r.param("branch"),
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
	if r.state.Phase != "review" || r.state.Head != head {
		// The first review of a head waits for Bugbot on it.
		if stop, err := r.bugbotWait(ctx, head); stop.stopped() || err != nil {
			return loopNext{}, stop, err
		}
	}
	// Every fresh review child, a retry and one after a restart included, is given the head's open
	// threads as they are now, and answers exactly those.
	round.before = func(round *loopRound) (loopStop, error) {
		delete(round.data, "threads")
		round.threads = nil
		if !r.usesPlaceholder(round.path, "threads") {
			return loopStop{}, nil
		}
		threads, stop, err := r.reviewThreads(ctx, head)
		if stop.stopped() || err != nil {
			return stop, err
		}
		if len(threads) != 0 {
			round.data["threads"] = threadsData(threads)
			round.threads = threadIDs(threads)
		}
		return loopStop{}, nil
	}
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
		// This build resolves no Bugbot thread: a supplied thread the review marked FIXED stops
		// the loop as soon as the review is read, before a fix round or the gates, whether or not
		// the thread is still open when they would run.
		for _, state := range review.Threads {
			if state == "FIXED" {
				return loopNext{}, loopStop{reason: "bugbot_resolution_unavailable"}, nil
			}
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

// currentHead checks every identity and reads the pull request's head with them.
func (r *loopRun) currentHead(ctx context.Context) (string, loopStop, error) {
	if stop, err := r.checkIdentities(ctx); stop.stopped() || err != nil {
		return "", stop, err
	}
	return r.seen.head, loopStop{}, nil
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
	if round.before != nil {
		if stop, err := round.before(&round); stop.stopped() || err != nil {
			return approval.View{}, stop, err
		}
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
	prompt, cut, err := approval.ReviewLoopPromptCut(r.f.Params, round.path, *r.f.Limits, round.values, round.data)
	if err != nil {
		return approval.Proposal{}, loopStop{reason: "run_failed", code: "prompt_unavailable"}, nil
	}
	if len(round.threads) != 0 && slices.Contains(cut, "threads") {
		// A child is never given some of the threads, nor answers or lists one it was not shown.
		return approval.Proposal{}, loopThreadsOverLimit, nil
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
			review := approval.ParseReviewLoopReport(message, round.head, round.threads)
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
