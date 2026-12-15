package approval

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

var loopCredential = []byte("fixture-assertion")

// runningLoop records a loop from loopRequest (changed by change) and approves it with one
// assertion, returning the proposal and its grant.
func runningLoop(t *testing.T, j *Journal, change func(*Request)) (Proposal, int64) {
	t.Helper()
	r := loopRequest()
	if change != nil {
		change(&r)
	}
	p, err := j.Add(r, PeerLabel{}, t0)
	must(t, err)
	must(t, j.ApproveAll([]Frozen{freezeLoop(t, p, "", "")}, loopCredential, nil, t0))
	v, _, err := j.Get(p.ID, t0)
	must(t, err)
	if v.Status != LoopRunning {
		t.Fatalf("approved loop is %s", v.Status)
	}
	return v.Proposal, v.Frozen.Version
}

// loopChildRun is a build child's request, as the engine makes it.
func loopChildRun(Proposal) Request {
	return loopChildRequests()[0]
}

// loopChildRequests are a build run, an include merge and a PR creation, in that order.
func loopChildRequests() []Request {
	return []Request{
		{Type: Run, Reason: "Review loop build round.", Params: Object{"checkout": "beacon", "worktree": "loop-builder",
			"model": "anthropic/claude-sonnet#high", "prompt": "Build the brief on feature/loop at " + loopCreate + "."}},
		{Type: Merge, Reason: "Review loop merge.", Params: Object{"repo": "example/beacon", "number": int64(42), "base": "main",
			"head": loopFixed, "method": "squash", "when_ready": true, "deadline": timestamp(t0.Add(6 * time.Hour))}},
		{Type: PRCreate, Reason: "Review loop pull request.", Params: Object{"repo": "example/beacon", "head": "feature/loop",
			"head_sha": loopCreate, "base": "main", "title": "Add the fixture feature", "body": "", "draft": false}},
	}
}

var (
	loopMergeBinding = Binding{Origin: "https://api.github.com", Account: "github:user:1",
		Destination: Object{"repository_id": int64(1), "pr": int64(42), "base": "main"}}
	loopRunBinding = Binding{Account: "linux:user:fixture", Destination: Object{"checkout_id": "vol:1/inode:3", "branch": "feature/loop"}}
	loopReady      = MergeGates{"head_verified", "checks_passed_or_skipped", "no_changes_requested", "bugbot_check_successful",
		"no_unresolved_bugbot_threads", "clean"}
)

// startedLoopRun adds a build child, approves it through the loop and starts it.
func startedLoopRun(t *testing.T, j *Journal, loop Proposal, grant int64) Proposal {
	t.Helper()
	run, err := j.AddLoopChild(loop.ID, grant, loopChildRun(loop), t0)
	must(t, err)
	f, err := Freeze(run, loopRunBinding, "")
	must(t, err)
	must(t, j.ApproveLoopChild(f, grant, t0))
	_, err = j.Start(run.ID, t0)
	must(t, err)
	return run
}

// waitingLoopMerge adds an include merge child and approves it through the loop: it waits.
func waitingLoopMerge(t *testing.T, j *Journal, loop Proposal, grant int64) (Proposal, int64) {
	t.Helper()
	merge, err := j.AddLoopChild(loop.ID, grant, loopChildRequests()[1], t0)
	must(t, err)
	f, err := Freeze(merge, loopMergeBinding, "")
	must(t, err)
	must(t, j.ApproveLoopChild(f, grant, t0))
	v, _, err := j.Get(merge.ID, t0)
	must(t, err)
	if v.Status != "waiting" {
		t.Fatalf("include merge is %s", v.Status)
	}
	return merge, f.Version
}

func reopen(t *testing.T, j *Journal, dir string, at time.Time) *Journal {
	t.Helper()
	must(t, j.Close())
	return open(t, dir, at)
}

func loopView(t *testing.T, j *Journal, id string, at time.Time) View {
	t.Helper()
	v, _, err := j.Get(id, at)
	must(t, err)
	return v
}

func TestReviewLoopEngineFramesReplay(t *testing.T) {
	dir := scratch(t)
	j := open(t, dir, t0)
	loop, grant := runningLoop(t, j, nil)
	must(t, j.RecordLoopStep(loop.ID, grant, LoopStep{Phase: "prepare"}, t0))
	must(t, j.RecordLoopWorktree(loop.ID, grant, "builder", LoopWorktree{State: "creating"}, t0))
	if err := j.RecordLoopWorktree(loop.ID, grant, "builder", LoopWorktree{State: "creating"}, t0); !errors.Is(err, ErrTransition) {
		t.Fatalf("a worktree was recorded as creating twice: %v", err)
	}
	j = reopen(t, j, dir, t0)
	if v := loopView(t, j, loop.ID, t0); v.LoopState.Worktrees["builder"].State != "creating" {
		t.Fatalf("replay lost the creating mark: %+v", v.LoopState)
	}

	dir = scratch(t)
	j = open(t, dir, t0)
	loop, grant = runningLoop(t, j, nil)
	must(t, j.RecordLoopStep(loop.ID, grant, LoopStep{Phase: "prepare"}, t0))
	must(t, j.RecordLoopWorktree(loop.ID, grant, "builder", LoopWorktree{State: "creating"}, t0))
	if err := j.RecordLoopWorktree(loop.ID, grant, "reviewer", LoopWorktree{State: "creating"}, t0); !errors.Is(err, ErrTransition) {
		t.Fatal("an existing worktree was recorded as created by the loop")
	}
	if err := j.RecordLoopWorktree(loop.ID, grant, "builder", LoopWorktree{State: "created", Identity: "not an identity"}, t0); !errors.Is(err, ErrTransition) {
		t.Fatal("a created worktree was recorded without its identity")
	}
	j = reopen(t, j, dir, t0)
	if err := j.RecordLoopWorktree(loop.ID, grant, "builder", LoopWorktree{State: "created", Identity: "vol:1/inode:9"}, t0); !errors.Is(err, ErrTransition) {
		t.Fatalf("a restarted loop recorded a worktree under its old grant: %v", err)
	}
	if v := loopView(t, j, loop.ID, t0); v.Status != "needs_reapproval" || v.LoopState.Phase != "prepare" ||
		v.LoopState.Worktrees["builder"] != (LoopWorktree{State: "creating"}) {
		t.Fatalf("replay: %s %+v", v.Status, v.LoopState)
	}
	for name, e := range map[string]frame{
		"a step on a loop that is not running": {Kind: "loop_step", ID: loop.ID, Loop: &loopFrame{Step: &LoopStep{Phase: "build"}}},
		"an unknown phase":                     {Kind: "loop_step", ID: loop.ID, Loop: &loopFrame{Step: &LoopStep{Phase: "deploy"}}},
		"an end with a reason it may not have": {Kind: "loop_ended", ID: loop.ID, Loop: &loopFrame{End: &LoopEnd{Outcome: "merged", Reason: "declined"}}},
		"a loop payload on another kind":       {Kind: "withdrawn", ID: loop.ID, Loop: &loopFrame{Waiting: LoopWaitingBuild}},
	} {
		t.Run(name, func(t *testing.T) {
			copied := scratch(t)
			copyJournal(t, dir, copied)
			c := open(t, copied, t0)
			e.Seq, e.Nonce, e.At = c.lastSeq+1, nonce(), t0.UnixMilli()
			must(t, appendFrame(c.file, e))
			must(t, c.Close())
			if r, err := OpenJournal(copied, t0, ""); err == nil {
				r.Close()
				t.Fatal("replay accepted the frame")
			}
		})
	}
}

// A restart gives needs_reapproval, keeps the statement, counters, head and deadline, and starts
// nothing until a fresh assertion over the same statement. An unresolved PR create stops the
// loop with pr_not_created and offers no reapproval.
func TestReviewLoopRestartNeedsReapproval(t *testing.T) {
	dir := scratch(t)
	j := open(t, dir, t0)
	j.SetSignalRecordActions([]Action{ReviewLoop})
	loop, grant := runningLoop(t, j, nil)
	// A run that finished before the restart has settled: the loop can resume after it.
	finished := launchedLoopRun(t, j, loop, grant, "build", loopHead)
	must(t, j.RecordRunner(finished.ID, RunnerEvent{Kind: RunnerFinished, Text: "Pushed."}, t0))
	before := loopView(t, j, loop.ID, t0)

	j = reopen(t, j, dir, t0.Add(time.Minute))
	v := loopView(t, j, loop.ID, t0.Add(time.Minute))
	if v.Status != "needs_reapproval" || !v.Approvable() || v.LoopState.Head != loopHead || v.LoopState.Phase != "build" ||
		!v.ExpiresAt.Equal(before.ExpiresAt) || v.Frozen.Hash != before.Frozen.Hash || v.LoopState.Runs != 1 {
		t.Fatalf("after restart: %s %+v", v.Status, v.LoopState)
	}
	if _, err := j.AddLoopChild(loop.ID, grant, loopChildRun(loop), t0.Add(time.Minute)); !errors.Is(err, ErrTransition) {
		t.Fatalf("a loop that needs reapproval made a child: %v", err)
	}
	if err := j.ClaimLoopGit(loop.ID, grant, t0.Add(time.Minute)); !errors.Is(err, ErrTransition) {
		t.Fatal("a loop that needs reapproval claimed a Git command")
	}

	// The reapproval is exactly the persisted statement at the current version.
	persisted := *v.Frozen
	next, err := ReapproveReviewLoop(v.Proposal, persisted)
	must(t, err)
	next, err = next.WithDirectories(*persisted.Directories)
	must(t, err)
	extended := cloneFrozen(next)
	extended.Params["deadline"] = timestamp(t0.Add(20 * time.Hour))
	if err := j.ApproveAll([]Frozen{extended}, loopCredential, nil, t0.Add(time.Minute)); !errors.Is(err, ErrStale) {
		t.Fatalf("a reapproval extended the deadline: %v", err)
	}
	must(t, j.ApproveAll([]Frozen{next}, loopCredential, nil, t0.Add(time.Minute)))
	v = loopView(t, j, loop.ID, t0.Add(time.Minute))
	if v.Status != LoopRunning || v.Frozen.Version <= grant || v.Frozen.Hash != before.Frozen.Hash || v.LoopState.Head != loopHead {
		t.Fatalf("after reapproval: %s %+v", v.Status, v.LoopState)
	}
	if err := j.ClaimLoopGit(loop.ID, grant, t0.Add(time.Minute)); !errors.Is(err, ErrTransition) {
		t.Fatal("the old grant was restored")
	}
	must(t, j.ClaimLoopGit(loop.ID, v.Frozen.Version, t0.Add(time.Minute)))

	// A restart that catches a child the loop made before it settled (made, approved, started,
	// launched or unconfirmed) stops the loop for the person: nothing is continued or relaunched.
	for name, child := range map[string]func(*Journal, Proposal, int64) string{
		"made": func(j *Journal, loop Proposal, grant int64) string {
			p, err := j.AddLoopChild(loop.ID, grant, loopChildRun(loop), t0)
			must(t, err)
			return p.ID
		},
		"approved": func(j *Journal, loop Proposal, grant int64) string {
			p, err := j.AddLoopChild(loop.ID, grant, loopChildRun(loop), t0)
			must(t, err)
			f, err := Freeze(p, loopRunBinding, "")
			must(t, err)
			must(t, j.ApproveLoopChild(f, grant, t0))
			return p.ID
		},
		"started before its permit": func(j *Journal, loop Proposal, grant int64) string {
			return startedLoopRun(t, j, loop, grant).ID
		},
		"launched": func(j *Journal, loop Proposal, grant int64) string {
			return launchedLoopRun(t, j, loop, grant, "build", loopHead).ID
		},
		"launch unconfirmed": func(j *Journal, loop Proposal, grant int64) string {
			run := startedLoopRun(t, j, loop, grant)
			_, err := j.ClaimRunDispatch(run.ID, 42, t0)
			must(t, err)
			must(t, j.Unknown(run.ID, "launch_unconfirmed", t0))
			return run.ID
		},
	} {
		t.Run(name, func(t *testing.T) {
			dir := scratch(t)
			j := open(t, dir, t0)
			loop, grant := runningLoop(t, j, nil)
			id := child(j, loop, grant)
			j = reopen(t, j, dir, t0.Add(time.Minute))
			v := loopView(t, j, loop.ID, t0.Add(time.Minute))
			if v.Status != LoopEnded || v.LoopState.Reason != "run_failed" || v.LoopState.Error != LoopInterrupted || v.Approvable() {
				t.Fatalf("after restart: %s %+v", v.Status, v.LoopState)
			}
			if _, err := j.ClaimRunDispatch(id, 42, t0.Add(time.Minute)); !errors.Is(err, ErrTransition) {
				t.Fatal("a run from before the restart claimed its permit")
			}
		})
	}

	t.Run("unresolved PR create", func(t *testing.T) {
		dir := scratch(t)
		j := open(t, dir, t0)
		loop, grant := runningLoop(t, j, func(r *Request) {
			delete(r.Params, "pr")
			r.Params["create"] = Object{"title": "Add the fixture feature", "body": ""}
			r.Params["merge"] = Object{"mode": "off"}
		})
		pr, err := j.AddLoopChild(loop.ID, grant, loopChildRequests()[2], t0)
		must(t, err)
		f, err := Freeze(pr, Binding{Origin: "https://api.github.com", Account: "fixture-writer",
			Destination: Object{"head": "feature/loop", "base": "main", "repository_id": int64(1001)}}, "")
		must(t, err)
		must(t, j.ApproveLoopChild(f, grant, t0))
		_, err = j.Start(pr.ID, t0)
		must(t, err)
		must(t, j.ClaimLoopPRCreate(pr.ID, t0))
		j = reopen(t, j, dir, t0.Add(time.Minute))
		v := loopView(t, j, loop.ID, t0.Add(time.Minute))
		if v.Status != LoopEnded || v.LoopState.Outcome != "stopped" || v.LoopState.Reason != "pr_not_created" || v.Approvable() || v.LoopState.PRNode != "" {
			t.Fatalf("an unresolved create: %s %+v", v.Status, v.LoopState)
		}
		if pending, _ := j.Pending(t0.Add(time.Minute)); slices.ContainsFunc(pending, func(p Proposal) bool { return p.ID == loop.ID }) {
			t.Fatal("a loop stopped by an unresolved create was offered for reapproval")
		}
	})
	t.Run("created PR is bound only from the loop's own reply", func(t *testing.T) {
		dir := scratch(t)
		j := open(t, dir, t0)
		loop, grant := runningLoop(t, j, func(r *Request) {
			delete(r.Params, "pr")
			r.Params["create"] = Object{"title": "Add the fixture feature", "body": ""}
			r.Params["merge"] = Object{"mode": "off"}
		})
		pr, err := j.AddLoopChild(loop.ID, grant, loopChildRequests()[2], t0)
		must(t, err)
		f, err := Freeze(pr, Binding{Origin: "https://api.github.com", Account: "fixture-writer",
			Destination: Object{"head": "feature/loop", "base": "main", "repository_id": int64(1001)}}, "")
		must(t, err)
		must(t, j.ApproveLoopChild(f, grant, t0))
		_, err = j.Start(pr.ID, t0)
		must(t, err)
		receipt := Result{ConfirmedBy: "reply", Native: "github:pr:example/beacon#42", Text: PRCreated}
		if err := j.RecordLoopPRCreated(pr.ID, 42, "PR_kwDOFixture42", receipt, t0); !errors.Is(err, ErrTransition) {
			t.Fatal("a PR was bound without the loop's own claim")
		}
		must(t, j.ClaimLoopPRCreate(pr.ID, t0))
		for name, bad := range map[string]Result{
			"read back":    {ConfirmedBy: "read_back", Native: receipt.Native, Text: PRFound},
			"another PR":   {ConfirmedBy: "reply", Native: "github:pr:example/beacon#43", Text: PRCreated},
			"a failure":    {ConfirmedBy: "reply", Error: "rejected"},
			"another repo": {ConfirmedBy: "reply", Native: "github:pr:example/other#42", Text: PRCreated},
		} {
			if err := j.RecordLoopPRCreated(pr.ID, 42, "PR_kwDOFixture42", bad, t0); err == nil {
				t.Fatalf("bound with %s", name)
			}
		}
		before := scratch(t)
		copyJournal(t, dir, before)
		must(t, j.RecordLoopPRCreated(pr.ID, 42, "PR_kwDOFixture42", receipt, t0))
		j = reopen(t, j, dir, t0.Add(time.Minute))
		if v := loopView(t, j, loop.ID, t0.Add(time.Minute)); v.Status != "needs_reapproval" || v.LoopState.PR != 42 || v.LoopState.PRNode != "PR_kwDOFixture42" {
			t.Fatalf("a bound create: %s %+v", v.Status, v.LoopState)
		}
		// The binding and the child's 201 receipt are one frame: the child is never left unknown.
		if c := loopView(t, j, pr.ID, t0.Add(time.Minute)); c.Status != "executed" || c.Outcome == nil || c.Outcome.Native != receipt.Native {
			t.Fatalf("the create child after a restart: %s %+v", c.Status, c.Outcome)
		}
		// A binding recorded as a local fact on its own is refused on replay.
		c, err := os.OpenFile(filepath.Join(before, journalName), os.O_WRONLY|os.O_APPEND, 0o600)
		must(t, err)
		must(t, appendFrame(c, frame{Kind: "loop_local", ID: loop.ID, At: t0.UnixMilli(), Loop: &loopFrame{PR: 42, PRNode: "PR_kwDOFixture42", Child: pr.ID}}))
		must(t, c.Close())
		if r, err := OpenJournal(before, t0, ""); err == nil {
			r.Close()
			t.Fatal("replay accepted a PR binding without the child's result")
		}
	})
	t.Run("a 201 after the loop ended is recorded as a fact", func(t *testing.T) {
		for _, end := range []string{"cancelled", "expired"} {
			dir := scratch(t)
			j := open(t, dir, t0)
			loop, grant := runningLoop(t, j, func(r *Request) {
				delete(r.Params, "pr")
				r.Params["create"] = Object{"title": "Add the fixture feature", "body": ""}
				r.Params["merge"] = Object{"mode": "off"}
			})
			pr, err := j.AddLoopChild(loop.ID, grant, loopChildRequests()[2], t0)
			must(t, err)
			f, err := Freeze(pr, Binding{Origin: "https://api.github.com", Account: "fixture-writer",
				Destination: Object{"head": "feature/loop", "base": "main", "repository_id": int64(1001)}}, "")
			must(t, err)
			must(t, j.ApproveLoopChild(f, grant, t0))
			_, err = j.Start(pr.ID, t0)
			must(t, err)
			must(t, j.ClaimLoopPRCreate(pr.ID, t0))
			at := t0.Add(time.Minute)
			if end == "cancelled" {
				_, err = j.CancelLoop(loop.ID, at)
				must(t, err)
			} else {
				at = t0.Add(13 * time.Hour)
				loopView(t, j, loop.ID, at) // the sweep ends it at its deadline
			}
			receipt := Result{ConfirmedBy: "reply", Native: "github:pr:example/beacon#42", Text: PRCreated}
			must(t, j.RecordLoopPRCreated(pr.ID, 42, "PR_kwDOFixture42", receipt, at))
			j = reopen(t, j, dir, at)
			v := loopView(t, j, loop.ID, at)
			if v.Status != LoopEnded || v.LoopState.PRNode != "PR_kwDOFixture42" || v.LoopState.PR != 42 || v.Approvable() {
				t.Fatalf("%s: %s %+v", end, v.Status, v.LoopState)
			}
			if c := loopView(t, j, pr.ID, at); c.Status != "executed" || c.Outcome.Native != receipt.Native {
				t.Fatalf("%s: the create child is %s", end, c.Status)
			}
			if _, err := j.AddLoopChild(loop.ID, grant, loopChildRun(loop), at); !errors.Is(err, ErrTransition) {
				t.Fatalf("%s: the ended loop made a child: %v", end, err)
			}
		}
	})
	t.Run("deadline passed while stopped", func(t *testing.T) {
		dir := scratch(t)
		j := open(t, dir, t0)
		loop, _ := runningLoop(t, j, nil)
		j = reopen(t, j, dir, t0.Add(13*time.Hour))
		if v := loopView(t, j, loop.ID, t0.Add(13*time.Hour)); v.Status != LoopEnded || v.LoopState.Outcome != "expired" || v.LoopState.Reason != "deadline" {
			t.Fatalf("past the deadline: %s %+v", v.Status, v.LoopState)
		}
	})
}

// A resume never extends the deadline or changes caps or models, and only the first freeze
// accepts a model edit.
func TestReviewLoopResumeKeepsBounds(t *testing.T) {
	dir := scratch(t)
	j := open(t, dir, t0)
	loop, _ := runningLoop(t, j, nil)
	j = reopen(t, j, dir, t0)
	v := loopView(t, j, loop.ID, t0)
	next, err := ReapproveReviewLoop(v.Proposal, *v.Frozen)
	must(t, err)
	next, err = next.WithDirectories(*v.Frozen.Directories)
	must(t, err)
	for name, change := range map[string]func(*Frozen){
		"caps":    func(f *Frozen) { f.Params["caps"].(Object)["runs"] = int64(20) },
		"model":   func(f *Frozen) { f.Params["reviewer"].(Object)["model"] = "google/gemini-2.5-pro" },
		"limits":  func(f *Frozen) { f.Limits = &ReviewLoopLimits{Builder: "x", Review: "y"} },
		"account": func(f *Frozen) { f.Destination["write_account"] = int64(7) },
		"dirs": func(f *Frozen) {
			f.Directories = &ReviewLoopDirectories{Checkout: "vol:9/inode:9", Root: "vol:9/inode:8"}
		},
	} {
		changed := cloneFrozen(next)
		change(&changed)
		if err := j.ApproveAll([]Frozen{changed}, loopCredential, nil, t0); !errors.Is(err, ErrStale) {
			t.Errorf("%s: a changed reapproval: %v", name, err)
		}
	}
	if _, err := FreezeReviewLoop(v.Proposal, v.Frozen.Binding, *v.Frozen.Limits, "google/gemini-2.5-pro", ""); !errors.Is(err, ErrTransition) {
		t.Fatalf("a model edit at reapproval: %v", err)
	}
	must(t, j.ApproveAll([]Frozen{next}, loopCredential, nil, t0))
	if after := loopView(t, j, loop.ID, t0); !after.ExpiresAt.Equal(v.ExpiresAt) || after.Frozen.Params["deadline"] != v.Frozen.Params["deadline"] {
		t.Fatal("a resume moved the deadline")
	}
}

// Loop children are never offered by DEC-89's restart resume; the loop's reapproval is their
// only resume.
func TestResumeOffersSkipLoopChildren(t *testing.T) {
	f := &resumeFixture{t: t, dir: scratch(t)}
	f.j = open(t, f.dir, t0)
	loop, grant := runningLoop(t, f.j, nil)
	child := startedLoopRun(t, f.j, loop, grant)
	_, err := f.j.ClaimRunDispatch(child.ID, 42, t0)
	must(t, err)
	must(t, f.j.SetResult(child.ID, Result{ConfirmedBy: "reply"}, t0))
	stopped := RunnerEvent{Kind: RunnerFailed, Error: RunStoppedAtQuit, Restart: true, SessionID: resumeSession}
	f.end(child, stopped, t0)
	ordinary := f.launch("other", "", "vol:1/inode:7", t0)
	f.end(ordinary, stopped, t0)
	f.restart(t0)
	runs, err := f.j.InterruptedRuns()
	must(t, err)
	if len(runs) != 1 || runs[0].RunnerID != ordinary.RunnerID {
		t.Fatalf("resume offers: %+v", runs)
	}
	if _, err := f.j.AddResume(InterruptedRun{RunnerID: child.RunnerID, Checkout: "beacon", Worktree: "loop-builder",
		Model: "anthropic/claude-sonnet#high", CheckoutID: "vol:1/inode:3", EndedAt: t0}, t0); !errors.Is(err, ErrTransition) {
		t.Fatalf("a loop child's run was proposed for resumption: %v", err)
	}
}

// A child cannot be approved individually and claims dispatch only while the loop grant it was
// approved under is live, including an include merge waiting through a restart.
func TestReviewLoopChildNeedsLiveParent(t *testing.T) {
	dir := scratch(t)
	j := open(t, dir, t0)
	loop, grant := runningLoop(t, j, nil)
	if _, err := j.AddLoopChild(loop.ID, grant+1, loopChildRun(loop), t0); !errors.Is(err, ErrTransition) {
		t.Fatalf("a child was made under another grant: %v", err)
	}
	pendingRun, err := j.AddLoopChild(loop.ID, grant, loopChildRun(loop), t0)
	must(t, err)
	f, err := Freeze(pendingRun, loopRunBinding, "")
	must(t, err)
	if err := j.ApproveAll([]Frozen{f}, loopCredential, nil, t0); !errors.Is(err, ErrTransition) {
		t.Fatalf("a loop child was approved individually: %v", err)
	}
	if pending, _ := j.Pending(t0); slices.ContainsFunc(pending, func(p Proposal) bool { return p.Loop != "" }) {
		t.Fatal("a loop child is listed for individual review")
	}
	if err := j.Decline(pendingRun.ID, "", t0); !errors.Is(err, ErrTransition) {
		t.Fatal("a loop child was declined on its own")
	}
	if _, err := j.Withdraw(pendingRun.ID, "", t0); !errors.Is(err, ErrTransition) {
		t.Fatal("a loop child was withdrawn on its own")
	}
	if err := j.ApproveLoopChild(f, grant+1, t0); !errors.Is(err, ErrTransition) {
		t.Fatalf("a child was approved under another grant: %v", err)
	}
	// A restart would stop a loop with that unsettled child; continue with a loop whose only child
	// is a waiting include merge, which a restart leaves needing reapproval with its loop.
	_, err = j.CancelLoop(loop.ID, t0)
	must(t, err)
	loop, grant = runningLoop(t, j, nil)
	merge, mergeGrant := waitingLoopMerge(t, j, loop, grant)

	j = reopen(t, j, dir, t0)
	if v := loopView(t, j, merge.ID, t0); v.Status != "needs_reapproval" || v.IndividuallyApprovable() {
		t.Fatalf("include merge after restart: %s", v.Status)
	}
	v := loopView(t, j, loop.ID, t0)
	next, err := ReapproveReviewLoop(v.Proposal, *v.Frozen)
	must(t, err)
	next, err = next.WithDirectories(*v.Frozen.Directories)
	must(t, err)
	must(t, j.ApproveAll([]Frozen{next}, loopCredential, nil, t0))
	if err := j.ClaimReadyMerge(merge.ID, mergeGrant, loopReady, t0); !errors.Is(err, ErrTransition) {
		t.Fatalf("a merge from before the restart claimed under the reapproved loop: %v", err)
	}
	mf, err := Freeze(loopView(t, j, merge.ID, t0).Proposal, loopMergeBinding, "")
	must(t, err)
	if err := j.ApproveAll([]Frozen{mf}, loopCredential, nil, t0); !errors.Is(err, ErrTransition) {
		t.Fatalf("a loop merge was reapproved individually: %v", err)
	}

	// Under the new grant a fresh merge waits and may claim; Cancel loop ends that.
	loop = loopView(t, j, loop.ID, t0).Proposal
	newGrant := loopView(t, j, loop.ID, t0).Frozen.Version
	fresh, freshGrant := waitingLoopMerge(t, j, loop, newGrant)
	_, err = j.CancelLoop(loop.ID, t0)
	must(t, err)
	if err := j.ClaimReadyMerge(fresh.ID, freshGrant, loopReady, t0); !errors.Is(err, ErrTransition) {
		t.Fatalf("a merge claimed after Cancel loop: %v", err)
	}
	if c := loopView(t, j, fresh.ID, t0); c.Status != "declined" {
		t.Fatalf("an unstarted include merge is %s after Cancel loop", c.Status)
	}

	t.Run("replay refuses a child approval under a dead grant", func(t *testing.T) {
		copied := scratch(t)
		dir := scratch(t)
		j := open(t, dir, t0)
		loop, grant := runningLoop(t, j, nil)
		run, err := j.AddLoopChild(loop.ID, grant, loopChildRun(loop), t0)
		must(t, err)
		f, err := Freeze(run, loopRunBinding, "")
		must(t, err)
		_, err = j.CancelLoop(loop.ID, t0)
		must(t, err)
		must(t, j.Close())
		copyJournal(t, dir, copied)
		c := open(t, copied, t0)
		must(t, appendFrame(c.file, frame{Kind: "approved", ID: run.ID, Seq: c.lastSeq + 1, Nonce: nonce(), At: t0.UnixMilli(), Frozen: &f, LoopGrant: grant}))
		must(t, c.Close())
		if r, err := OpenJournal(copied, t0, ""); err == nil {
			r.Close()
			t.Fatal("replay accepted a child approval after its loop ended")
		}
	})
}

// Cancel loop and a child claim serialize on the journal lock: a claim either fails or happened
// before the cancel, and then the cancel reports the run to stop or leaves the started merge.
func TestReviewLoopCancelRacesClaim(t *testing.T) {
	for i := 0; i < 20; i++ {
		j := open(t, scratch(t), t0)
		loop, grant := runningLoop(t, j, nil)
		run := startedLoopRun(t, j, loop, grant)
		merge, mergeGrant := waitingLoopMerge(t, j, loop, grant)
		var wg sync.WaitGroup
		var claimErr, mergeErr, cancelErr error
		var cancelled CancelledLoop
		wg.Add(3)
		go func() { defer wg.Done(); _, claimErr = j.ClaimRunDispatch(run.ID, 42, t0) }()
		go func() { defer wg.Done(); mergeErr = j.ClaimReadyMerge(merge.ID, mergeGrant, loopReady, t0) }()
		go func() { defer wg.Done(); cancelled, cancelErr = j.CancelLoop(loop.ID, t0) }()
		wg.Wait()
		must(t, cancelErr)
		if (claimErr == nil) != slices.Contains(cancelled.Runs, run.ID) {
			t.Fatalf("run claim %v, cancel reported runs %v", claimErr, cancelled.Runs)
		}
		status := loopView(t, j, merge.ID, t0).Status
		if mergeErr == nil && status != "started" || mergeErr != nil && status != "declined" {
			t.Fatalf("merge claim %v, merge %s", mergeErr, status)
		}
		if _, err := j.ClaimRunDispatch(run.ID, 43, t0); err == nil {
			t.Fatal("a claim succeeded after Cancel loop")
		}
		must(t, j.Close())
	}
}

func TestReviewLoopCancel(t *testing.T) {
	j := open(t, scratch(t), t0)
	j.SetSignalRecordActions([]Action{ReviewLoop})
	loop, grant := runningLoop(t, j, nil)
	must(t, j.RecordLoopStep(loop.ID, grant, LoopStep{Phase: "build", Head: loopHead}, t0))
	if err := j.Decline(loop.ID, "", t0); !errors.Is(err, ErrTransition) {
		t.Fatal("a running loop was declined as a proposal")
	}
	run := startedLoopRun(t, j, loop, grant)
	_, err := j.ClaimRunDispatch(run.ID, 42, t0)
	must(t, err)
	must(t, j.SetResult(run.ID, Result{ConfirmedBy: "reply"}, t0))
	must(t, j.RecordRunner(run.ID, RunnerEvent{Kind: RunnerWorking}, t0))
	waiting, _ := waitingLoopMerge(t, j, loop, grant)
	started, startedGrant := waitingLoopMerge(t, j, loop, grant)
	must(t, j.ClaimReadyMerge(started.ID, startedGrant, loopReady, t0))
	cancelled, err := j.CancelLoop(loop.ID, t0)
	must(t, err)
	if !slices.Equal(cancelled.Runs, []string{run.ID}) {
		t.Fatalf("runs to stop: %v", cancelled.Runs)
	}
	v := loopView(t, j, loop.ID, t0)
	if v.Status != LoopEnded || v.LoopState.Outcome != "declined" || v.LoopState.Reason != "declined" || v.LoopState.Head != loopHead {
		t.Fatalf("cancelled loop: %s %+v", v.Status, v.LoopState)
	}
	if s := loopView(t, j, waiting.ID, t0).Status; s != "declined" {
		t.Fatalf("an unstarted include merge is %s", s)
	}
	if s := loopView(t, j, started.ID, t0).Status; s != "started" {
		t.Fatalf("a started merge was undone: %s", s)
	}
	if _, err := j.CancelLoop(loop.ID, t0); !errors.Is(err, ErrTransition) {
		t.Fatal("a loop was cancelled twice")
	}
	if !slices.ContainsFunc(v.LoopChildren, func(c LoopChildStatus) bool { return c.ID == started.ID && c.Status == "started" }) {
		t.Fatalf("children: %+v", v.LoopChildren)
	}
	// The loop needing reapproval can be cancelled too.
	dir := scratch(t)
	j = open(t, dir, t0)
	loop, _ = runningLoop(t, j, nil)
	j = reopen(t, j, dir, t0)
	_, err = j.CancelLoop(loop.ID, t0)
	must(t, err)
	if v := loopView(t, j, loop.ID, t0); v.Status != LoopEnded || v.LoopState.Outcome != "declined" {
		t.Fatalf("cancel after restart: %s", v.Status)
	}
}

// At most the configured number of loops are active, one per pull request and one per worktree.
func TestReviewLoopConcurrency(t *testing.T) {
	dir := scratch(t)
	j := open(t, dir, t0)
	j.SetActiveLoopLimit(2)
	other := func(pr int64, branch, builder, reviewer string) func(*Request) {
		return func(r *Request) {
			r.Params["pr"], r.Params["branch"] = pr, branch
			r.Params["builder"].(Object)["worktree"] = builder
			r.Params["reviewer"].(Object)["worktree"] = reviewer
		}
	}
	first, _ := runningLoop(t, j, nil)
	approve := func(change func(*Request)) error {
		r := loopRequest()
		change(&r)
		p, err := j.Add(r, PeerLabel{}, t0)
		must(t, err)
		return j.ApproveAll([]Frozen{freezeLoop(t, p, "", "")}, loopCredential, nil, t0)
	}
	for name, tc := range map[string]struct {
		change func(*Request)
		code   string
	}{
		"same pull request":     {other(42, "feature/other", "b2", "r2"), "loop_busy"},
		"same branch":           {other(43, "feature/loop", "b2", "r2"), "loop_busy"},
		"same builder worktree": {other(43, "feature/other", "loop-builder", "r2"), "loop_busy"},
		"worktree crossed":      {other(43, "feature/other", "b2", "loop-builder"), "loop_busy"},
	} {
		if err := approve(tc.change); !refusedWith(err, tc.code) {
			t.Errorf("%s: %v", name, err)
		}
	}
	must(t, approve(other(43, "feature/two", "b2", "r2")))
	if err := approve(other(44, "feature/three", "b3", "r3")); !refusedWith(err, "loop_limit") {
		t.Fatalf("a third loop: %v", err)
	}
	if err := j.LoopCapacity(NormalizeReviewLoopParams(loopRequest().Params, t0), nil); !refusedWith(err, "loop_busy") {
		t.Fatalf("intake capacity: %v", err)
	}
	// Another checkout name that shares the worktree root holds the same worktree; a different root
	// does not; and a directory another loop holds is held under any name.
	alias := NormalizeReviewLoopParams(loopRequest().Params, t0)
	alias["pr"], alias["branch"], alias["checkout"] = int64(45), "feature/four", "beacon-alias"
	alias["builder"].(Object)["worktree"], alias["reviewer"].(Object)["worktree"] = "b2", "r4"
	if err := j.LoopCapacity(alias, &ReviewLoopDirectories{Checkout: "vol:7/inode:7", Root: "vol:1/inode:5"}); !refusedWith(err, "loop_busy") {
		t.Fatalf("another checkout sharing the worktree root: %v", err)
	}
	if err := j.LoopCapacity(alias, &ReviewLoopDirectories{Checkout: "vol:7/inode:7", Root: "vol:9/inode:9"}); !refusedWith(err, "loop_limit") {
		t.Fatalf("a different worktree root with the same name: %v", err)
	}
	held := loopView(t, j, first.ID, t0).Frozen.Directories.Reviewer
	same := NormalizeReviewLoopParams(loopRequest().Params, t0)
	same["pr"], same["branch"] = int64(45), "feature/four"
	same["builder"].(Object)["worktree"], same["reviewer"].(Object)["worktree"] = "b4", "another-name"
	if err := j.LoopCapacity(same, &ReviewLoopDirectories{Checkout: "vol:7/inode:7", Root: "vol:9/inode:9", Reviewer: held}); !refusedWith(err, "loop_busy") {
		t.Fatalf("a held worktree directory under another name: %v", err)
	}
	// A loop that needs reapproval still holds its place; an ended loop frees it.
	j = reopen(t, j, dir, t0)
	j.SetActiveLoopLimit(2)
	if err := approve(other(44, "feature/three", "b3", "r3")); !refusedWith(err, "loop_limit") {
		t.Fatalf("loops needing reapproval did not count: %v", err)
	}
	_, err := j.CancelLoop(first.ID, t0)
	must(t, err)
	must(t, approve(other(44, "feature/three", "b3", "r3")))
}

func refusedWith(err error, code string) bool {
	var r Refusal
	return errors.As(err, &r) && r.Code == code
}

// Signal can only remove availability: forged loop records, claims of a loop, resume or verdict,
// and a capability that appears or is withdrawn mid-loop change no loop state.
func TestHostileSignalReviewLoop(t *testing.T) {
	j := open(t, scratch(t), t0)
	j.SetSignalRecordActions([]Action{ReviewLoop})
	loop, grant := runningLoop(t, j, nil)
	server := signalFake(t, "review_loop_records")
	full := allCapabilities(t)
	withdrawn := full
	withdrawn.Names = slices.DeleteFunc(slices.Clone(full.Names), func(n string) bool { return n == "records.review_loop" })
	gate := func(c SignalCapabilities) context.Context {
		return (CapabilityPolicy{Gate: func() SignalCapabilities { return c }}).Context(t.Context())
	}
	result, err := j.Drain(gate(full), loopWho, server.transport)
	must(t, err)
	if result.Sent != 2 {
		t.Fatalf("sent %+v", result)
	}
	before := loopView(t, j, loop.ID, t0)
	// The capability is withdrawn mid-loop: steps still commit and wait to be delivered.
	must(t, j.RecordLoopStep(loop.ID, grant, LoopStep{Phase: "prepare"}, t0))
	result, err = j.Drain(gate(withdrawn), loopWho, server.transport)
	must(t, err)
	if result.Sent != 0 || j.DeliveryStatus().Waiting != 1 {
		t.Fatalf("withdrawn capability: %+v", result)
	}
	// Forged loop records from Signal are not an input: nothing in the journal reads them, and a
	// Signal answer cannot advance, resume or end the loop.
	server.mu.Lock()
	server.stored = append(server.stored, []byte(`{"type":"app.loop.ended","metadata":{"proposal":"`+loop.ID+`","outcome":"merged"}}`),
		[]byte(`{"type":"app.action.approved","metadata":{"proposal":"`+loop.ID+`","via":"loop"}}`))
	server.mu.Unlock()
	result, err = j.Drain(gate(full), loopWho, server.transport)
	must(t, err)
	if result.Sent != 1 {
		t.Fatalf("records did not drain in order once the capability returned: %+v", result)
	}
	after := loopView(t, j, loop.ID, t0)
	if after.Status != LoopRunning || after.Frozen.Version != before.Frozen.Version || after.LoopState.Phase != "prepare" ||
		after.LoopState.Outcome != "" || after.LoopState.Verdict != "" {
		t.Fatalf("Signal changed the loop: %s %+v", after.Status, after.LoopState)
	}
	must(t, j.ClaimLoopGit(loop.ID, grant, t0))
}

// The status view carries fixed codes and IDs only.
func TestReviewLoopStatusView(t *testing.T) {
	j := open(t, scratch(t), t0)
	loop, grant := runningLoop(t, j, nil)
	run := startedLoopRun(t, j, loop, grant)
	must(t, j.RecordLoopStep(loop.ID, grant, LoopStep{Phase: "build", Round: 0, Head: loopHead, Children: []string{run.ID}}, t0))
	v := loopView(t, j, loop.ID, t0)
	if len(v.LoopChildren) != 1 || v.LoopChildren[0] != (LoopChildStatus{Type: Run, ID: run.ID, Status: "started", RunnerID: run.RunnerID}) {
		t.Fatalf("children: %+v", v.LoopChildren)
	}
	loops, err := j.RecentLoops(t0, 24*time.Hour)
	must(t, err)
	if len(loops) != 1 || loops[0].ID != loop.ID || loops[0].PR != 42 || loops[0].Phase != "build" || loops[0].NeedsYou {
		t.Fatalf("loops: %+v", loops)
	}
	_, err = j.CancelLoop(loop.ID, t0)
	must(t, err)
	if loops, _ := j.RecentLoops(t0.Add(25*time.Hour), 24*time.Hour); len(loops) != 0 {
		t.Fatalf("an old ended loop is still listed: %+v", loops)
	}
	if strings.Contains(strings.Join(v.LoopState.Children, ""), "/") {
		t.Fatal("a path in the children")
	}
}

// createLoopPR is a create-mode loop with its PR child approved through it and started.
func createLoopPR(t *testing.T, j *Journal) (Proposal, Proposal) {
	t.Helper()
	loop, grant := runningLoop(t, j, func(r *Request) {
		delete(r.Params, "pr")
		r.Params["create"] = Object{"title": "Add the fixture feature", "body": ""}
		r.Params["merge"] = Object{"mode": "off"}
	})
	pr, err := j.AddLoopChild(loop.ID, grant, loopChildRequests()[2], t0)
	must(t, err)
	f, err := Freeze(pr, Binding{Origin: "https://api.github.com", Account: "fixture-writer",
		Destination: Object{"head": "feature/loop", "base": "main", "repository_id": int64(1001)}}, "")
	must(t, err)
	must(t, j.ApproveLoopChild(f, grant, t0))
	_, err = j.Start(pr.ID, t0)
	must(t, err)
	return loop, pr
}

// Every child claim checks the loop's deadline at its own time, before any sweep has recorded it,
// and replay applies the same rule to each start and permit frame.
func TestReviewLoopChildClaimsHonourTheDeadline(t *testing.T) {
	deadline := t0.Add(12 * time.Hour)
	j := open(t, scratch(t), t0)
	loop, grant := runningLoop(t, j, nil)
	run := startedLoopRun(t, j, loop, grant)
	if _, err := j.ClaimRunDispatch(run.ID, 42, deadline); !errors.Is(err, ErrTransition) {
		t.Fatalf("a run permit at the deadline: %v", err)
	}
	approved, err := j.AddLoopChild(loop.ID, grant, loopChildRun(loop), t0)
	must(t, err)
	f, err := Freeze(approved, loopRunBinding, "")
	must(t, err)
	must(t, j.ApproveLoopChild(f, grant, deadline.Add(-2*time.Minute)))
	if _, err := j.Start(approved.ID, deadline.Add(-time.Minute)); err != nil {
		t.Fatalf("a start before the deadline: %v", err)
	}
	if _, err := j.ClaimRunDispatch(approved.ID, 43, deadline.Add(time.Minute)); !errors.Is(err, ErrTransition) {
		t.Fatalf("a run permit after the deadline: %v", err)
	}
	if v := loopView(t, j, loop.ID, deadline.Add(time.Minute)); v.Status != LoopEnded || v.LoopState.Outcome != "expired" {
		t.Fatalf("loop: %s", v.Status)
	}

	t.Run("PR claim", func(t *testing.T) {
		j := open(t, scratch(t), t0)
		_, pr := createLoopPR(t, j)
		if err := j.ClaimLoopPRCreate(pr.ID, deadline); !errors.Is(err, ErrTransition) {
			t.Fatalf("a PR claim at the deadline: %v", err)
		}
	})
	t.Run("replay", func(t *testing.T) {
		for name, write := range map[string]func(j *Journal, run Proposal) frame{
			"start after the loop ended": func(j *Journal, run Proposal) frame {
				return frame{Kind: "started", ID: run.ID, Seq: j.lastSeq + 1, Nonce: nonce(), At: t0.UnixMilli()}
			},
			"start after the deadline": func(j *Journal, run Proposal) frame {
				return frame{Kind: "started", ID: run.ID, Seq: j.lastSeq + 1, Nonce: nonce(), At: deadline.UnixMilli()}
			},
		} {
			t.Run(name, func(t *testing.T) {
				dir := scratch(t)
				j := open(t, dir, t0)
				loop, grant := runningLoop(t, j, nil)
				run, err := j.AddLoopChild(loop.ID, grant, loopChildRun(loop), t0)
				must(t, err)
				f, err := Freeze(run, loopRunBinding, "")
				must(t, err)
				must(t, j.ApproveLoopChild(f, grant, t0))
				if name == "start after the loop ended" {
					_, err := j.CancelLoop(loop.ID, t0)
					must(t, err)
				}
				must(t, appendFrame(j.file, write(j, run)))
				must(t, j.Close())
				if r, err := OpenJournal(dir, t0, ""); err == nil {
					r.Close()
					t.Fatal("replay accepted the start")
				}
			})
		}
		for name, cancel := range map[string]bool{"permit after the loop ended": true, "permit after the deadline": false} {
			t.Run(name, func(t *testing.T) {
				dir := scratch(t)
				j := open(t, dir, t0)
				loop, grant := runningLoop(t, j, nil)
				run := startedLoopRun(t, j, loop, grant)
				at := deadline
				if cancel {
					_, err := j.CancelLoop(loop.ID, t0)
					must(t, err)
					at = t0
				}
				must(t, appendFrame(j.file, frame{Kind: "run_permit", ID: run.ID, PGID: 42, At: at.UnixMilli()}))
				must(t, j.Close())
				if r, err := OpenJournal(dir, t0, ""); err == nil {
					r.Close()
					t.Fatal("replay accepted the permit")
				}
			})
		}
	})
}

// A loop's PR creation claims only through the durable loop claim, and its unclear outcome is never
// settled by read-back, automatic or manual: the restart stops the loop with pr_not_created.
func TestReviewLoopPRCreateNeverReadBack(t *testing.T) {
	dir := scratch(t)
	j := open(t, dir, t0)
	loop, pr := createLoopPR(t, j)
	if j.ClaimDispatch(pr.ID) {
		t.Fatal("the generic claim dispatched a loop PR creation")
	}
	must(t, j.ClaimLoopPRCreate(pr.ID, t0))
	j = reopen(t, j, dir, t0)
	if v := loopView(t, j, pr.ID, t0); v.Status != "outcome_unknown" || v.ReadBackAllowed() {
		t.Fatalf("PR child after restart: %s", v.Status)
	}
	if slices.ContainsFunc(j.Unknowns(), func(v View) bool { return v.ID == pr.ID }) {
		t.Fatal("a loop PR creation was queued for read-back")
	}
	if err := j.SetResult(pr.ID, Result{ConfirmedBy: "read_back", Native: "github:pr:example/beacon#42", Text: PRCreated}, t0); !errors.Is(err, ErrTransition) {
		t.Fatalf("a read-back settled a loop PR creation: %v", err)
	}
	if v := loopView(t, j, loop.ID, t0); v.LoopState.Reason != "pr_not_created" {
		t.Fatalf("loop: %+v", v.LoopState)
	}
}

// Replay holds the loop's PR claim and its result to the rules the live journal holds them to:
// the claim names a started PR child of this loop under the loop's live grant before its deadline,
// and a read-back never settles the loop's PR creation.
func TestReviewLoopPRClaimReplay(t *testing.T) {
	deadline := t0.Add(12 * time.Hour)
	for name, tc := range map[string]struct {
		write func(j *Journal, loop, pr Proposal) frame
		ok    bool
	}{
		"the claim as committed live (control)": {func(j *Journal, loop, pr Proposal) frame {
			return frame{Kind: "loop_local", ID: loop.ID, At: t0.UnixMilli(), Loop: &loopFrame{PRClaimed: true, Child: pr.ID, Grant: j.states[pr.ID].loopGrant}}
		}, true},
		"a claim after the deadline": {func(j *Journal, loop, pr Proposal) frame {
			return frame{Kind: "loop_local", ID: loop.ID, At: deadline.UnixMilli(), Loop: &loopFrame{PRClaimed: true, Child: pr.ID, Grant: j.states[pr.ID].loopGrant}}
		}, false},
		"a claim naming no child": {func(j *Journal, loop, pr Proposal) frame {
			return frame{Kind: "loop_local", ID: loop.ID, At: t0.UnixMilli(), Loop: &loopFrame{PRClaimed: true}}
		}, false},
		"a claim under another grant": {func(j *Journal, loop, pr Proposal) frame {
			return frame{Kind: "loop_local", ID: loop.ID, At: t0.UnixMilli(), Loop: &loopFrame{PRClaimed: true, Child: pr.ID, Grant: j.states[pr.ID].loopGrant + 1}}
		}, false},
		"a claim naming the loop itself": {func(j *Journal, loop, pr Proposal) frame {
			return frame{Kind: "loop_local", ID: loop.ID, At: t0.UnixMilli(), Loop: &loopFrame{PRClaimed: true, Child: loop.ID, Grant: j.states[pr.ID].loopGrant}}
		}, false},
	} {
		t.Run(name, func(t *testing.T) {
			dir := scratch(t)
			j := open(t, dir, t0)
			loop, pr := createLoopPR(t, j)
			must(t, appendFrame(j.file, tc.write(j, loop, pr)))
			must(t, j.Close())
			r, err := OpenJournal(dir, t0, "")
			if tc.ok {
				must(t, err)
				defer r.Close()
				if v := loopView(t, r, loop.ID, t0); v.LoopState.Reason != "pr_not_created" {
					t.Fatalf("a replayed claim did not stop the loop at the restart: %+v", v.LoopState)
				}
				return
			}
			if err == nil {
				r.Close()
				t.Fatal("replay accepted the claim")
			}
		})
	}
	t.Run("a read-back result", func(t *testing.T) {
		dir := scratch(t)
		j := open(t, dir, t0)
		_, pr := createLoopPR(t, j)
		must(t, j.ClaimLoopPRCreate(pr.ID, t0))
		j = reopen(t, j, dir, t0) // the child is now outcome_unknown
		must(t, appendFrame(j.file, frame{Kind: "executed", ID: pr.ID, Seq: j.lastSeq + 1, Nonce: nonce(), At: t0.UnixMilli(),
			Result: &Result{ConfirmedBy: "read_back", Native: "github:pr:example/beacon#42", Text: PRFound}}))
		must(t, j.Close())
		if r, err := OpenJournal(dir, t0, ""); err == nil {
			r.Close()
			t.Fatal("replay accepted a read-back of the loop's PR creation")
		}
	})
}

func TestReviewLoopDirectoriesAllowCheckoutAsRoot(t *testing.T) {
	p := loopProposal("apr_01m7wyd4m0f858m2ga1850m2ga", loopParams())
	b, _ := loopBindingFor(p)
	f, err := FreezeReviewLoop(p, b, loopLimits, "", "")
	must(t, err)
	if _, err := f.WithDirectories(ReviewLoopDirectories{Checkout: "vol:1/inode:2", Root: "vol:1/inode:2"}); err != nil {
		t.Fatalf("a checkout as its own worktree root: %v", err)
	}
}

// launchedLoopRun starts a build child under step with head, claims its permit and confirms its launch.
func launchedLoopRun(t *testing.T, j *Journal, loop Proposal, grant int64, phase, head string) Proposal {
	t.Helper()
	run := startedLoopRun(t, j, loop, grant)
	must(t, j.RecordLoopStep(loop.ID, grant, LoopStep{Phase: phase, Head: head, Children: []string{run.ID}}, t0))
	_, err := j.ClaimRunDispatch(run.ID, 42, t0)
	must(t, err)
	must(t, j.SetResult(run.ID, Result{ConfirmedBy: "reply"}, t0))
	return run
}

// Every launch of a loop's run counts toward caps.runs at its permit, live and on replay, and no
// permit is claimed past the cap.
func TestReviewLoopRunsCountedAtLaunch(t *testing.T) {
	dir := scratch(t)
	j := open(t, dir, t0)
	loop, grant := runningLoop(t, j, func(r *Request) {
		r.Params["caps"] = Object{"review_rounds": int64(1), "gate_rounds": int64(0), "runs": int64(4)}
	})
	for i := 0; i < 4; i++ {
		launchedLoopRun(t, j, loop, grant, "build", loopCreate)
	}
	if v := loopView(t, j, loop.ID, t0); v.LoopState.Runs != 4 {
		t.Fatalf("runs %d", v.LoopState.Runs)
	}
	over := startedLoopRun(t, j, loop, grant)
	if _, err := j.ClaimRunDispatch(over.ID, 42, t0); !errors.Is(err, ErrTransition) {
		t.Fatalf("a launch past caps.runs claimed its permit: %v", err)
	}
	// A PR creation child is not an agent.run launch and does not count.
	pr, err := j.AddLoopChild(loop.ID, grant, loopChildRequests()[2], t0)
	must(t, err)
	_ = pr
	j = reopen(t, j, dir, t0)
	if v := loopView(t, j, loop.ID, t0); v.LoopState.Runs != 4 {
		t.Fatalf("replayed runs %d", v.LoopState.Runs)
	}
}

// A review's parsed result is recorded once, for the run child the current step names, at the head
// that step pinned, and replays with its counters; a forged one is refused on replay.
func TestReviewLoopReviewFrames(t *testing.T) {
	dir := scratch(t)
	j := open(t, dir, t0)
	loop, grant := runningLoop(t, j, nil)
	run := launchedLoopRun(t, j, loop, grant, "review", loopFixed)
	if err := j.RecordLoopReview(loop.ID, grant, LoopReview{Child: run.ID, Pin: loopCreate, Verdict: "approve", Head: loopCreate}, t0); !errors.Is(err, ErrTransition) {
		t.Fatalf("a review at another head than the step's was recorded: %v", err)
	}
	must(t, j.RecordLoopReview(loop.ID, grant, LoopReview{Child: run.ID, Pin: loopFixed, Unreadable: true}, t0))
	if err := j.RecordLoopReview(loop.ID, grant, LoopReview{Child: run.ID, Pin: loopFixed, Verdict: "approve", Head: loopFixed}, t0); !errors.Is(err, ErrTransition) {
		t.Fatalf("a run was parsed twice: %v", err)
	}
	retry := launchedLoopRun(t, j, loop, grant, "review", loopFixed)
	if err := j.RecordLoopReview(loop.ID, grant, LoopReview{Child: run.ID, Pin: loopFixed, Unreadable: true}, t0); !errors.Is(err, ErrTransition) {
		t.Fatalf("an earlier step's run was parsed: %v", err)
	}
	before := scratch(t)
	copyJournal(t, dir, before)
	must(t, j.RecordLoopReview(loop.ID, grant, LoopReview{Child: retry.ID, Pin: loopFixed, Verdict: "request_changes", Head: loopFixed, Findings: "Fix it."}, t0))
	j = reopen(t, j, dir, t0)
	v := loopView(t, j, loop.ID, t0)
	if s := v.LoopState; s.Unreadable != 1 || s.UnreadablePin != loopFixed || s.Reviews != 1 || s.Findings != "Fix it." || s.Review.Child != retry.ID {
		t.Fatalf("replayed review state %+v", s)
	}
	for name, review := range map[string]LoopReview{
		"a valid review":                      {Child: retry.ID, Pin: loopFixed, Verdict: "approve", Head: loopFixed},
		"an unreadable answer with a verdict": {Child: retry.ID, Pin: loopFixed, Unreadable: true, Verdict: "approve"},
		"an unknown verdict":                  {Child: retry.ID, Pin: loopFixed, Verdict: "merge", Head: loopFixed},
		"a thread state":                      {Child: retry.ID, Pin: loopFixed, Verdict: "approve", Head: loopFixed, Threads: map[string]string{"PRRT_a": "DONE"}},
	} {
		t.Run(name, func(t *testing.T) {
			copied := scratch(t)
			copyJournal(t, before, copied)
			c, err := os.OpenFile(filepath.Join(copied, journalName), os.O_WRONLY|os.O_APPEND, 0o600)
			must(t, err)
			must(t, appendFrame(c, frame{Kind: "loop_local", ID: loop.ID, At: t0.UnixMilli(), Loop: &loopFrame{Review: &review}}))
			must(t, c.Close())
			r, err := OpenJournal(copied, t0, "")
			if err == nil {
				r.Close()
			}
			if (err == nil) != (name == "a valid review") {
				t.Fatalf("replay: %v", err)
			}
		})
	}
}

// A graceful shutdown that stops a loop's run interrupts the loop whether the run's stop was
// recorded before or after the loop lapsed: it is never offered for reapproval.
func TestReviewLoopShutdownStopsInterruptTheLoop(t *testing.T) {
	for name, stop := range map[string]func(*Journal, Proposal, int64){
		"stopped at quit before the lapse": func(j *Journal, loop Proposal, grant int64) {
			run := launchedLoopRun(t, j, loop, grant, "build", loopHead)
			must(t, j.RecordRunner(run.ID, RunnerEvent{Kind: RunnerFailed, Error: RunStoppedAtQuit, Restart: true}, t0))
		},
		"supervision ended before the lapse": func(j *Journal, loop Proposal, grant int64) {
			run := launchedLoopRun(t, j, loop, grant, "build", loopHead)
			must(t, j.RecordRunner(run.ID, RunnerEvent{Kind: RunnerFailed, Error: "supervisor_ended"}, t0))
		},
		"stopped before its permit": func(j *Journal, loop Proposal, grant int64) {
			run := startedLoopRun(t, j, loop, grant)
			must(t, j.FailUnclaimed(run.ID, Result{ConfirmedBy: "pre_dispatch", Error: "stopped"}, t0))
		},
		"still working at the lapse": func(j *Journal, loop Proposal, grant int64) {
			launchedLoopRun(t, j, loop, grant, "build", loopHead)
		},
	} {
		t.Run(name, func(t *testing.T) {
			dir := scratch(t)
			j := open(t, dir, t0)
			loop, grant := runningLoop(t, j, nil)
			stop(j, loop, grant)
			must(t, j.Shutdown(t0))
			v := loopView(t, j, loop.ID, t0)
			if v.Status != LoopEnded || v.LoopState.Reason != "run_failed" || v.LoopState.Error != LoopInterrupted {
				t.Fatalf("after shutdown: %s %+v", v.Status, v.LoopState)
			}
			j = reopen(t, j, dir, t0)
			if v := loopView(t, j, loop.ID, t0); v.Status != LoopEnded || v.Approvable() {
				t.Fatalf("replayed: %s", v.Status)
			}
		})
	}
	// A run that failed on its own before the restart has settled: the loop resumes to stop on it.
	dir := scratch(t)
	j := open(t, dir, t0)
	loop, grant := runningLoop(t, j, nil)
	run := launchedLoopRun(t, j, loop, grant, "build", loopHead)
	must(t, j.RecordRunner(run.ID, RunnerEvent{Kind: RunnerFailed, Error: "exit_1"}, t0))
	must(t, j.Shutdown(t0))
	if v := loopView(t, j, loop.ID, t0); v.Status != "needs_reapproval" {
		t.Fatalf("a run's own failure: %s %+v", v.Status, v.LoopState)
	}
}

// A graceful shutdown with the loop's PR creation claimed and unanswered stops the loop as
// interrupted, independent of the POST's result; a 201 that then arrives is recorded on the child
// and the ended loop, whose stop reason stays true.
func TestReviewLoopShutdownDuringPRCreate(t *testing.T) {
	dir := scratch(t)
	j := open(t, dir, t0)
	loop, grant := runningLoop(t, j, func(r *Request) {
		delete(r.Params, "pr")
		r.Params["create"] = Object{"title": "Add the fixture feature", "body": ""}
		r.Params["merge"] = Object{"mode": "off"}
	})
	pr, err := j.AddLoopChild(loop.ID, grant, loopChildRequests()[2], t0)
	must(t, err)
	f, err := Freeze(pr, Binding{Origin: "https://api.github.com", Account: "fixture-writer",
		Destination: Object{"head": "feature/loop", "base": "main", "repository_id": int64(1001)}}, "")
	must(t, err)
	must(t, j.ApproveLoopChild(f, grant, t0))
	_, err = j.Start(pr.ID, t0)
	must(t, err)
	must(t, j.ClaimLoopPRCreate(pr.ID, t0))
	must(t, j.Shutdown(t0))
	receipt := Result{ConfirmedBy: "reply", Native: "github:pr:example/beacon#42", Text: PRCreated}
	must(t, j.RecordLoopPRCreated(pr.ID, 42, "PR_kwDOFixture42", receipt, t0))
	j = reopen(t, j, dir, t0)
	v := loopView(t, j, loop.ID, t0)
	if v.Status != LoopEnded || v.LoopState.Reason != "run_failed" || v.LoopState.Error != LoopInterrupted || v.LoopState.PRNode != "PR_kwDOFixture42" {
		t.Fatalf("loop: %s %+v", v.Status, v.LoopState)
	}
	if c := loopView(t, j, pr.ID, t0); c.Status != "executed" {
		t.Fatalf("the create child is %s", c.Status)
	}
}

// A run failure recorded after the service began shutting down counts as caused by the shutdown,
// whatever it says, even when it is recorded before the loop lapses.
func TestReviewLoopFailureDuringShutdownInterrupts(t *testing.T) {
	for name, fail := range map[string]func(*Journal, Proposal, int64){
		"supervisor unavailable before its permit": func(j *Journal, loop Proposal, grant int64) {
			run := startedLoopRun(t, j, loop, grant)
			j.BeginShutdown()
			must(t, j.FailUnclaimed(run.ID, Result{ConfirmedBy: "pre_dispatch", Error: "supervisor_unavailable"}, t0))
		},
		"a launched run's failure": func(j *Journal, loop Proposal, grant int64) {
			run := launchedLoopRun(t, j, loop, grant, "build", loopHead)
			j.BeginShutdown()
			must(t, j.RecordRunner(run.ID, RunnerEvent{Kind: RunnerFailed, Error: "exit_1"}, t0))
		},
	} {
		t.Run(name, func(t *testing.T) {
			dir := scratch(t)
			j := open(t, dir, t0)
			loop, grant := runningLoop(t, j, nil)
			fail(j, loop, grant)
			must(t, j.Shutdown(t0))
			if v := loopView(t, j, loop.ID, t0); v.Status != LoopEnded || v.LoopState.Reason != "run_failed" || v.LoopState.Error != LoopInterrupted {
				t.Fatalf("after shutdown: %s %+v", v.Status, v.LoopState)
			}
		})
	}
}
