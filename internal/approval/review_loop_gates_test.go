package approval

import (
	"errors"
	"slices"
	"strings"
	"testing"
)

// Intake refuses merge mode include before anything is recorded; the statement schema keeps it.
func TestReviewLoopIncludeRefusedAtIntake(t *testing.T) {
	j := open(t, scratch(t), t0)
	r := loopRequest()
	r.Params["merge"] = Object{"mode": "include", "method": "squash"}
	var refused Refusal
	if _, err := j.Add(r, PeerLabel{}, t0); !errors.As(err, &refused) || refused.Code != ReviewLoopMergeIncludeUnavailable {
		t.Fatalf("intake: %v", err)
	}
	if pending, _ := j.Pending(t0); len(pending) != 0 {
		t.Fatal("a refused statement was journaled")
	}
	if err := CheckReviewLoopParams(NormalizeReviewLoopParams(r.Params, t0)); err != nil {
		t.Fatalf("the published shape no longer accepts include: %v", err)
	}
	if !slices.Contains(ReviewLoopRefusals, ReviewLoopMergeIncludeUnavailable) {
		t.Fatal("the refusal is not a listed intake code")
	}
}

// Gate rounds are counted from the steps that make their child, once each, and the Bugbot threads
// a gate-fix round listed are recorded once for that step, kept through the fresh review of the
// head it pushed, and dropped by any later builder round. Replay rebuilds both.
func TestReviewLoopGateFrames(t *testing.T) {
	dir := scratch(t)
	j := open(t, dir, t0)
	loop, grant := runningLoop(t, j, nil)
	h1, h2 := strings.Repeat("1", 40), strings.Repeat("2", 40)
	threads := []string{"PRRT_kwDOFixture1", "PRRT_kwDOFixture2"}
	if err := j.RecordLoopGateThreads(loop.ID, grant, threads, t0); !errors.Is(err, ErrTransition) {
		t.Fatalf("threads were recorded with no gate round: %v", err)
	}
	gates := MergeGates{"head_verified", "check_run_failed", "no_changes_requested", "bugbot_check_successful", "bugbot_thread_unresolved", "clean"}
	must(t, j.RecordLoopStep(loop.ID, grant, LoopStep{Phase: "gates", Head: h1, Verdict: "approve", VerdictHead: h1, Gates: &gates}, t0))
	child, err := j.AddLoopChild(loop.ID, grant, loopChildRun(loop), t0)
	must(t, err)
	must(t, j.RecordLoopStep(loop.ID, grant, LoopStep{Phase: "gates", Head: h1, Verdict: "approve", VerdictHead: h1, Children: []string{child.ID}}, t0))
	for _, bad := range [][]string{{}, {"not a node id!"}, {threads[0], threads[0]}} {
		if err := j.RecordLoopGateThreads(loop.ID, grant, bad, t0); !errors.Is(err, ErrTransition) {
			t.Fatalf("recorded threads %q: %v", bad, err)
		}
	}
	must(t, j.RecordLoopGateThreads(loop.ID, grant, threads, t0))
	if err := j.RecordLoopGateThreads(loop.ID, grant, threads, t0); !errors.Is(err, ErrTransition) {
		t.Fatal("a gate round's threads were recorded twice")
	}
	review, err := j.AddLoopChild(loop.ID, grant, loopChildRun(loop), t0)
	must(t, err)
	must(t, j.RecordLoopStep(loop.ID, grant, LoopStep{Phase: "review", Head: h2, Verdict: "approve", VerdictHead: h1, Children: []string{review.ID}}, t0))
	check := func(j *Journal, rounds int64, listed []string, pin string) {
		t.Helper()
		v := loopView(t, j, loop.ID, t0)
		if v.LoopState.GateRounds != rounds || !slices.Equal(v.LoopState.GateThreads, listed) || v.LoopState.GateThreadsPin != pin {
			t.Fatalf("state %+v", v.LoopState)
		}
	}
	check(j, 1, threads, h1)
	j = reopen(t, j, dir, t0)
	check(j, 1, threads, h1)

	j2 := open(t, scratch(t), t0)
	loop, grant = runningLoop(t, j2, nil)
	for i, phase := range []string{"gates", "fix"} {
		c, err := j2.AddLoopChild(loop.ID, grant, loopChildRun(loop), t0)
		must(t, err)
		must(t, j2.RecordLoopStep(loop.ID, grant, LoopStep{Phase: phase, Round: int64(i), Head: h1, Children: []string{c.ID}}, t0))
		if phase == "gates" {
			must(t, j2.RecordLoopGateThreads(loop.ID, grant, threads, t0))
		}
	}
	if v := loopView(t, j2, loop.ID, t0); v.LoopState.GateRounds != 1 || v.LoopState.GateThreads != nil || v.LoopState.GateThreadsPin != "" {
		t.Fatalf("a fix round kept the listed threads: %+v", v.LoopState)
	}
}
