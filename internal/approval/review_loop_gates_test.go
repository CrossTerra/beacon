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

// Gate rounds are counted from the steps that make their child, once each, and replay rebuilds
// the count; gate steps with only gate reasons, and other rounds, do not count.
func TestReviewLoopGateFrames(t *testing.T) {
	dir := scratch(t)
	j := open(t, dir, t0)
	loop, grant := runningLoop(t, j, nil)
	h1 := strings.Repeat("1", 40)
	gates := MergeGates{"head_verified", "check_run_failed", "no_changes_requested", "bugbot_check_successful", "no_unresolved_bugbot_threads", "clean"}
	must(t, j.RecordLoopStep(loop.ID, grant, LoopStep{Phase: "gates", Head: h1, Verdict: "approve", VerdictHead: h1, Gates: &gates}, t0))
	for _, phase := range []string{"gates", "fix", "gates"} {
		c, err := j.AddLoopChild(loop.ID, grant, loopChildRun(loop), t0)
		must(t, err)
		must(t, j.RecordLoopStep(loop.ID, grant, LoopStep{Phase: phase, Head: h1, Children: []string{c.ID}}, t0))
	}
	if v := loopView(t, j, loop.ID, t0); v.LoopState.GateRounds != 2 {
		t.Fatalf("state %+v", v.LoopState)
	}
	j = reopen(t, j, dir, t0)
	if v := loopView(t, j, loop.ID, t0); v.LoopState.GateRounds != 2 {
		t.Fatalf("replayed %+v", v.LoopState)
	}
}
