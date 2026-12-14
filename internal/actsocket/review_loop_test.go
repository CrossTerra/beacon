package actsocket

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
)

func loopProposal() object {
	return object{"op": "propose", "type": "agent.review_loop", "reason": "Ship the brief.", "agent": object{"name": "assistant"},
		"params": object{
			"repo": "example/website", "base": "main", "branch": "feature/loop", "pr": int64(42), "checkout": "website",
			"builder": object{"worktree": "loop-builder", "create_at": strings.Repeat("a", 40), "model": "anthropic/claude-sonnet",
				"prompt": "Build {{branch}} at {{head}}."},
			"reviewer": object{"worktree": "loop-reviewer", "model": "openai/gpt-5"},
			"templates": object{"review": "Review {{head}}.", "fix": "Fix {{findings}}.", "gate_fix": "Fix {{checks}}.",
				"update": "Update {{branch}}."},
			"merge": object{"mode": "off"},
		}}
}

// This build has no loop engine: without loop intake wired, the socket refuses every loop as
// unavailable before writing anything, and a supervised run is always forbidden.
func TestReviewLoopSocketUnavailableAndNeverSupervised(t *testing.T) {
	dir, s := fixture(t, Options{Enabled: []approval.Action{approval.Merge, approval.ReviewLoop}}, socketLimits, false)
	want(t, connect(t, dir).call(loopProposal()), failure("unavailable"))
	if pending, err := s.journal.Pending(time.Now()); err != nil || len(pending) != 0 {
		t.Fatal("a refused loop was journaled")
	}
	opts, active := attributed(t)
	opts.Enabled = append(opts.Enabled, approval.ReviewLoop)
	opts.CheckReviewLoop = func(context.Context, approval.Request) error {
		t.Error("a supervised peer reached loop intake")
		return nil
	}
	active.Store(1)
	dir, _ = fixture(t, opts, socketLimits, false)
	want(t, connect(t, dir).call(loopProposal()), failure("forbidden"))
	listed := connect(t, dir).call(object{"op": "action-types", "include_scope": true})
	for _, entry := range listed["types"].([]any) {
		if entry.(object)["type"] == string(approval.ReviewLoop) {
			t.Fatal("a supervised peer was offered agent.review_loop")
		}
	}
}

func TestReviewLoopSocketIntake(t *testing.T) {
	var proposed []approval.Proposal
	refuse := ""
	opts := Options{Enabled: []approval.Action{approval.ReviewLoop},
		CheckReviewLoop: func(_ context.Context, r approval.Request) error {
			if refuse != "" {
				return approval.Refusal{Code: refuse}
			}
			if r.Type != approval.ReviewLoop {
				t.Error("wrong intake")
			}
			return nil
		},
		ReviewLoopProposed: func(p approval.Proposal) { proposed = append(proposed, p) }}
	dir, s := fixture(t, opts, socketLimits, false)
	refuse = "pr_draft"
	want(t, connect(t, dir).call(loopProposal()), failure("pr_draft"))
	refuse = ""
	out := connect(t, dir).call(loopProposal())
	id := proposalID(t, out)
	if len(proposed) != 1 || proposed[0].ID != id || out["runner_id"] != nil {
		t.Fatalf("proposed hook %v, reply %v", proposed, out)
	}
	p, _, err := s.journal.Get(id, time.Now())
	check(t, err)
	if p.Params["caps"].(object)["runs"] != int64(12) || p.WindowEligible() || p.BatchEligible() {
		t.Fatalf("journaled %v", p.Params)
	}
	bad := loopProposal()
	bad["params"].(object)["templates"].(object)["update"] = "{{findings}}"
	want(t, connect(t, dir).call(bad), failure("template_placeholder"))
}
