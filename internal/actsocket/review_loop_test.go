package actsocket

import (
	"context"
	"strings"
	"sync/atomic"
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
		}}
	dir, s := fixture(t, opts, socketLimits, false)
	refuse = "pr_draft"
	want(t, connect(t, dir).call(loopProposal()), failure("pr_draft"))
	refuse = ""
	out := connect(t, dir).call(loopProposal())
	id := proposalID(t, out)
	if out["runner_id"] != nil {
		t.Fatalf("reply %v", out)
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

// runningSocketLoop proposes a loop through the socket and approves it in the journal, as the
// review page would, then records a step and a build child.
func runningSocketLoop(t *testing.T, dir string, s *Server) (string, approval.Proposal) {
	t.Helper()
	id := proposalID(t, connect(t, dir).call(loopProposal()))
	p, _, err := s.journal.Get(id, time.Now())
	check(t, err)
	limits := approval.ReviewLoopLimits{Builder: "private builder limits", Review: "private review limits"}
	f, err := approval.Resolved{Binding: approval.Binding{Origin: "https://api.github.com", Account: "fixture", Destination: object{
		"repository_node": "R_1", "pr_node": "PR_1", "base": "main", "branch": "feature/loop", "checkout_id": "website",
		"read_account": int64(1), "write_account": int64(1)}}, Limits: &limits,
		Directories: &approval.ReviewLoopDirectories{Checkout: "vol:1/inode:2", Root: "vol:1/inode:5", Reviewer: "vol:1/inode:3"}}.FreezeLoop(p.Proposal, "", "")
	check(t, err)
	check(t, s.journal.ApproveAll([]approval.Frozen{f}, []byte("fixture"), nil, time.Now()))
	grant := f.Version
	head := strings.Repeat("b", 40)
	child, err := s.journal.AddLoopChild(id, grant, approval.Request{Type: approval.Run, Reason: "private build reason", Params: object{
		"checkout": "website", "worktree": "loop-builder", "model": "anthropic/claude-sonnet", "prompt": "private build prompt"}}, time.Now())
	check(t, err)
	check(t, s.journal.RecordLoopStep(id, grant, approval.LoopStep{Phase: "build", Head: head, Children: []string{child.ID}}, time.Now()))
	return id, child
}

// Status and now.loops carry fixed codes, SHAs and IDs: no report, prompt, template, limits or path.
func TestReviewLoopStatusCarriesNoText(t *testing.T) {
	opts := Options{Enabled: []approval.Action{approval.ReviewLoop}, CheckReviewLoop: func(context.Context, approval.Request) error { return nil }}
	dir, s := fixture(t, opts, socketLimits, false)
	id, child := runningSocketLoop(t, dir, s)
	reply := connect(t, dir).call(object{"op": "action-status", "id": id})
	loop, _ := reply["loop"].(object)
	want(t, loop, object{"phase": "build", "round": int64(0), "head": strings.Repeat("b", 40), "children": []any{
		object{"type": "agent.run", "proposal_id": child.ID, "status": "pending", "runner_id": child.RunnerID}}})
	if reply["status"] != approval.LoopRunning {
		t.Fatalf("status %v", reply)
	}
	loops := connect(t, dir).call(object{"op": "recent-loops"})
	want(t, loops, object{"more": false, "loops": []any{object{"id": id, "pr": int64(42), "phase": "build", "round": int64(0), "needs_you": false}}})
	for _, wire := range []object{reply, loops} {
		b, err := approval.Canonical(wire)
		check(t, err)
		for _, private := range []string{"private", "Build {{branch}}", "Review {{head}}", "loop-builder", "loop-reviewer", "website", "feature/loop"} {
			if strings.Contains(string(b), private) {
				t.Fatalf("status carries %q: %s", private, b)
			}
		}
	}
	_, err := s.journal.CancelLoop(id, time.Now())
	check(t, err)
	reply = connect(t, dir).call(object{"op": "action-status", "id": id})
	if loop := reply["loop"].(object); loop["outcome"] != "declined" || loop["stop_reason"] != nil || reply["status"] != approval.LoopEnded {
		t.Fatalf("ended: %v", reply)
	}
}

// A verdict that named another head than the one the review was pinned to shows as mismatched,
// with the head it named; the report itself is never shown.
func TestReviewLoopStatusShowsAMismatchedVerdict(t *testing.T) {
	opts := Options{Enabled: []approval.Action{approval.ReviewLoop}, CheckReviewLoop: func(context.Context, approval.Request) error { return nil }}
	dir, s := fixture(t, opts, socketLimits, false)
	id, child := runningSocketLoop(t, dir, s)
	v, _, err := s.journal.Get(id, time.Now())
	check(t, err)
	grant := v.Frozen.Version
	f, err := approval.Freeze(child, approval.Binding{Account: "linux:user:fixture", Destination: object{"checkout_id": "vol:1/inode:3", "branch": "feature/loop"}}, "")
	check(t, err)
	check(t, s.journal.ApproveLoopChild(f, grant, time.Now()))
	_, err = s.journal.Start(child.ID, time.Now())
	check(t, err)
	_, err = s.journal.ClaimRunDispatch(child.ID, 42, time.Now())
	check(t, err)
	check(t, s.journal.SetResult(child.ID, approval.Result{ConfirmedBy: "reply"}, time.Now()))
	named := strings.Repeat("c", 40)
	check(t, s.journal.RecordLoopReview(id, grant, approval.LoopReview{Child: child.ID, Pin: strings.Repeat("b", 40), Verdict: "approve",
		Head: named, Findings: "private findings"}, time.Now()))
	reply := connect(t, dir).call(object{"op": "action-status", "id": id})
	loop, _ := reply["loop"].(object)
	if loop["verdict"] != "mismatched" || loop["verdict_head"] != named {
		t.Fatalf("loop %v", loop)
	}
	b, err := approval.Canonical(reply)
	check(t, err)
	if strings.Contains(string(b), "private findings") {
		t.Fatalf("status carries the findings: %s", b)
	}
}

// A child follows its loop's ownership: the owner scope reads it, a supervised caller cannot,
// and neither can list it for review.
func TestReviewLoopChildrenStatusOwnership(t *testing.T) {
	var supervised atomic.Bool
	opts := Options{Enabled: []approval.Action{approval.ReviewLoop, approval.Run}, CheckReviewLoop: func(context.Context, approval.Request) error { return nil },
		Attribute: func(int) (string, error) {
			if supervised.Load() {
				return runA, nil
			}
			return "", nil
		}}
	dir, s := fixture(t, opts, socketLimits, false)
	id, child := runningSocketLoop(t, dir, s)
	owner := connect(t, dir).call(object{"op": "action-status", "id": child.ID})
	if owner["status"] != "pending" || owner["review_url"] != nil || owner["waiting_on"] != nil {
		t.Fatalf("owner read of a child: %v", owner)
	}
	supervised.Store(true)
	for _, read := range []string{id, child.ID} {
		want(t, connect(t, dir).call(object{"op": "action-status", "id": read}), failure("not_found"))
	}
	want(t, connect(t, dir).call(object{"op": "recent-loops"}), failure("forbidden"))
}
