package actsocket

import (
	"context"
	"sync/atomic"
	"testing"

	"github.com/CrossTerra/beacon/internal/approval"
)

// Of all supervised runs, only the work loop's job may propose a review loop (DEC-120).
func TestWorkLoopJobProposesReviewLoops(t *testing.T) {
	const job, other = "run_01m6a6ft00e81840g2081040g3", "run_01m6a6ft00e81840g2081040g4"
	var attribute atomic.Value
	attribute.Store("")
	dir, s := fixture(t, Options{
		Enabled:         []approval.Action{approval.ReviewLoop},
		CheckReviewLoop: func(context.Context, approval.Request) error { return nil },
		Attribute:       func(int) (string, error) { return attribute.Load().(string), nil },
	}, socketLimits, false)
	at := s.opts.Now()
	p, err := s.journal.AddWorkLoop(approval.Object{"checkout": "playbook", "model": "anthropic/claude-x"}, at)
	check(t, err)
	f, err := approval.Freeze(p, approval.Binding{Account: "darwin:user:fixture", Destination: approval.Object{"checkout_id": "vol:1/inode:2", "branch": "main"}}, "")
	check(t, err)
	check(t, s.journal.ApproveAll([]approval.Frozen{f}, []byte{1}, nil, at))
	_, err = s.journal.StartAsserted(p.ID, at)
	check(t, err)
	check(t, s.journal.RecordWorkLoopJob(p.ID, job, at))
	call := func(request object) object {
		t.Helper()
		b, err := Call(t.Context(), dir, request, 0)
		check(t, err)
		out, err := approval.ParseObject(b)
		check(t, err)
		return out
	}
	listsLoop := func() bool {
		types, _ := call(object{"op": "action-types"})["types"].([]any)
		for _, typ := range types {
			if typ.(object)["type"] == string(approval.ReviewLoop) {
				return true
			}
		}
		return false
	}
	attribute.Store(other)
	if listsLoop() {
		t.Fatal("another run is offered review loops")
	}
	if out := call(loopProposal()); out["error"] != "forbidden" {
		t.Fatalf("another run proposed a review loop: %v", out)
	}
	attribute.Store(job)
	if !listsLoop() {
		t.Fatal("the work loop is not offered review loops")
	}
	out := call(loopProposal())
	id, _ := out["id"].(string)
	if id == "" {
		t.Fatalf("the work loop could not propose a review loop: %v", out)
	}
	if status := call(object{"op": "action-status", "id": id}); status["status"] != "pending" {
		t.Fatalf("the work loop cannot read its review loop: %v", status)
	}
}
