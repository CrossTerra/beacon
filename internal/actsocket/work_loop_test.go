package actsocket

import (
	"context"
	"sync/atomic"
	"testing"

	"github.com/CrossTerra/beacon/internal/approval"
)

// Of all supervised runs, only the work loop's job may propose a review loop (DEC-121).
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

// Of all supervised runs, only the work loop's job may propose and follow Gmail sends (DEC-123). Each one
// still needs its own passkey review.
func TestWorkLoopJobProposesGmailSends(t *testing.T) {
	const job, other = "run_01m6a6ft00e81840g2081040g3", "run_01m6a6ft00e81840g2081040g4"
	var attribute atomic.Value
	attribute.Store("")
	var placed atomic.Int32
	dir, s := fixture(t, Options{
		Enabled: []approval.Action{approval.GmailSend},
		PlaceGmail: func(context.Context, approval.Request) (approval.GmailPlacement, error) {
			placed.Add(1)
			return approval.GmailPlacement{Account: "owner@example.test", Owner: true}, nil
		},
		Attribute: func(int) (string, error) { return attribute.Load().(string), nil },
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
	listsGmail := func() bool {
		types, _ := call(object{"op": "action-types"})["types"].([]any)
		for _, typ := range types {
			if typ.(object)["type"] == string(approval.GmailSend) {
				return true
			}
		}
		return false
	}
	send := object{"op": "propose", "type": "gmail.send", "reason": "Tell Sam the fix shipped.", "agent": object{"name": "loop"},
		"approval_required": true, "params": object{"to": []any{"sam@example.test"}, "subject": "Fixed", "body": "The fix is merged."}}
	attribute.Store(other)
	if listsGmail() {
		t.Fatal("another run is offered Gmail sends")
	}
	if out := call(send); out["error"] != "forbidden" || placed.Load() != 0 {
		t.Fatalf("another run proposed a Gmail send: %v", out)
	}
	attribute.Store(job)
	if !listsGmail() {
		t.Fatal("the work loop is not offered Gmail sends")
	}
	out := call(send)
	id, _ := out["id"].(string)
	if id == "" || placed.Load() != 1 {
		t.Fatalf("the work loop could not propose a Gmail send: %v", out)
	}
	for _, op := range []string{"action-status", "gmail-status"} {
		if status := call(object{"op": op, "id": id}); status["status"] != "pending" {
			t.Fatalf("the work loop cannot read its Gmail send with %s: %v", op, status)
		}
	}
	v, _, err := s.journal.Get(id, at)
	check(t, err)
	if v.Peer.RunID != job || v.BatchEligible() {
		t.Fatalf("the send is not the loop's own individual proposal: peer %q batch %v", v.Peer.RunID, v.BatchEligible())
	}
	attribute.Store(other)
	for _, op := range []string{"action-status", "gmail-status"} {
		if status := call(object{"op": op, "id": id}); status["error"] == nil {
			t.Fatalf("another run read the loop's Gmail send with %s: %v", op, status)
		}
	}
}

// beacon mcp reports a question its assistant asked, with the peer's job; a malformed ID is refused (DEC-126).
func TestQuestionAskedReportsThePeersJob(t *testing.T) {
	const job = "run_01m6a6ft00e81840g2081040g3"
	type asked struct{ run, id string }
	got := make(chan asked, 2)
	dir, _ := fixture(t, Options{
		QuestionAsked: func(run, id string) { got <- asked{run, id} },
		Attribute:     func(int) (string, error) { return job, nil },
	}, socketLimits, false)
	call := func(request object) object {
		t.Helper()
		b, err := Call(t.Context(), dir, request, 0)
		check(t, err)
		out, err := approval.ParseObject(b)
		check(t, err)
		return out
	}
	const id = "evt_01ma0wx349f00tps57vdj7v1bb"
	if out := call(object{"op": "question-asked", "id": id}); out["ok"] != true {
		t.Fatalf("reply %v", out)
	}
	if a := <-got; a.run != job || a.id != id {
		t.Fatalf("heard %+v", a)
	}
	for _, bad := range []object{{"op": "question-asked", "id": "apr_01ma0wx349f00tps57vdj7v1bb"}, {"op": "question-asked"},
		{"op": "question-asked", "id": id, "extra": true}} {
		if out := call(bad); out["error"] == nil {
			t.Fatalf("%v accepted: %v", bad, out)
		}
	}
	if len(got) != 0 {
		t.Fatal("a refused report reached the service")
	}
}
