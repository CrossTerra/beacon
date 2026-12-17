package actsocket

import (
	"bytes"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/CrossTerra/beacon/internal/approval"
)

func TestContinuationIntakeUsesStatusScope(t *testing.T) {
	const owner = "run_01m7x1v080ec1r60r30c1g60r3"
	var attributed atomic.Bool
	dir, s := fixture(t, Options{Enabled: []approval.Action{approval.Run}, RunContinue: true, Attribute: func(int) (string, error) {
		if attributed.Load() {
			return owner, nil
		}
		return "", nil
	}}, socketLimits, false)
	r := approval.Request{Type: approval.Run, Agent: "fixture", Reason: "fixture", Params: object{
		"checkout": "repo", "model": "fixture/model", "prompt": "fixture prompt",
	}}
	prior, err := s.journal.Add(r, approval.PeerLabel{RunID: owner}, s.opts.Now())
	check(t, err)
	journal := filepath.Join(dir, "journal.log")
	before, err := os.ReadFile(journal)
	check(t, err)
	propose := func(c *wire, runner, checkout string) object {
		return c.call(object{"op": "propose", "type": "agent.run", "reason": "fixture", "agent": object{"name": "fixture"},
			"params": object{"continue": runner, "checkout": checkout, "model": "fixture/model", "prompt": "fixture"}})
	}
	outside := connect(t, dir)
	want(t, outside.call(object{"op": "action-status", "id": prior.ID}), object{"error": "not_found"})
	want(t, propose(outside, prior.RunnerID, "repo"), object{"error": "continue_unknown"})
	want(t, propose(outside, prior.RunnerID, "other"), object{"error": "continue_unknown"})
	want(t, propose(outside, owner, "other"), object{"error": "continue_unknown"}) // absent is indistinguishable
	attributed.Store(true)
	inside := connect(t, dir)
	want(t, propose(inside, prior.RunnerID, "other"), object{"error": "continue_other_target"})
	after, err := os.ReadFile(journal)
	check(t, err)
	if !bytes.Equal(after, before) {
		t.Fatal("a refused continuation wrote to the journal")
	}
	if got := propose(inside, prior.RunnerID, "repo"); got["status"] != "pending" {
		t.Fatalf("the caller could not propose a continuation of its own run: %v", got)
	}
}

// A queued run reports its queue, not a passkey wait. It names the run holding its checkout only to a
// caller that could already read that run.
func TestActionStatusReportsQueuedRunAndHolderOnlyInScope(t *testing.T) {
	dir, s := fixture(t, Options{Enabled: []approval.Action{approval.Run}}, socketLimits, false)
	j, at := s.journal, s.opts.Now()
	add := func(peer approval.PeerLabel) approval.Proposal {
		p, err := j.Add(approval.Request{Type: approval.Run, Agent: "fixture", Reason: "fixture", Params: object{
			"checkout": "repo", "model": "fixture/model", "prompt": "private prompt",
		}}, peer, at)
		check(t, err)
		return p
	}
	queue := func(p approval.Proposal, holder string) {
		f, err := approval.Freeze(p, approval.Binding{Account: "linux:user:fixture", Destination: object{"checkout_id": "vol:1/inode:2", "branch": "main"}}, "")
		check(t, err)
		check(t, j.ApproveAll([]approval.Frozen{f}, []byte("fixture"), nil, at))
		check(t, j.QueueApprovedRun(p.ID, holder, at))
	}
	ours := add(approval.PeerLabel{})
	theirs := add(approval.PeerLabel{RunID: "run_01m7x1v080ec1r60r30c1g60r3"})
	sameScope, otherScope := add(approval.PeerLabel{}), add(approval.PeerLabel{})
	queue(sameScope, ours.ID)
	queue(otherScope, theirs.ID)
	c := connect(t, dir)
	window := object{"open": false}
	want(t, c.call(object{"op": "action-status", "id": sameScope.ID}), object{"id": sameScope.ID, "status": "approved", "version": int64(2),
		"runner_id": sameScope.RunnerID, "approval_window": window, "waiting_on": "checkout", "checkout_holder": ours.RunnerID})
	want(t, c.call(object{"op": "action-status", "id": otherScope.ID}), object{"id": otherScope.ID, "status": "approved", "version": int64(2),
		"runner_id": otherScope.RunnerID, "approval_window": window, "waiting_on": "checkout"})

	refused := add(approval.PeerLabel{})
	check(t, j.Refuse(refused.ID, refused.Version, "continue_no_session", at))
	want(t, c.call(object{"op": "action-status", "id": refused.ID}), object{"id": refused.ID, "status": "refused", "version": int64(2),
		"runner_id": refused.RunnerID, "approval_window": window, "refusal": "continue_no_session"})
}
