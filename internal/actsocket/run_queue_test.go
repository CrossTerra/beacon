package actsocket

import (
	"testing"

	"github.com/CrossTerra/beacon/internal/approval"
)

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
