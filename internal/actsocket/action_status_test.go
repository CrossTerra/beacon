package actsocket

import (
	"crypto/sha256"
	"strings"
	"testing"

	"github.com/CrossTerra/beacon/internal/approval"
)

func TestActionStatusDistinguishesPasskeyFromWindowDispatch(t *testing.T) {
	dir, s := fixture(t, Options{}, socketLimits, false)
	j, at := s.journal, s.opts.Now()
	vault := []byte("fixture vault")
	check(t, approval.EnrollPasskey(dir, 0, at, vault, func([]byte) error { return nil }, func() error { return nil }))
	grant := approval.NewWindowGrant(at)
	check(t, j.ApproveWindow(nil, []byte("fixture"), make([]byte, 32), at, grant, nil,
		approval.WindowGuard{VaultHash: sha256.Sum256(vault), Changed: func() approval.WindowEnd { return "" }}))
	w, err := j.Window(at)
	check(t, err)
	peer := approval.PeerLabel{Window: &approval.WindowPeer{Sequence: w.Sequence, PID: 15, PIDVersion: 7, UniqueID: 8, AuditSession: 100001, ServiceSession: 100001, Coalitions: [2]uint64{3, 4}, ServiceCoalitions: [2]uint64{1, 2}, HoldsConnection: true}}
	p, err := j.Add(approval.Request{Type: approval.Run, Agent: "fixture", Reason: "fixture", Params: object{
		"checkout": "repo", "model": "fixture/model", "prompt": "private prompt",
	}}, peer, at)
	check(t, err)
	c := connect(t, dir)
	get := object{"op": "action-status", "id": p.ID}
	url := s.opts.Origin.URL() + "/p/" + p.ID
	open := object{"open": true, "not_after": grant.NotAfter}
	base := object{"id": p.ID, "status": "pending", "version": p.Version, "runner_id": p.RunnerID, "approval_window": open, "review_url": url}
	want(t, c.call(get), base)
	_, ws, err := j.WindowRequest(p.ID, at)
	check(t, err)
	check(t, j.RecordWindowPreflight(p.ID, ws, "busy", true, at))
	want(t, c.call(get), base)
	_, ws, err = j.WindowRequest(p.ID, at)
	check(t, err)
	check(t, j.RecordWindowPreflight(p.ID, ws, "continue_other_target", false, at))
	base["waiting_on"] = "passkey"
	base["preflight_code"] = "continue_other_target"
	want(t, c.call(get), base)
	check(t, j.LockWindows(at))
	base["approval_window"] = object{"open": false}
	want(t, c.call(get), base)
}

func TestActionStatusWaitsForLocalRunnerOutcome(t *testing.T) {
	for kind, event := range map[approval.RunnerKind]string{
		approval.RunnerFinished: "app.runner.finished", approval.RunnerFailed: "app.runner.failed",
	} {
		t.Run(string(kind), func(t *testing.T) {
			dir, s := fixture(t, Options{Enabled: []approval.Action{approval.Run}}, socketLimits, false)
			at := s.opts.Now()
			p, err := s.journal.Add(approval.Request{Type: approval.Run, Agent: "fixture", Reason: "fixture", Params: object{
				"checkout": "repo", "model": "fixture/model", "prompt": "private prompt",
			}}, approval.PeerLabel{}, at)
			check(t, err)
			f, err := approval.Freeze(p, approval.Binding{Account: "linux:user:fixture", Destination: object{"checkout_id": "vol:1/inode:2", "branch": "main"}}, "")
			check(t, err)
			check(t, s.journal.ApproveAll([]approval.Frozen{f}, []byte("fixture"), nil, at))
			_, err = s.journal.StartAsserted(p.ID, at)
			check(t, err)
			_, err = s.journal.ClaimRunDispatch(p.ID, 42, at)
			check(t, err)
			check(t, s.journal.SetResult(p.ID, approval.Result{ConfirmedBy: "reply"}, at))
			check(t, s.journal.RecordRunner(p.ID, approval.RunnerEvent{Kind: approval.RunnerWorking}, at))

			w := connect(t, dir)
			get := object{"op": "action-status", "id": p.ID}
			window := object{"open": false}
			before := w.call(get)
			v, _, err := s.journal.Get(p.ID, at)
			check(t, err)
			want(t, before, object{"id": p.ID, "status": "executed", "version": v.Version, "runner_id": p.RunnerID, "approval_window": window})
			w.send(object{"op": "action-status", "id": p.ID, "after": v.Version, "timeout": 40})
			waitSlots(t, s, 1)
			result := approval.RunnerEvent{Kind: kind, Text: "private report", SessionID: "ses_0123456789ab0123456789abcd"}
			if kind == approval.RunnerFailed {
				result.Error = "exit_failed"
			}
			check(t, s.journal.RecordRunner(p.ID, result, at))
			want(t, w.receive(), object{"id": p.ID, "status": "executed", "version": v.Version + 1, "runner_id": p.RunnerID, "runner_event": event, "approval_window": window})
			check(t, s.journal.RecordRunner(p.ID, approval.RunnerEvent{Kind: approval.RunnerClosed}, at))
			want(t, w.call(get), object{"id": p.ID, "status": "executed", "version": v.Version + 2, "runner_id": p.RunnerID, "runner_event": event, "approval_window": window})
			want(t, w.call(object{"op": "get", "id": p.ID}), object{"id": p.ID, "status": "executed", "version": v.Version + 2})
		})
	}
}

func TestActionStatusDoesNotWidenSupervisedRulesScope(t *testing.T) {
	const run = "run_01m6a6ft00e81840g2081040g3"
	dir, s := fixture(t, Options{Attribute: func(int) (string, error) { return run, nil }}, socketLimits, false)
	request := approval.Request{Type: approval.Rules, Agent: "fixture", Reason: "fixture", Params: object{
		"base": strings.Repeat("a", 64), "rules": "rules: []\n", "private": "{}",
	}}
	w := connect(t, dir)
	want(t, w.call(object{"op": "approval-attention"}), failure("forbidden"))
	for runID, code := range map[string]string{run: "forbidden", "": "not_found"} {
		p, err := s.journal.Add(request, approval.PeerLabel{RunID: runID}, s.opts.Now())
		check(t, err)
		want(t, w.call(object{"op": "action-status", "id": p.ID}), failure(code))
		want(t, w.call(object{"op": "action-status", "id": p.ID, "after": int64(1), "timeout": int64(40)}), failure(code))
	}
}
