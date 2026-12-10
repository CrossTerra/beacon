package actsocket

import (
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
)

func launchFixtureRun(t *testing.T, j *approval.Journal, checkout string, at time.Time) approval.Proposal {
	t.Helper()
	p, err := j.Add(approval.Request{Type: approval.Run, Agent: "fixture", Reason: "private reason", Params: object{
		"checkout": checkout, "model": "fixture/model#high", "prompt": "private prompt",
	}}, approval.PeerLabel{}, at)
	check(t, err)
	f, err := approval.Freeze(p, approval.Binding{Account: "linux:user:fixture", Destination: object{"checkout_id": "vol:1/inode:2", "branch": "main"}}, "")
	check(t, err)
	check(t, j.ApproveAll([]approval.Frozen{f}, []byte("fixture"), nil, at))
	_, err = j.StartAsserted(p.ID, at)
	check(t, err)
	_, err = j.ClaimRunDispatch(p.ID, 42, at)
	check(t, err)
	check(t, j.SetResult(p.ID, approval.Result{ConfirmedBy: "reply"}, at))
	return p
}

func TestRecentRunsListsRunningAndRecentlyEndedRuns(t *testing.T) {
	now := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	dir, s := fixture(t, Options{Enabled: []approval.Action{approval.Run}, Now: func() time.Time { return now }}, socketLimits, false)
	j := s.journal
	old := launchFixtureRun(t, j, "old", now.Add(-49*time.Hour))
	check(t, j.RecordRunner(old.ID, approval.RunnerEvent{Kind: approval.RunnerFinished, Text: "private report"}, now.Add(-48*time.Hour)))
	done := launchFixtureRun(t, j, "done", now.Add(-2*time.Hour))
	check(t, j.RecordRunner(done.ID, approval.RunnerEvent{Kind: approval.RunnerFailed, Error: "exit_1", Text: "private report",
		SessionID: "ses_0123456789ab0123456789abcd"}, now.Add(-time.Hour)))
	check(t, j.RecordRunner(done.ID, approval.RunnerEvent{Kind: approval.RunnerClosed}, now.Add(-time.Hour)))
	running := launchFixtureRun(t, j, "busy", now.Add(-3*time.Hour))
	check(t, j.RecordRunner(running.ID, approval.RunnerEvent{Kind: approval.RunnerWaiting, Text: "private question"}, now.Add(-30*time.Minute)))
	if _, err := j.Add(approval.Request{Type: approval.Run, Agent: "fixture", Reason: "fixture", Params: object{
		"checkout": "pending", "model": "fixture/model#high", "prompt": "private prompt",
	}}, approval.PeerLabel{}, now); err != nil {
		t.Fatal(err)
	}

	want(t, connect(t, dir).call(object{"op": "recent-runs"}), object{"more": false, "runs": []any{
		object{"runner_id": done.RunnerID, "proposal_id": done.ID, "checkout": "done", "model": "fixture/model#high", "state": "failed",
			"started_at": "2026-12-09T10:00:00Z", "ended_at": "2026-12-09T11:00:00Z"},
		object{"runner_id": running.RunnerID, "proposal_id": running.ID, "checkout": "busy", "model": "fixture/model#high", "state": "waiting",
			"started_at": "2026-12-09T09:00:00Z"},
	}})
	want(t, connect(t, dir).call(object{"op": "recent-runs", "limit": int64(50)}), invalid(""))
}

func TestRecentRunsIsBoundedAndPersonalOnly(t *testing.T) {
	now := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	var attributed atomic.Bool
	dir, s := fixture(t, Options{Enabled: []approval.Action{approval.Run}, Now: func() time.Time { return now },
		Attribute: func(int) (string, error) {
			if attributed.Load() {
				return "run_01m6a6ft00e81840g2081040g3", nil
			}
			return "", nil
		}}, socketLimits, false)
	for i := range 12 {
		launchFixtureRun(t, s.journal, fmt.Sprintf("repo-%02d", i), now.Add(time.Duration(i-12)*time.Minute))
	}
	reply := connect(t, dir).call(object{"op": "recent-runs"})
	runs, _ := reply["runs"].([]any)
	if reply["more"] != true || len(runs) != 10 || runs[0].(object)["checkout"] != "repo-11" || runs[9].(object)["checkout"] != "repo-02" {
		t.Fatalf("wrong bounded page: %v", reply)
	}
	attributed.Store(true)
	want(t, connect(t, dir).call(object{"op": "recent-runs"}), failure("forbidden"))
}
