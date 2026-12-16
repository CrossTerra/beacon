package approval

import (
	"errors"
	"testing"
	"time"
)

func TestWorkLoopOnlyBeaconProposesItAndOneAssertionApprovesIt(t *testing.T) {
	at := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	dir := scratch(t)
	j, err := OpenJournal(dir, at, "")
	must(t, err)
	t.Cleanup(func() { _ = j.Close() })
	params := Object{"checkout": "playbook", "model": "anthropic/claude-x", "agent": "work-loop"}
	if WorkLoop.WindowEligible() || !WorkLoop.local() || !WorkLoop.PresenceApproved() || WorkLoop.ParamsSchema() == nil {
		t.Fatal("work loop type flags")
	}
	for _, bad := range []Object{
		{"checkout": "playbook"},
		{"checkout": "playbook", "model": "anthropic/claude-x", "agent": "Bad"},
		{"checkout": "playbook", "model": "anthropic/claude-x", "prompt": "x"},
	} {
		if WorkLoop.CheckParams(bad) == nil {
			t.Errorf("accepted %v", bad)
		}
	}
	// A socket peer's proposal of the type is refused: only Beacon's own shape is accepted.
	if _, err := j.Add(Request{Type: WorkLoop, Agent: "assistant", Reason: "start", Params: params}, PeerLabel{PID: 42}, at); err == nil {
		t.Fatal("a socket peer proposed the work loop")
	}
	p, err := j.AddWorkLoop(params, at)
	must(t, err)
	q, err := j.AddWorkLoop(params, at)
	must(t, err)
	if p.WindowEligible() || p.BatchEligible() || !p.SignalLocalOnly || p.queuesSignalRecord("approved") {
		t.Fatal("unsafe work loop routing")
	}
	binding := Binding{Account: "darwin:user:fixture", Destination: Object{"checkout_id": "vol:1/inode:2", "branch": "main"}}
	f, err := Freeze(p, binding, "")
	must(t, err)
	g, err := Freeze(q, binding, "")
	must(t, err)
	if !errors.Is(j.ApproveAll([]Frozen{f}, nil, nil, at), ErrTransition) {
		t.Fatal("approved without a passkey credential")
	}
	if !errors.Is(j.ApproveAll([]Frozen{f, g}, []byte{1}, make([]byte, 32), at), ErrTransition) {
		t.Fatal("two work loop starts shared a batch")
	}
	must(t, j.ApproveAll([]Frozen{f}, []byte{1}, nil, at))
	_, err = j.StartAsserted(p.ID, at) // left started: a restart fails it
	must(t, err)
	must(t, j.Close())
	j, err = OpenJournal(dir, at.Add(time.Minute), "")
	must(t, err)
	v, _, err := j.Get(p.ID, at.Add(time.Minute))
	must(t, err)
	if v.Status != "failed" || v.Outcome == nil || v.Outcome.Error != GmailRestartBeforeDispatch {
		t.Fatalf("after restart: %s %+v", v.Status, v.Outcome)
	}
	if w, _, err := j.Get(q.ID, at.Add(time.Minute)); err != nil || w.Status != "pending" {
		t.Fatalf("the other proposal after replay: %s %v", w.Status, err)
	}
}

func TestWorkLoopMessagesAreJournaledAndReplayed(t *testing.T) {
	at := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	dir := scratch(t)
	j, err := OpenJournal(dir, at, "")
	must(t, err)
	if !errors.Is(j.RecordWorkLoopMessage("hello", "queue", at), ErrTransition) {
		t.Fatal("recorded a message with no passkey enrolled")
	}
	must(t, EnrollPasskey(dir, 0, at, []byte("vault"), func([]byte) error { return nil }, func() error { return nil }))
	for _, bad := range [][2]string{{"", "queue"}, {"   ", "queue"}, {"x", "now"}, {string(make([]rune, WorkLoopMessageMax+1)), "steer"}} {
		if j.RecordWorkLoopMessage(bad[0], bad[1], at) == nil {
			t.Errorf("recorded %q %q", bad[0], bad[1])
		}
	}
	must(t, j.RecordWorkLoopMessage("Work on the flaky test first.", "steer", at))
	must(t, j.RecordWorkLoopMessageResult(true, at))
	must(t, j.RecordWorkLoopMessage("Then stop.", "queue", at))
	must(t, j.RecordWorkLoopMessageResult(false, at))
	must(t, j.Close())
	j, err = OpenJournal(dir, at.Add(time.Minute), "")
	must(t, err)
	must(t, j.Close())
}

// Of all supervised runs, only the work loop's job may propose review loops (DEC-120) and Gmail sends (DEC-122).
func TestWorkLoopJobMayProposeReviewLoopsAndGmailSends(t *testing.T) {
	at := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	dir := scratch(t)
	j, err := OpenJournal(dir, at, "")
	must(t, err)
	t.Cleanup(func() { _ = j.Close() })
	p, err := j.AddWorkLoop(Object{"checkout": "playbook", "model": "anthropic/claude-x"}, at)
	must(t, err)
	const job, other = "run_01m6a6ft00e81840g2081040g3", "run_01m6a6ft00e81840g2081040g4"
	if !errors.Is(j.RecordWorkLoopJob(p.ID, job, at), ErrTransition) {
		t.Fatal("recorded a job for a work loop that has not started")
	}
	f, err := Freeze(p, Binding{Account: "darwin:user:fixture", Destination: Object{"checkout_id": "vol:1/inode:2", "branch": "main"}}, "")
	must(t, err)
	must(t, j.ApproveAll([]Frozen{f}, []byte{1}, nil, at))
	_, err = j.StartAsserted(p.ID, at)
	must(t, err)
	must(t, j.RecordWorkLoopJob(p.ID, job, at))
	if !errors.Is(j.RecordWorkLoopJob(p.ID, job, at), ErrTransition) {
		t.Fatal("recorded the same job twice")
	}
	if !j.IsWorkLoopJob(job) || j.IsWorkLoopJob(other) || j.IsWorkLoopJob("") {
		t.Fatal("IsWorkLoopJob")
	}
	loop := loopRequest()
	fromLoop, err := j.Add(loop, PeerLabel{RunID: job}, at)
	must(t, err)
	if _, err := j.Add(loop, PeerLabel{RunID: other}, at); err == nil {
		t.Fatal("another supervised run proposed a review loop")
	}
	mail := Request{Type: GmailSend, Agent: "loop", Reason: "Tell Alice it shipped.", Params: newGmailParams(), ApprovalRequired: true}
	place := GmailPlacement{Account: "owner@example.test"}
	mailFromLoop, err := j.AddGmail(mail, PeerLabel{RunID: job}, at, place)
	must(t, err)
	if mailFromLoop.BatchEligible() {
		t.Fatal("the loop's Gmail send can join a batch")
	}
	if _, err := j.AddGmail(mail, PeerLabel{RunID: other}, at, place); err == nil {
		t.Fatal("another supervised run proposed a Gmail send")
	}
	must(t, j.Close())
	j, err = OpenJournal(dir, at.Add(time.Minute), "")
	must(t, err)
	if !j.IsWorkLoopJob(job) {
		t.Fatal("the job was not replayed")
	}
	if v, _, err := j.Get(fromLoop.ID, at.Add(time.Minute)); err != nil || v.Peer.RunID != job {
		t.Fatalf("the loop's review loop after replay: %+v %v", v.Peer, err)
	}
	if v, _, err := j.Get(mailFromLoop.ID, at.Add(time.Minute)); err != nil || v.Peer.RunID != job || v.Type != GmailSend {
		t.Fatalf("the loop's Gmail send after replay: %+v %v", v.Peer, err)
	}
}
