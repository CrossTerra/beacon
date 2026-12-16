package approval

import (
	"encoding/json"
	"errors"
	"os"
	"testing"
	"time"
)

func publishedRecordShape(t *testing.T) *recordShape {
	t.Helper()
	b, err := os.ReadFile(contractDir + "records.schema.json")
	must(t, err)
	var shape recordShape
	must(t, json.Unmarshal(b, &shape))
	return &shape
}

func TestRefusedRunIsTerminalAndDeliveredAsDecline(t *testing.T) {
	dir := scratch(t)
	j := open(t, dir, t0)
	p := put(t, j, runRequest())
	merge := put(t, j, mergeRequest())
	for _, tc := range []struct {
		id, code string
		version  int64
	}{
		{p.ID, "continue_running", 0},          // a refusal a later state can lift
		{p.ID, "checkout_busy", 0},             // queued, never refused
		{p.ID, "continue_other_target", 2},     // a version the preflight did not check
		{merge.ID, "continue_other_target", 0}, // runs only
	} {
		if err := j.Refuse(tc.id, tc.version, tc.code, t0); !errors.Is(err, ErrTransition) {
			t.Fatalf("Refuse(%s, %s) = %v, want ErrTransition", tc.id, tc.code, err)
		}
	}
	must(t, j.Refuse(p.ID, p.Version, "continue_other_target", t0))
	v := status(t, j, p.ID, t0, RunRefused)
	if v.TransitionReason != "continue_other_target" || v.Frozen != nil || v.Approvable() {
		t.Fatalf("refused run: %+v", v)
	}
	if err := j.Refuse(p.ID, 0, "continue_other_target", t0); !errors.Is(err, ErrTransition) {
		t.Fatal("a refused run was refused again")
	}
	if err := j.Approve(freeze(t, p, ""), t0); err == nil {
		t.Fatal("a refused run was approved")
	}
	pending, err := j.Pending(t0)
	must(t, err)
	if len(pending) != 1 || pending[0].ID != merge.ID {
		t.Fatal("a refused run stayed pending")
	}
	_, _, passkey, _, err := j.ActionStatus(p.ID, t0)
	if err != nil || passkey {
		t.Fatalf("a refused run is waiting on a passkey: %v %v", passkey, err)
	}

	// The refusal is delivered like other terminal outcomes, in the published decline shape.
	fake := signalFake(t)
	drain(t, j, fake, who, DrainResult{Sent: 3})
	shape := publishedRecordShape(t)
	var declined Object
	for _, wire := range fake.stored {
		record, err := ParseObject(wire)
		must(t, err)
		if !shape.accepts(record) {
			t.Fatalf("%s does not match a published record shape", record["type"])
		}
		if m := obj(record["metadata"]); m["proposal"] == p.ID && record["type"] != "app.action.proposed" {
			declined = record
		}
	}
	m := obj(declined["metadata"])
	if declined["type"] != "app.action.declined" || m["reason"] != "continue_other_target" || declined["sealed"] != nil ||
		declined["subject"] != "agent-run:winton:"+p.RunnerID[len("run_"):] {
		t.Fatalf("refusal record: %v", declined)
	}

	// Replay keeps the terminal state.
	must(t, j.Close())
	j = open(t, dir, t0.Add(time.Second))
	if v := status(t, j, p.ID, t0.Add(time.Second), RunRefused); v.TransitionReason != "continue_other_target" {
		t.Fatalf("replay lost the refusal code: %q", v.TransitionReason)
	}
}

// settledRun approves, launches and closes a run, with session as its recorded OpenCode session.
func settledRun(t *testing.T, j *Journal, session string, close bool) Proposal {
	t.Helper()
	p := put(t, j, runRequest())
	must(t, j.ApproveAll([]Frozen{freeze(t, p, "")}, []byte("fixture-assertion"), nil, t0))
	_, err := j.StartAsserted(p.ID, t0)
	must(t, err)
	_, err = j.ClaimRunDispatch(p.ID, 42, t0)
	must(t, err)
	must(t, j.SetResult(p.ID, Result{ConfirmedBy: "reply"}, t0))
	must(t, j.RecordRunner(p.ID, RunnerEvent{Kind: RunnerWorking}, t0))
	if close {
		must(t, j.RecordRunner(p.ID, RunnerEvent{Kind: RunnerFinished, Text: "done", SessionID: session}, t0))
		must(t, j.RecordRunner(p.ID, RunnerEvent{Kind: RunnerClosed}, t0))
	}
	return p
}

func TestRunContinuationRefusesEarlyOnlyWhenFinal(t *testing.T) {
	const session = "ses_dcb1a19a1ffeabcdefghijklmn"
	j := open(t, scratch(t), t0)
	pending := put(t, j, runRequest())
	declined := put(t, j, runRequest())
	must(t, j.Decline(declined.ID, "", t0))
	running := settledRun(t, j, "", false)
	noSession := settledRun(t, j, "", true)
	closed := settledRun(t, j, session, true)
	continuing := func(prior, checkout string) Object {
		return Object{"checkout": checkout, "prompt": "more", "model": "anthropic/claude-opus-5", "continue": prior}
	}
	for _, tc := range []struct {
		name, prior, checkout string
		intake, review        string // "" accepts; review uses the matching directory identity "x"
		final                 bool
	}{
		{"unknown", "run_01m7x1v080ec1r60r30c1g60r3", "signal", "continue_unknown", "continue_unknown", true},
		{"pending", pending.RunnerID, "signal", "", "continue_running", false},
		{"pending other name", pending.RunnerID, "other", "continue_other_target", "continue_other_target", true},
		{"running", running.RunnerID, "signal", "", "continue_running", false},
		{"running other name", running.RunnerID, "other", "continue_other_target", "continue_other_target", true},
		{"declined", declined.RunnerID, "signal", "continue_no_session", "continue_no_session", true},
		{"closed without session", noSession.RunnerID, "signal", "continue_no_session", "continue_no_session", true},
		{"closed with session", closed.RunnerID, "signal", "", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			params := continuing(tc.prior, tc.checkout)
			if got := refusalCodeOf(j.CheckRunContinuation(params, PeerLabel{})); got != tc.intake {
				t.Fatalf("intake = %q, want %q", got, tc.intake)
			}
			_, _, _, err := j.RunContinuation(params, "x")
			if got := refusalCodeOf(err); got != tc.review {
				t.Fatalf("review = %q, want %q", got, tc.review)
			}
			if code, final := FinalRunRefusal(err); final != tc.final || final && code != tc.review {
				t.Fatalf("final = %v (%q), want %v", final, code, tc.final)
			}
		})
	}
	// Review compares directory identity, which intake leaves to the pinned directory.
	_, _, _, err := j.RunContinuation(continuing(closed.RunnerID, "signal"), "vol:1/inode:9")
	if code, final := FinalRunRefusal(err); !final || code != "continue_other_target" {
		t.Fatalf("another directory: %v", err)
	}
}

func refusalCodeOf(err error) string {
	var r Refusal
	if errors.As(err, &r) {
		return r.Code
	}
	if err != nil {
		return err.Error()
	}
	return ""
}

func TestQueuedApprovedRunWaitsForItsCheckout(t *testing.T) {
	dir := scratch(t)
	j := open(t, dir, t0)
	holder := settledRun(t, j, "", false)
	p, q, r := put(t, j, runRequest()), put(t, j, runRequest()), put(t, j, runRequest())
	if err := j.QueueApprovedRun(p.ID, holder.ID, t0); !errors.Is(err, ErrTransition) {
		t.Fatal("a pending run was queued as approved")
	}
	for _, x := range []Proposal{p, q} {
		must(t, j.ApproveAll([]Frozen{freeze(t, x, "")}, []byte("fixture-assertion"), nil, t0))
		must(t, j.QueueApprovedRun(x.ID, holder.ID, t0))
	}
	must(t, j.QueueApprovedRun(p.ID, holder.ID, t0)) // refreshing the holder writes no second frame
	v := status(t, j, p.ID, t0, "approved")
	if w := v.CheckoutWait; w == nil || !w.Approved || w.Holder != holder.ID || w.HolderRunner != holder.RunnerID {
		t.Fatalf("queued state: %+v", v.CheckoutWait)
	}
	if queued := j.QueuedRuns(); len(queued) != 2 || queued[0].ID != p.ID {
		t.Fatalf("queued runs: %d", len(queued))
	}
	later := t0.Add(9 * time.Minute)
	status(t, j, p.ID, later, "approved")
	if _, err := j.StartAsserted(p.ID, later); err != nil {
		t.Fatalf("a queued run could not start once its checkout was free: %v", err)
	}
	must(t, j.CancelQueuedRun(q.ID, 0, later))
	if v := status(t, j, q.ID, later, "expired"); v.TransitionReason != RunCancelled || v.StartedAt != (time.Time{}) {
		t.Fatalf("cancelled queued run: %+v", v)
	}
	if err := j.CancelQueuedRun(p.ID, 0, later); !errors.Is(err, ErrTransition) {
		t.Fatal("a started run was cancelled as queued")
	}
	nearExpiry := r.ExpiresAt.Add(-time.Minute)
	must(t, j.ApproveAll([]Frozen{freeze(t, r, "")}, []byte("fixture-assertion"), nil, nearExpiry))
	must(t, j.QueueApprovedRun(r.ID, holder.ID, nearExpiry))
	if v := status(t, j, r.ID, r.ExpiresAt, "expired"); v.TransitionReason != "proposal_expired" || !v.QueuedRunExpired() {
		t.Fatalf("a queued run outlived its proposal: %q", v.TransitionReason)
	}

	// A restart restores no queue or authority: replay accepts the queue frames and expires the rest.
	later = r.ExpiresAt.Add(time.Second)
	s, err := j.Add(runRequest(), PeerLabel{}, later)
	must(t, err)
	must(t, j.ApproveAll([]Frozen{freeze(t, s, "")}, []byte("fixture-assertion"), nil, later))
	must(t, j.QueueApprovedRun(s.ID, holder.ID, later))
	must(t, j.Close())
	j = open(t, dir, later)
	if v := status(t, j, s.ID, later, "expired"); v.TransitionReason != "restart_before_start" || v.CheckoutWait != nil {
		t.Fatalf("restart kept a queued approval: %q", v.TransitionReason)
	}
	status(t, j, q.ID, later, "expired")
}

func TestQueuedRunStartWindowDelivery(t *testing.T) {
	j := open(t, scratch(t), t0)
	onTime, late := put(t, j, runRequest()), put(t, j, runRequest())
	for _, p := range []Proposal{onTime, late} {
		must(t, j.ApproveAll([]Frozen{freeze(t, p, "")}, []byte("fixture-assertion"), nil, t0))
		must(t, j.QueueApprovedRun(p.ID, "", t0))
	}
	boundary := t0.Add(10 * time.Minute)
	_, err := j.StartAsserted(onTime.ID, boundary)
	must(t, err)
	if _, err := j.StartAsserted(late.ID, boundary.Add(time.Millisecond)); !errors.Is(err, ErrTransition) {
		t.Fatalf("start past the window: %v", err)
	}
	v := status(t, j, late.ID, boundary.Add(time.Second), "expired")
	if v.TransitionReason != StartWindowPassed || !v.QueuedRunExpired() || !v.StartedAt.IsZero() {
		t.Fatalf("late run did not expire before start: %+v", v)
	}
	// Delivery is still live after the late run expires: the next proposal, approval and start
	// all pass. Nothing reuses the old passkey approval.
	at := boundary.Add(time.Second)
	fresh, err := j.Add(runRequest(), PeerLabel{}, at)
	must(t, err)
	must(t, j.ApproveAll([]Frozen{freeze(t, fresh, "")}, []byte("fresh-assertion"), nil, at))
	_, err = j.StartAsserted(fresh.ID, at)
	must(t, err)

	fake := signalFake(t)
	fake.checkRunStartWindow = true
	drain(t, j, fake, who, DrainResult{Sent: 9})
	drain(t, j, fake, who, DrainResult{})
	var terminal []string
	for _, b := range fake.stored {
		r, err := ParseObject(b)
		must(t, err)
		if m := obj(r["metadata"]); m["proposal"] == late.ID && r["type"] != "app.action.proposed" && r["type"] != "app.action.approved" {
			terminal = append(terminal, text(r, "type")+":"+text(m, "reason"))
		}
	}
	if len(terminal) != 1 || terminal[0] != "app.action.expired:"+StartWindowPassed {
		t.Fatalf("the late run must deliver only expiry, not start: %v", terminal)
	}
}
