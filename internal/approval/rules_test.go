package approval

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
)

func rulesRequest() Request {
	return Request{Type: Rules, Agent: "fixture", Reason: "private-claim", Params: Object{
		"rules": "rules: []\n", "private": `{"words":["private-word"]}`, "base": strings.Repeat("a", 64),
	}}
}

func freezeRules(t *testing.T, p Proposal) Frozen {
	t.Helper()
	f, err := Freeze(p, Binding{Account: who.Person, Destination: Object{"collector": "signal-collector", "base": p.Params["base"]}}, "")
	must(t, err)
	return f
}

func TestRulesFramesNeverDeliveredAcrossSequenceGap(t *testing.T) {
	sig := signalFake(t)
	dir := scratch(t)
	j := open(t, dir, t0)
	put(t, j, mergeRequest())
	drain(t, j, sig, who, DrainResult{Sent: 1})
	p := put(t, j, rulesRequest())
	f := freezeRules(t, p)
	must(t, j.ApproveAll([]Frozen{f}, []byte("fixture"), nil, t0))
	_, err := j.StartAsserted(p.ID, t0)
	must(t, err)
	if !j.ClaimDispatch(p.ID) {
		t.Fatal("missing one-shot claim")
	}
	must(t, j.SetResult(p.ID, Result{ConfirmedBy: "reply"}, t0))
	if j.DeliveryStatus().Waiting != 0 {
		t.Fatal("local action counted as waiting for delivery")
	}
	put(t, j, mergeRequest())
	must(t, j.Close())
	j = open(t, dir, t0)
	if st := j.DeliveryStatus(); st.Waiting != 1 || st.Delivered != 1 {
		t.Fatalf("unexpected outbox status: %+v", st)
	}
	drain(t, j, sig, who, DrainResult{Sent: 1})
	status(t, j, p.ID, t0, "executed")
	if !slices.Equal(sig.keys, []string{key(j, 1), key(j, 6)}) {
		t.Fatalf("local frames reached delivery or changed ordering: %v", sig.keys)
	}
	for _, body := range sig.posted {
		for _, v := range []string{string(Rules), p.ID, "private-claim", "private-word"} {
			if bytes.Contains(body, []byte(v)) {
				t.Fatal("local policy reached Signal")
			}
		}
	}
}

func TestHostileSignalRulesInWindow(t *testing.T) {
	j, seq := testWindowDispatchJournal(t)
	at := t0.Add(time.Second)
	p, err := j.Add(rulesRequest(), PeerLabel{Window: testProof(seq)}, at)
	must(t, err)
	f := freezeRules(t, p)
	if _, w, err := j.WindowRequest(p.ID, at); err != nil || w.Covered {
		t.Fatalf("standing coverage: %+v, %v", w, err)
	}
	if _, err := j.BeginWindowDispatch(f, at, func() bool { t.Error("rules acquired standing authority"); return true }); !errors.Is(err, ErrStale) {
		t.Fatalf("standing dispatch: %v", err)
	}
	cred, challenge := []byte("fixture"), make([]byte, 32)
	guard := WindowGuard{VaultHash: sha256.Sum256([]byte("fixture vault")), Changed: func() WindowEnd { return "" }}
	if err := j.ApproveWindow([]Frozen{f}, cred, challenge, at, NewWindowGrant(at), nil, guard); !errors.Is(err, ErrTransition) {
		t.Fatalf("window sheet: %v", err)
	}
	m, err := j.Add(mergeRequest(), PeerLabel{}, at)
	must(t, err)
	if err := j.ApproveAll([]Frozen{freeze(t, m, ""), f}, cred, challenge, at); !errors.Is(err, ErrTransition) {
		t.Fatalf("ordinary batch: %v", err)
	}
	if err := j.Approve(f, at); !errors.Is(err, ErrTransition) {
		t.Fatalf("no assertion: %v", err)
	}
	status(t, j, p.ID, at, "pending")
	must(t, j.ApproveAll([]Frozen{f}, cred, nil, at)) // positive control: the individual path still works
}

func TestRulesParametersAndFreeze(t *testing.T) {
	r := rulesRequest()
	must(t, r.check())
	for _, bad := range []string{`{"words": [],"labels":[]}`, `{"words":[],"words":[]}`, `[]`, `{"words":["` + strings.Repeat("é", 4_000) + `"]}`} {
		r.Params["private"] = bad
		if r.check() != Invalid("/params/private") {
			t.Fatal("accepted noncanonical or oversized JSON")
		}
	}
	p := put(t, open(t, scratch(t), t0), rulesRequest())
	f := freezeRules(t, p)
	f.Origin = "https://signal.example.test"
	if _, err := Freeze(p, f.Binding, ""); err != Invalid("/origin") {
		t.Fatalf("remote rules binding: %v", err)
	}
	f.Origin, f.Destination["base"] = "", strings.Repeat("b", 64)
	if _, err := Freeze(p, f.Binding, ""); err != Invalid("/destination/base") {
		t.Fatalf("different base binding: %v", err)
	}
}

func TestRulesOnlyKnownUnattemptedWritesCanResumeAfterReplay(t *testing.T) {
	dir := scratch(t)
	j := open(t, dir, t0)
	p := put(t, j, rulesRequest())
	f := freezeRules(t, p)
	must(t, j.ApproveAll([]Frozen{f}, []byte("fixture"), nil, t0))
	_, err := j.StartAsserted(p.ID, t0)
	must(t, err)
	if err := j.Unknown(p.ID, rulesSetupLockWait, t0); err != Invalid("/reason") {
		t.Fatalf("ordinary unknown transition conferred retry authority: %v", err)
	}
	must(t, j.DeferRulesForLock(p.ID, t0))
	must(t, j.Close())
	j = open(t, dir, t0)
	if v := status(t, j, p.ID, t0, "outcome_unknown"); !v.RulesWaitingForLock || j.ClaimDispatch(p.ID) {
		t.Fatal("deferral was lost or bypassed on replay")
	}
	_, err = j.ResumeRulesAfterLock(p.ID, t0)
	must(t, err)
	if _, err := j.ResumeRulesAfterLock(p.ID, t0); !errors.Is(err, ErrTransition) || !j.ClaimDispatch(p.ID) {
		t.Fatalf("resume is not a one-shot claim: %v", err)
	}
	if err := j.DeferRulesForLock(p.ID, t0); !errors.Is(err, ErrTransition) {
		t.Fatalf("a claimed write was deferred: %v", err)
	}
	// Simulate a crash after the resume and claim, before recording a result.
	must(t, j.Close())
	j = open(t, dir, t0)
	if v := status(t, j, p.ID, t0, "outcome_unknown"); v.RulesWaitingForLock || j.ClaimDispatch(p.ID) {
		t.Fatal("an uncertain write became retryable after replay")
	}
	if _, err := j.ResumeRulesAfterLock(p.ID, t0); !errors.Is(err, ErrTransition) {
		t.Fatalf("an uncertain write was resumed: %v", err)
	}
	if st := j.DeliveryStatus(); st.Waiting != 0 {
		t.Fatalf("local-only frames went to the Signal queue: %+v", st)
	}
}
