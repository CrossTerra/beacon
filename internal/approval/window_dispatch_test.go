package approval

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"reflect"
	"testing"
	"time"
)

func testProof(seq int64) *WindowPeer {
	return &WindowPeer{Sequence: seq, PID: 42, PIDVersion: 5, UniqueID: 23, AuditSession: 100001, ServiceSession: 100001,
		Coalitions: [2]uint64{3, 4}, ServiceCoalitions: [2]uint64{1, 2}, HoldsConnection: true}
}
func testWindowDispatchJournal(t *testing.T) (*Journal, int64) {
	t.Helper()
	j := open(t, scratch(t), t0)
	const vault = "fixture vault"
	must(t, EnrollPasskey(j.dir, 0, t0, []byte(vault), func([]byte) error { return nil }, func() error { return nil }))
	must(t, j.ApproveWindow(nil, []byte("cred"), make([]byte, 32), t0, NewWindowGrant(t0), nil,
		WindowGuard{VaultHash: sha256.Sum256([]byte(vault)), Changed: func() WindowEnd { return "" }, Bindings: map[Action]bool{Merge: true}}))
	w, err := j.Window(t0)
	must(t, err)
	return j, w.Sequence
}

func TestWindowDispatchDurableStartAndSignal(t *testing.T) {
	j, seq := testWindowDispatchJournal(t)
	at := t0.Add(time.Second)
	label := MergeDisplay{Title: "Display-only pull request title", Author: "untrusted-fixture-author"}
	p, err := j.AddMerge(mergeRequest(), PeerLabel{Window: testProof(seq)}, at, label)
	must(t, err)
	f := freeze(t, p, "")
	unlabeled := p
	unlabeled.MergeLabel = nil
	if !reflect.DeepEqual(f, freeze(t, unlabeled, "")) {
		t.Fatal("intake label affected the frozen request")
	}
	started, err := j.BeginWindowDispatch(f, at, func() bool { return true })
	must(t, err)
	if started.WindowSequence != seq || started.Status != "started" || started.asserted {
		t.Fatalf("wrong basis: %+v", started)
	}
	must(t, j.LockWindows(at))
	if !j.ClaimDispatch(p.ID) || j.ClaimDispatch(p.ID) {
		t.Fatal("started action lost its one-shot claim on window end")
	}
	must(t, j.SetResult(p.ID, Result{ConfirmedBy: "reply", Native: "github:merge:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}, at))
	sig := signalFake(t)
	drain(t, j, sig, who, DrainResult{Sent: 6})
	for _, body := range sig.stored {
		if bytes.Contains(body, []byte(label.Title)) || bytes.Contains(body, []byte(label.Author)) {
			t.Fatal("display-only label reached Signal")
		}
	}
	approved, err := ParseObject(sig.stored[2])
	must(t, err)
	m := obj(approved["metadata"])
	if m["via"] != "window" || m["window"] != key(j, 1) || len(m) != 8 {
		t.Fatalf("incorrect wire basis: %v", m)
	}
	dir := j.dir
	must(t, j.Close())
	replayed := open(t, dir, at)
	v, _, err := replayed.Get(p.ID, at)
	must(t, err)
	if v.Status != "executed" || v.WindowSequence != seq || replayed.ClaimDispatch(p.ID) {
		t.Fatalf("replay changed authority: %+v", v)
	}
}

func TestWindowDispatchRequiresLiveCoverage(t *testing.T) {
	for _, reason := range []string{"no window", "ended", "asked", "run", "before_open", "outside_session", "unsupported", "binding_unavailable", "missing_holder"} {
		t.Run(reason, func(t *testing.T) {
			var j *Journal
			var seq int64
			if reason == "no window" {
				j = open(t, scratch(t), t0)
			} else {
				j, seq = testWindowDispatchJournal(t)
			}
			r := mergeRequest()
			peer := PeerLabel{Window: testProof(seq)}
			switch reason {
			case "ended":
				must(t, j.LockWindows(t0))
			case "asked":
				r.ApprovalRequired = true
			case "run":
				peer.RunID = "run_01m7wyd4m0f858m2ga1850m2ga"
			case "before_open":
				peer.Window.Sequence = 0
			case "outside_session", "unsupported":
				peer.Window.Reason = reason
			case "binding_unavailable":
				j.window.bindings = nil
			case "missing_holder":
				peer.Window.HoldsConnection = false
			}
			p, err := j.Add(r, peer, t0)
			must(t, err)
			_, err = j.BeginWindowDispatch(freeze(t, p, ""), t0, func() bool { t.Error("credential acquired for uncovered request"); return true })
			if !errors.Is(err, ErrStale) {
				t.Fatalf("got %v", err)
			}
			v, _, err := j.Get(p.ID, t0)
			must(t, err)
			if v.Status != "pending" {
				t.Fatal("request changed state")
			}
		})
	}
}

func TestWindowTripwireAndOpeningBatchNotCounted(t *testing.T) {
	for _, tc := range []struct {
		name  string
		count int
		gap   time.Duration
	}{{"minute", 5, time.Second}, {"hour", 10, 13 * time.Second}} {
		t.Run(tc.name, func(t *testing.T) {
			j := open(t, scratch(t), t0)
			var steady time.Duration
			j.steadyNow = func() time.Time { return t0.Add(steady) }
			const vault = "fixture vault"
			must(t, EnrollPasskey(j.dir, 0, t0, []byte(vault), func([]byte) error { return nil }, func() error { return nil }))
			initial := put(t, j, mergeRequest())
			destroyed := false
			must(t, j.ApproveWindow([]Frozen{freeze(t, initial, "")}, []byte("cred"), make([]byte, 32), t0, NewWindowGrant(t0), func() { destroyed = true },
				WindowGuard{VaultHash: sha256.Sum256([]byte(vault)), Changed: func() WindowEnd { return "" }, Bindings: map[Action]bool{Merge: true}}))
			_, err := j.StartAsserted(initial.ID, t0)
			must(t, err)
			w, err := j.Window(t0)
			must(t, err)
			for i := 0; i <= tc.count; i++ {
				steady += tc.gap
				at := t0.Add(steady)
				p, err := j.Add(mergeRequest(), PeerLabel{Window: testProof(w.Sequence)}, at)
				must(t, err)
				_, err = j.BeginWindowDispatch(freeze(t, p, ""), at, func() bool {
					if i == tc.count {
						t.Error("tripwire allowed custody use")
					}
					return true
				})
				if i < tc.count {
					must(t, err)
					continue
				}
				if err != (Refusal{Code: "tripwire"}) || !destroyed {
					t.Fatalf("tripwire: %v", err)
				}
				e, ok := j.LastWindowEnd(at)
				if !ok || e.End != WindowTripwire {
					t.Fatalf("wrong end: %+v", e)
				}
			}
		})
	}
}

func TestUntrackedCoalitionDisablesCoverageAcrossRestart(t *testing.T) {
	const boot = "00000000-0000-0000-0000-000000000001"
	const next = "00000000-0000-0000-0000-000000000002"
	dir := scratch(t)
	j := open(t, dir, t0)
	blocked, err := j.CheckWindowCoalitionHistory(boot, false, t0)
	must(t, err)
	if !blocked {
		t.Fatal("allowed an untracked instance")
	}
	must(t, j.Close())
	j = open(t, dir, t0)
	blocked, err = j.CheckWindowCoalitionHistory(boot, true, t0)
	must(t, err)
	if !blocked {
		t.Fatal("restart forgot untracked descendants")
	}
	blocked, err = j.CheckWindowCoalitionHistory(next, true, t0)
	must(t, err)
	if blocked {
		t.Fatal("new boot inherited the old block")
	}
}
