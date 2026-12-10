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

func TestWindowPreflightAuditReplayHasNoAuthority(t *testing.T) {
	j, seq := testWindowDispatchJournal(t)
	at := t0.Add(time.Second)
	p, err := j.Add(mergeRequest(), PeerLabel{Window: testProof(seq)}, at)
	must(t, err)
	_, status, err := j.WindowRequest(p.ID, at)
	must(t, err)
	lastSeq := j.lastSeq
	must(t, j.RecordWindowPreflight(p.ID, status, "not_mergeable", true, at))
	if j.lastSeq != lastSeq {
		t.Fatal("a local preflight allocated a Signal sequence")
	}
	dir := j.dir
	must(t, j.Close())
	j = open(t, dir, at.Add(30*time.Second))
	v, window, wait, _, err := j.ActionStatus(p.ID, at.Add(30*time.Second))
	must(t, err)
	if window.Open || !wait || v.Version != p.Version || v.WindowPreflightCode != "not_mergeable" || v.Status != "pending" || v.Frozen != nil {
		t.Fatalf("preflight replay changed the proposal or lost the last code: %s/v%d %q, window %+v", v.Status, v.Version, v.WindowPreflightCode, window)
	}
	next, err := j.NextWindowDispatch(at.Add(30 * time.Second))
	must(t, err)
	if next != "" {
		t.Fatal("replay restored a pending retry")
	}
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
		limit int
		count int
		gap   time.Duration
	}{
		{"default hour", 0, 100, 15 * time.Second},
		{"configured hour", 12, 12, 15 * time.Second},
		{"hour takes precedence over minute", 5, 5, time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			j := open(t, scratch(t), t0)
			if tc.limit != 0 {
				must(t, j.SetWindowStartsPerHour(tc.limit))
			}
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
				v, _, err := j.Get(p.ID, at)
				must(t, err)
				if v.Status != "pending" || v.WindowSequence != 0 {
					t.Fatalf("over-limit request did not stay pending: %+v", v)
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
	blocked, err := j.CheckWindowCoalitionHistory(boot, false, t0, t0)
	must(t, err)
	if !blocked {
		t.Fatal("allowed an untracked instance")
	}
	must(t, j.Close())
	j = open(t, dir, t0)
	blocked, err = j.CheckWindowCoalitionHistory(boot, true, t0, t0)
	must(t, err)
	if !blocked {
		t.Fatal("restart forgot untracked descendants")
	}
	blocked, err = j.CheckWindowCoalitionHistory(next, true, t0, t0)
	must(t, err)
	if blocked {
		t.Fatal("new boot inherited the old block")
	}
}

func TestMissingHistoryRunStartTimesFailClosed(t *testing.T) {
	boot := t0
	for _, tc := range []struct {
		name string
		at   int64
		want bool
	}{
		{"before boot margin", boot.Add(-11 * time.Minute).UnixMilli(), false},
		{"within margin", boot.Add(-10 * time.Minute).UnixMilli(), true},
		{"after boot", boot.Add(time.Minute).UnixMilli(), true},
		{"unreadable time", 0, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := scratch(t)
			j := open(t, dir, t0)
			p := put(t, j, runRequest())
			must(t, j.Approve(freeze(t, p, ""), t0))
			must(t, appendFrame(j.file, frame{Kind: "started", ID: p.ID, Seq: j.lastSeq + 1, At: tc.at, Nonce: nonce()}))
			must(t, j.Close())
			j = open(t, dir, t0)
			if got := j.RunStartedThisBoot(boot); got != tc.want {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
		})
	}
}

func TestReplayRefusesStandaloneWindowApproval(t *testing.T) {
	for _, cred := range [][]byte{nil, []byte("credential")} {
		dir := scratch(t)
		j := open(t, dir, t0)
		p := put(t, j, mergeRequest())
		f := freeze(t, p, "")
		must(t, appendFrame(j.file, frame{Kind: "approved", ID: p.ID, Seq: j.lastSeq + 1, At: t0.UnixMilli(), Nonce: nonce(), Frozen: &f, WindowSeq: 1, CredentialID: cred}))
		must(t, j.Close())
		reopened, err := OpenJournal(dir, t0, "")
		if reopened != nil || !errors.Is(err, ErrCorrupt) {
			t.Fatalf("forged approval accepted (credential present: %v): %v", len(cred) != 0, err)
		}
	}
}

func TestTripwireSurvivesRenewLockAndRestart(t *testing.T) {
	for _, mode := range []string{"renew", "end now", "tripwire", "service restart"} {
		t.Run(mode, func(t *testing.T) {
			const boot = "00000000-0000-0000-0000-000000000001"
			const vault = "fixture vault"
			hourlyLimit := 12
			if mode == "service restart" {
				hourlyLimit = 200 // Exercise the full replay history.
			}
			dir := scratch(t)
			j := open(t, dir, t0)
			base := time.Now()
			at := t0
			up := time.Hour
			setClock := func() {
				must(t, j.SetWindowStartsPerHour(hourlyLimit))
				j.steadyNow = func() time.Time { return base.Add(up) }
				j.SetWindowLimitClock(boot, func() (time.Duration, bool) { return up, true })
			}
			setClock()
			must(t, EnrollPasskey(dir, 0, t0, []byte(vault), func([]byte) error { return nil }, func() error { return nil }))
			openWindow := func() int64 {
				t.Helper()
				must(t, j.ApproveWindow(nil, []byte("cred"), make([]byte, 32), at, NewWindowGrant(at), nil,
					WindowGuard{VaultHash: sha256.Sum256([]byte(vault)), Changed: func() WindowEnd { return "" }, Bindings: map[Action]bool{Merge: true}}))
				w, err := j.Window(at)
				must(t, err)
				return w.Sequence
			}
			advance := func(d time.Duration) { at = at.Add(d); up += d }
			try := func(seq int64) error {
				t.Helper()
				p, err := j.Add(mergeRequest(), PeerLabel{Window: testProof(seq)}, at)
				must(t, err)
				_, err = j.BeginWindowDispatch(freeze(t, p, ""), at, func() bool { return true })
				return err
			}
			trips := func(seq int64) {
				t.Helper()
				if err := try(seq); err != (Refusal{Code: "tripwire"}) {
					t.Fatalf("expected tripwire, got %v", err)
				}
			}
			seq := openWindow()
			if mode == "service restart" {
				// An older dispatch must not displace any of the 200 still within the hour.
				must(t, try(seq))
				advance(time.Hour)
			}
			for range hourlyLimit {
				advance(13 * time.Second)
				must(t, try(seq))
			}
			switch mode {
			case "end now":
				must(t, j.EndWindow(seq, at))
			case "tripwire":
				trips(seq)
			case "service restart":
				must(t, j.Close())
				j = open(t, dir, at)
				setClock()
			}
			advance(time.Minute)
			trips(openWindow())
			advance(time.Hour)
			must(t, try(openWindow()))
		})
	}
}
