package approval

import (
	"crypto/sha256"
	"testing"
	"time"
)

func TestSignalWindowHashVectors(t *testing.T) {
	// Signal docs/approval-app/window-hashes.json.
	for _, tt := range []struct {
		a                                       Action
		expiry, proposal, salt, canonical, hash string
	}{
		{Merge, "2026-11-20T23:01:00.000Z", "apr_01m7x58vw1e40r2081040g2081", "5a170000000000000000000000000001",
			`{"action":"github.merge","not_after":"2026-11-20T23:01:00.000Z","proposal":"apr_01m7x58vw1e40r2081040g2081","salt":"5a170000000000000000000000000001","scope":"type","v":1}`,
			"sha256:0faa72f55512d57d2348d8dbe520dd08de948029207ec0de594be418c50354b6"},
		{Run, "2026-11-20T23:01:02.345Z", "apr_01m7x58vw2e81840g2081040g2", "5a170000000000000000000000000002",
			`{"action":"agent.run","not_after":"2026-11-20T23:01:02.345Z","proposal":"apr_01m7x58vw2e81840g2081040g2","salt":"5a170000000000000000000000000002","scope":"type","v":1}`,
			"sha256:39708cc3a5777cfae3b7dd7b78e634f9ad11143bfa541f7a0128f790cb20c4a1"},
	} {
		t.Run(string(tt.a), func(t *testing.T) {
			expiry, err := time.Parse(time.RFC3339, tt.expiry)
			must(t, err)
			g := NewWindowGrant(tt.a, expiry.Add(-WindowLifetime))
			o := g.statement(tt.proposal, tt.salt)
			b, err := Canonical(o)
			must(t, err)
			hash, err := digest(o)
			must(t, err)
			if string(b) != tt.canonical || hash != tt.hash {
				t.Fatalf("got %s, %s", b, hash)
			}
		})
	}
}

func openFixtureWindow(t *testing.T, j *Journal, at time.Time, destroy func()) Proposal {
	t.Helper()
	return openGuardedWindow(t, j, at, destroy, func() WindowEnd { return "" })
}

func openGuardedWindow(t *testing.T, j *Journal, at time.Time, destroy func(), changed func() WindowEnd) Proposal {
	t.Helper()
	if !j.passkeys.active() {
		must(t, EnrollPasskey(j.dir, j.passkeys.resetIndex, at, []byte("fixture vault"), func([]byte) error { return nil }, func() error { return nil }))
	}
	p, err := j.Add(Request{Type: Merge, Agent: "fixture", Reason: "fixture", Params: Object{
		"repo": "acme/app", "number": int64(1), "base": "main", "head": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "method": "squash",
	}}, PeerLabel{}, at)
	must(t, err)
	f, err := Freeze(p, Binding{Origin: "https://api.github.com", Account: "github:user:1",
		Destination: Object{"repository_id": int64(1), "pr": int64(1), "base": "main"}}, "")
	must(t, err)
	must(t, j.ApproveWindow(f, []byte("cred"), at, NewWindowGrant(Merge, at), destroy,
		WindowGuard{VaultHash: sha256.Sum256([]byte("fixture vault")), Changed: changed}))
	return p
}

func TestWindowRevocationAndReplay(t *testing.T) {
	for _, reason := range []WindowEnd{WindowExpired, WindowEndedByPerson, WindowLocked, WindowRestart,
		WindowSettingsChanged, WindowPasskeyReset, WindowVaultChanged, WindowPairingChanged, WindowReplaced} {
		t.Run(string(reason), func(t *testing.T) {
			dir := scratch(t)
			j, err := OpenJournal(dir, t0, "")
			must(t, err)
			defer j.Close()
			destroyed := 0
			var change WindowEnd
			p := openGuardedWindow(t, j, t0, func() { destroyed++ }, func() WindowEnd { return change })
			windows, err := j.Windows(t0)
			must(t, err)
			if len(windows) != 1 || destroyed != 0 || !windows[0].Expiry().Equal(t0.Add(WindowLifetime)) {
				t.Fatal("opening not live")
			}
			s := signalFake(t)
			drain(t, j, s, who, DrainResult{Sent: 2})
			v, err := j.StartAsserted(p.ID, t0)
			must(t, err)
			must(t, j.SetResult(v.ID, Result{ConfirmedBy: "reply", Native: "github:merge:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}, t0))
			switch reason {
			case WindowExpired:
				// Advance the wall clock by three hours without waiting for a monotonic timer.
				at := t0.Add(WindowLifetime - time.Millisecond)
				must(t, j.Expire(at))
				if destroyed != 0 {
					t.Fatal("expired before the wall deadline")
				}
				must(t, j.Expire(t0.Add(WindowLifetime)))
			case WindowEndedByPerson:
				must(t, j.EndWindow(p.ID, t0))
			case WindowLocked:
				must(t, j.LockWindows(t0))
			case WindowRestart:
				// Close without Shutdown to simulate crash replay of just the opening.
				must(t, j.Close())
				if destroyed != 1 {
					t.Fatal("close did not erase custody")
				}
				j, err = OpenJournal(dir, t0, "")
				must(t, err)
				defer j.Close()
			case WindowSettingsChanged:
				must(t, j.RecordLocal("settings_changed", t0))
			case WindowPasskeyReset:
				must(t, j.RecordLocal("passkeys_reset", t0))
			case WindowVaultChanged:
				ok, err := CheckPasskeyVault(dir, []byte("different"), t0)
				must(t, err)
				if ok {
					t.Fatal("vault mismatch accepted")
				}
			case WindowPairingChanged:
				change = WindowPairingChanged
				must(t, j.Expire(t0))
			case WindowReplaced:
				replacement := openFixtureWindow(t, j, t0, func() {})
				must(t, j.EndWindow(p.ID, t0)) // stale form must not end replacement
				windows, err := j.Windows(t0)
				must(t, err)
				if len(windows) != 1 || windows[0].Proposal != replacement.ID {
					t.Fatal("replacement was not live")
				}
				must(t, j.EndWindow(replacement.ID, t0))
			}
			windows, err = j.Windows(t0)
			must(t, err)
			if len(windows) != 0 || destroyed != 1 {
				t.Fatalf("revocation failed: windows=%d destroy=%d", len(windows), destroyed)
			}
			count := 3
			endIndex := 4
			if reason == WindowReplaced {
				count += 3
				endIndex++ // the replacement proposal is recorded before replacing the window
			}
			drain(t, j, s, who, DrainResult{Sent: count})
			end, err := ParseObject(s.stored[endIndex])
			must(t, err)
			m := obj(end["metadata"])
			if end["type"] != "app.window.ended" || end["sealed"] != nil || m["window"] != p.ID || m["reason"] != string(reason) {
				t.Fatalf("wrong end record: %v", end)
			}
			sequence := j.lastSeq
			must(t, j.Close())
			replayed, err := OpenJournal(dir, t0, "")
			must(t, err)
			defer replayed.Close()
			if reason == WindowReplaced {
				sequence++ // unstarted approval expires at restart, independently of its already ended window
			}
			if len(replayed.windows) != 0 || replayed.lastSeq != sequence {
				t.Fatal("replay resurrected or ended an already ended window")
			}
		})
	}
}

func TestWindowClockRollback(t *testing.T) {
	type sample struct{ wall, steady time.Duration } // elapsed from the opening on each clock
	for _, tc := range []struct {
		name   string
		sweeps []sample
	}{
		{"single rollback", []sample{
			{time.Minute, time.Minute}, {time.Minute - 2*time.Second, time.Minute + time.Second},
		}},
		{"rollback between sweeps", []sample{
			// Each sweep sees wall time advancing by 10 ms, even though a full second has elapsed.
			{10 * time.Millisecond, time.Second}, {20 * time.Millisecond, 2 * time.Second},
		}},
		{"one small step preserves the deadline", []sample{
			{time.Second, time.Second}, {500 * time.Millisecond, 1500 * time.Millisecond},
			{WindowLifetime - time.Millisecond, WindowLifetime + 999*time.Millisecond},
			{WindowLifetime, WindowLifetime + time.Second},
		}},
		{"sleep preserves the wall deadline", []sample{
			{time.Second, time.Second}, {WindowLifetime - time.Millisecond, time.Second}, {WindowLifetime, time.Second},
		}},
		{"three steady hours with wall held back", []sample{
			{WindowLifetime - 2*time.Second, WindowLifetime - 2*time.Second},
			{WindowLifetime - 2*time.Second, WindowLifetime},
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			j := open(t, scratch(t), t0)
			base := time.Now() // Add preserves the monotonic reading; the test advances it without sleeping.
			var steady time.Duration
			j.steadyNow = func() time.Time { return base.Add(steady) }
			destroyed := false
			openFixtureWindow(t, j, t0, func() { destroyed = true })
			for i, s := range tc.sweeps {
				steady = s.steady
				windows, err := j.Windows(t0.Add(s.wall))
				must(t, err)
				if i < len(tc.sweeps)-1 {
					if len(windows) != 1 || destroyed || !windows[0].Expiry().Equal(t0.Add(WindowLifetime)) {
						t.Fatalf("sweep at %+v changed the window before expiry", s)
					}
				} else if len(windows) != 0 || !destroyed {
					t.Fatalf("sweep at %+v did not expire the window and destroy custody", s)
				}
			}
			if e := j.queue[2]; e.Kind != "window_ended" || e.Reason != string(WindowExpired) {
				t.Fatalf("wrong end: %+v", e)
			}
		})
	}
}

func TestWindowExpiryPrecedesExplicitEnd(t *testing.T) {
	for _, tc := range []struct {
		name string
		end  func(*Journal, time.Time) error
	}{
		{"lock", (*Journal).LockWindows},
		{"settings", func(j *Journal, at time.Time) error { return j.RecordLocal("settings_changed", at) }},
		{"shutdown", (*Journal).Shutdown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			j := open(t, scratch(t), t0)
			destroyed := false
			p := openFixtureWindow(t, j, t0, func() { destroyed = true })
			must(t, tc.end(j, t0.Add(WindowLifetime+time.Second)))
			if len(j.windows) != 0 || !destroyed {
				t.Fatal("end did not clear the expired window")
			}
			if e := j.queue[2]; e.Kind != "window_ended" || e.ID != p.ID || e.Reason != string(WindowExpired) {
				t.Fatalf("wrong end: %+v", e)
			}
		})
	}
}

func TestSignalWindowRefusalStopsDeliveryNotApproval(t *testing.T) {
	j, err := OpenJournal(scratch(t), t0, "")
	must(t, err)
	defer j.Close()
	p := openFixtureWindow(t, j, t0, func() {})
	s := signalFake(t)
	s.script[key(j, 2)] = []refusal{{status: 400, code: "invalid", field: "/metadata/opens_window/statement_hash"}}
	drain(t, j, s, who, DrainResult{Sent: 1, Stopped: "refused:400:/metadata/opens_window/statement_hash"})
	_, err = j.StartAsserted(p.ID, t0)
	must(t, err)
	must(t, j.LockWindows(t0))
	must(t, j.ResumeDelivery())
	drain(t, j, s, who, DrainResult{Sent: 3})
}

func TestRunWindowIsTokenlessAndDoesNotReplaceMerge(t *testing.T) {
	j := open(t, scratch(t), t0)
	merge := openFixtureWindow(t, j, t0, func() {})
	p, err := j.Add(Request{Type: Run, Agent: "fixture", Reason: "fixture", Params: Object{
		"checkout": "fixture", "prompt": "test", "model": "a/b",
	}}, PeerLabel{}, t0)
	must(t, err)
	f, err := Freeze(p, Binding{Account: "local:fixture", Destination: Object{"checkout_id": "fixture", "branch": "main"}}, "")
	must(t, err)
	grant := NewWindowGrant(Run, t0)
	guard := WindowGuard{VaultHash: sha256.Sum256([]byte("fixture vault")), Changed: func() WindowEnd { return "" }}
	if err := j.ApproveWindow(f, []byte("cred"), t0, grant, func() {}, guard); err != ErrTransition {
		t.Fatal("run accepted a credential")
	}
	must(t, j.ApproveWindow(f, []byte("cred"), t0, grant, nil, guard))
	windows, err := j.Windows(t0)
	must(t, err)
	if len(windows) != 2 || windows[0].Proposal != merge.ID || windows[1].Proposal != p.ID {
		t.Fatalf("wrong windows: %+v", windows)
	}
	must(t, j.LockWindows(t0))
	drain(t, j, signalFake(t), who, DrainResult{Sent: 6})
}
