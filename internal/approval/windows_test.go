package approval

import (
	"bufio"
	"crypto/sha256"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/CrossTerra/beacon/internal/contracttest"
)

func TestSignalWindowHashVectors(t *testing.T) {
	var vectors []struct {
		Inputs struct {
			windowOpening
			Person, Journal string
		}
		Canonical string
		Hash      string `json:"statement_hash"`
	}
	b, err := os.ReadFile("../../contracts/window-hashes.json")
	must(t, err)
	must(t, json.Unmarshal(b, &vectors))
	if len(vectors) == 0 {
		t.Fatal("missing window vectors")
	}
	rows := fixture(t, "window-hashes")
	for i, v := range vectors {
		o := v.Inputs.statement(v.Inputs.Journal, v.Inputs.Person)
		canonical, err := Canonical(o)
		must(t, err)
		hash, err := digest(o)
		must(t, err)
		if *contracttest.Update {
			obj(rows[i])["canonical"], obj(rows[i])["statement_hash"] = string(canonical), hash
		} else if string(canonical) != v.Canonical || hash != v.Hash {
			t.Fatalf("got %s, %s", canonical, hash)
		}
	}
	if *contracttest.Update {
		contracttest.Write(t, contractDir+"window-hashes.json", rows)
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
	must(t, j.ApproveWindow([]Frozen{f}, []byte("cred"), make([]byte, 32), at, NewWindowGrant(at), destroy,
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
			window, err := j.Window(t0)
			must(t, err)
			if window == nil || destroyed != 0 || !window.Expiry().Equal(t0.Add(WindowLifetime)) {
				t.Fatal("opening not live")
			}
			s := signalFake(t)
			drain(t, j, s, who, DrainResult{Sent: 3})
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
				must(t, j.EndWindow(window.Sequence, t0))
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
				old := window.Sequence
				openFixtureWindow(t, j, t0, func() {})
				must(t, j.EndWindow(old, t0))
				replacement, err := j.Window(t0)
				must(t, err)
				if replacement == nil || replacement.Sequence == old {
					t.Fatal("replacement not live")
				}
				must(t, j.EndWindow(replacement.Sequence, t0))
			}
			window, err = j.Window(t0)
			must(t, err)
			if window != nil || destroyed != 1 {
				t.Fatalf("revocation failed: window=%v destroy=%d", window, destroyed)
			}
			count := 3
			endIndex := 5
			if reason == WindowReplaced {
				count += 4
				endIndex++ // the replacement proposal is recorded before replacing the window
			}
			drain(t, j, s, who, DrainResult{Sent: count})
			end, err := ParseObject(s.stored[endIndex])
			must(t, err)
			m := obj(end["metadata"])
			if end["type"] != "app.window.ended" || end["sealed"] != nil || m["window"] != key(j, 2) || m["reason"] != string(reason) {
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
			if replayed.window != nil || replayed.lastSeq != sequence {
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
			{time.Minute, time.Minute}, {time.Minute - 31*time.Second, time.Minute + time.Second},
		}},
		{"rollback between sweeps", []sample{
			// Wall time keeps advancing, but falls more than 30 seconds behind.
			{time.Second, 20 * time.Second}, {2 * time.Second, 40 * time.Second},
		}},
		{"one small step preserves the deadline", []sample{
			{time.Second, time.Second}, {700 * time.Millisecond, time.Second},
			{WindowLifetime - time.Second, WindowLifetime - 700*time.Millisecond},
			{WindowLifetime, WindowLifetime + 300*time.Millisecond},
		}},
		{"sleep preserves the wall deadline", []sample{
			{time.Second, time.Second}, {WindowLifetime - time.Millisecond, time.Second}, {WindowLifetime, time.Second},
		}},
		{"rollback after observed sleep", []sample{
			{time.Hour, time.Minute}, {time.Hour - 45*time.Second, time.Minute + time.Second},
		}},
		{"three steady hours with wall held back", []sample{
			{WindowLifetime - 2*time.Second, WindowLifetime - 2*time.Second},
			{WindowLifetime - 2*time.Second, WindowLifetime},
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			j := open(t, scratch(t), t0)
			base := time.Now() // Add preserves the monotonic reading; the test advances it without sleeping.
			var clock sample
			j.windowClockSample = func() (time.Time, time.Time) { return t0.Add(clock.wall), base.Add(clock.steady) }
			destroyed := false
			openFixtureWindow(t, j, t0, func() { destroyed = true })
			for i, s := range tc.sweeps {
				clock = s
				window, err := j.Window(t0.Add(s.wall))
				must(t, err)
				if i < len(tc.sweeps)-1 {
					if window == nil || destroyed || !window.Expiry().Equal(t0.Add(WindowLifetime)) {
						t.Fatalf("sweep at %+v changed the window before expiry", s)
					}
				} else if window != nil || !destroyed {
					t.Fatalf("sweep at %+v did not expire the window and destroy custody", s)
				}
			}
			if e := j.queue[3]; e.Kind != "window_ended" || e.Reason != string(WindowExpired) {
				t.Fatalf("wrong end: %+v", e)
			}
		})
	}
}

func TestWindowSweepAfterSlowPreflightUsesOneClockSample(t *testing.T) {
	j := open(t, scratch(t), t0)
	now := t0
	steady := time.Now()
	j.windowClockSample = func() (time.Time, time.Time) { return now, steady }
	destroyed := false
	openFixtureWindow(t, j, now, func() { destroyed = true })
	now, steady = now.Add(time.Minute), steady.Add(time.Minute)
	beforePreflight := now
	// Even a stall longer than the rollback tolerance must not look like a rollback.
	now, steady = now.Add(45*time.Second), steady.Add(45*time.Second)
	w, err := j.Window(beforePreflight)
	must(t, err)
	if w == nil || destroyed {
		t.Fatal("slow preflight expired an open window")
	}
	now = t0.Add(WindowLifetime)
	w, err = j.Window(beforePreflight)
	must(t, err)
	if w != nil || !destroyed {
		t.Fatal("stale caller hid the wall deadline")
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
		{"vault mismatch", func(j *Journal, at time.Time) error {
			_, err := CheckPasskeyVault(j.dir, []byte("different"), at)
			return err
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			j := open(t, scratch(t), t0)
			destroyed := false
			openFixtureWindow(t, j, t0, func() { destroyed = true })
			must(t, tc.end(j, t0.Add(WindowLifetime+time.Second)))
			if j.window != nil || !destroyed {
				t.Fatal("end did not clear the expired window")
			}
			if e := j.queue[3]; e.Kind != "window_ended" || e.WindowSeq != 2 || e.Reason != string(WindowExpired) {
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
	s.script[key(j, 2)] = []refusal{{status: 400, code: "invalid", field: "/metadata/statement_hash"}}
	drain(t, j, s, who, DrainResult{Sent: 1, Stopped: "refused:400:/metadata/statement_hash"})
	_, err = j.StartAsserted(p.ID, t0)
	must(t, err)
	must(t, j.LockWindows(t0))
	must(t, j.ResumeDelivery())
	drain(t, j, s, who, DrainResult{Sent: 4})
}

func TestWindowCommitRejectsIneligibleItemsAndSharesWireTime(t *testing.T) {
	j := open(t, scratch(t), t0)
	must(t, EnrollPasskey(j.dir, 0, t0, []byte("fixture vault"), func([]byte) error { return nil }, func() error { return nil }))
	mk := func(at time.Time) Frozen {
		p, err := j.Add(mergeRequest(), PeerLabel{}, at)
		must(t, err)
		f, err := Freeze(p, Binding{Origin: "https://api.github.com", Account: "github:user:1", Destination: Object{"repository_id": int64(1), "pr": int64(140), "base": "main"}}, "")
		must(t, err)
		return f
	}
	expired := mk(t0.Add(-Lifetime))
	decided := mk(t0)
	must(t, j.Decline(decided.ID, "", t0))
	a, b := mk(t0), mk(t0)
	at := t0.Add(345 * time.Millisecond)
	openWindow := func(items []Frozen) error {
		return j.ApproveWindow(items, []byte("cred"), make([]byte, 32), at, NewWindowGrant(at), nil, WindowGuard{VaultHash: sha256.Sum256([]byte("fixture vault")), Changed: func() WindowEnd { return "" }})
	}
	for _, items := range [][]Frozen{{a, a}, {a, decided}, {a, expired}, make([]Frozen, ApproveAllLimit+1)} {
		if err := openWindow(items); err == nil {
			t.Fatal("invalid opening succeeded")
		}
		if j.window != nil || j.states[a.ID].Status != "pending" {
			t.Fatal("partial approval")
		}
	}
	// A successful transaction sends the opening before both approvals, in assertion order.
	must(t, openWindow([]Frozen{b, a}))
	if err := openWindow([]Frozen{b}); err == nil {
		t.Fatal("a listed request was asserted again")
	}
	s := signalFake(t)
	drain(t, j, s, who, DrainResult{Sent: int(j.lastSeq)})
	n := len(s.stored)
	opening, err := ParseObject(s.stored[n-3])
	must(t, err)
	if opening["type"] != "app.window.opened" || opening["occurred_at"] != timestamp(at) {
		t.Fatalf("wrong opening %v", opening)
	}
	list := obj(opening["metadata"])["approved"].([]any)
	for i, f := range []Frozen{b, a} {
		approved, err := ParseObject(s.stored[n-2+i])
		must(t, err)
		m := obj(approved["metadata"])
		listed := obj(list[i])
		if approved["type"] != "app.action.approved" || approved["occurred_at"] != opening["occurred_at"] ||
			m["proposal"] != f.ID || listed["proposal"] != m["proposal"] || listed["approved_hash"] != m["approved_hash"] || m["via"] != nil {
			t.Fatalf("record %v does not match %v", approved, listed)
		}
	}
}

func TestWindowReplayDiscardsUncommittedParts(t *testing.T) {
	dir := scratch(t)
	j := open(t, dir, t0)
	p := openFixtureWindow(t, j, t0, func() {})
	// Remove the last frame (the commit marker), as if append had failed part-way.
	f, err := os.Open(filepath.Join(dir, journalName))
	must(t, err)
	r := bufio.NewReader(f)
	var offset, cut int64
	for {
		e, n, err := readFrame(r)
		if err == io.EOF {
			break
		}
		must(t, err)
		if e.Kind == "window_commit" {
			cut = offset
		}
		offset += n
	}
	must(t, f.Close())
	must(t, j.Close())
	if cut == 0 {
		t.Fatal("missing commit frame")
	}
	must(t, os.Truncate(filepath.Join(dir, journalName), cut))
	replayed := open(t, dir, t0)
	v, _, err := replayed.Get(p.ID, t0)
	must(t, err)
	if v.Status != "pending" || replayed.window != nil || replayed.lastSeq != 1 {
		t.Fatal("incomplete transaction was visible")
	}
}

func TestSignalWindowRefusesDifferentListedApprovalTime(t *testing.T) {
	j := open(t, scratch(t), t0)
	p := openFixtureWindow(t, j, t0, func() {})
	s := signalFake(t)
	for _, e := range j.queue[:2] {
		body, err := record(j.ID(), e, j.states[e.ID], who)
		must(t, err)
		if a := s.transport.PostRecord(t.Context(), body); a.EventID == "" {
			t.Fatalf("fixture rejected: %+v", a)
		}
	}
	later := *j.queue[2]
	later.At++
	body, err := record(j.ID(), &later, j.states[p.ID], who)
	must(t, err)
	if a := s.transport.PostRecord(t.Context(), body); a.Stopped != "conflict:approval_binding" {
		t.Fatalf("wrong timestamp refusal: %+v", a)
	}
}
