package actsocket

import (
	"github.com/CrossTerra/beacon/internal/approval"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestWindowPeerProofFailsClosed(t *testing.T) {
	for _, tc := range []struct{ name, want string }{
		{"different coalition", ""}, {"historical coalition", "run"}, {"same resource", "run"}, {"same jetsam", "run"},
		{"outside session", "outside_session"}, {"unreadable token", "audit_unavailable"}, {"unreadable coalition", "peer_coalition_unavailable"},
		{"not holder", "peer_not_holder"}, {"closed", "peer_changed"}, {"token changed", "peer_changed"},
		{"version changed", "peer_changed"}, {"unique id changed", "peer_changed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			token := auditPeer{100, 501, 100001, 7}
			other := token
			pair := coalitions{20, 21}
			service := coalitions{1, 2}
			holdings := true
			if tc.name == "outside session" {
				token.session = 100002
				other = token
			}
			if tc.name == "unreadable token" {
				token = auditPeer{}
			}
			if tc.name == "unreadable coalition" {
				pair = coalitions{}
			}
			if tc.name == "not holder" {
				holdings = false
			}
			if tc.name == "closed" {
				other = auditPeer{}
			}
			if tc.name == "token changed" {
				other.session++
			}
			if tc.name == "historical coalition" {
				pair = coalitions{3, 4}
			}
			if tc.name == "same resource" {
				pair[0] = 1
			}
			if tc.name == "same jetsam" {
				pair[1] = 2
			}
			called := 0
			r := sessionReader{token: func(*net.UnixConn) auditPeer { return other }, holds: func(*net.UnixConn, auditPeer) bool { return holdings },
				coalitions: func(int, uint32) coalitions { return pair }, identity: func(int) processID {
					called++
					id := processID{22, 7}
					if called > 1 && tc.name == "version changed" {
						id.version++
					}
					if called > 1 && tc.name == "unique id changed" {
						id.unique++
					}
					return id
				}}
			p := sessionPolicy{read: r, own: service, asid: 100001, history: []coalitions{service, {3, 4}}}
			if v := p.inspect(nil, token, 501); v.Reason != tc.want {
				t.Fatalf("got %+v, want %q", v, tc.want)
			}
		})
	}
}

func TestWindowCoalitionHistoryAndStartupFailClosed(t *testing.T) {
	dir := t.TempDir()
	const boot = "00000000-0000-0000-0000-000000000001"
	fresh := func() bool { return true }
	old, now := coalitions{1, 2}, coalitions{3, 4}
	if _, err := saveCoalitionHistory(dir, boot, old, fresh); err != nil {
		t.Fatal(err)
	}
	if got, err := saveCoalitionHistory(dir, boot, now, fresh); err != nil || len(got) != 2 || got[0] != old {
		t.Fatalf("history lost: %v %v", got, err)
	}
	if got, err := saveCoalitionHistory(dir, "00000000-0000-0000-0000-000000000002", now, fresh); err != nil || len(got) != 1 || got[0] != now {
		t.Fatalf("wrong boot: %v %v", got, err)
	}
	r := sessionReader{token: func(*net.UnixConn) auditPeer { return auditPeer{} }, boot: func() string { return boot }, self: func() uint32 { return 100001 }, coalitions: func(int, uint32) coalitions { return now }}
	if got := initSessionPolicy(dir, r, func(func(int) coalitions) coalitions { return old }, nil); got.unavailable != "coalition_self_check_failed" {
		t.Fatal(got.unavailable)
	}
	r.coalitions = func(int, uint32) coalitions { return coalitions{} }
	if got := initSessionPolicy(dir, r, nil, nil); got.unavailable != "service_coalition_unavailable" {
		t.Fatal(got.unavailable)
	}
	if err := os.Chmod(filepath.Join(dir, coalitionHistoryFile), 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := saveCoalitionHistory(dir, boot, now, fresh); err == nil {
		t.Fatal("unsafe history accepted")
	}
	if _, err := saveCoalitionHistory(filepath.Join(dir, "missing"), boot, now, fresh); err == nil {
		t.Fatal("unwritable history accepted")
	}
}

func TestListenWithMissingCoalitionHistory(t *testing.T) {
	for _, tc := range []struct {
		name    string
		types   []approval.Action
		deleted bool
		want    string
	}{
		{"new install", nil, false, ""},
		{"merges and posts", []approval.Action{approval.Merge, approval.Post}, false, ""},
		{"run this boot", []approval.Action{approval.Run}, false, "untracked_service_this_boot"},
		{"deleted history after run", []approval.Action{approval.Run}, true, "untracked_service_this_boot"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := testDir(t)
			at := time.Unix(1800000000, 0).UTC()
			j, err := approval.OpenJournal(dir, at, "")
			check(t, err)
			defer func() { check(t, j.Close()) }()
			reader := fixtureSessionReader(at)
			history := filepath.Join(dir, coalitionHistoryFile)
			var savedHistory []byte
			listen := func() *Server {
				s, err := listenWithSessionReader(dir, j, Options{Origin: origin(t, approval.LocalOrigin, ""), Now: func() time.Time { return at }}, socketLimits, reader, func(func(int) coalitions) coalitions { return coalitions{1, 2} })
				check(t, err)
				return s
			}
			if tc.deleted {
				s := listen()
				if !s.WindowsAvailable() {
					t.Fatal(s.sessions.unavailable)
				}
				check(t, s.Close())
				savedHistory, err = os.ReadFile(history)
				check(t, err)
			}
			for _, a := range tc.types {
				startFixtureAction(t, j, a, at)
			}
			if tc.deleted {
				check(t, os.Remove(history))
			}
			s := listen()
			defer s.Close()
			if got := s.sessions.unavailable; got != tc.want || s.WindowsAvailable() != (tc.want == "") {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
			if tc.want != "" {
				if _, err := os.Stat(history); !os.IsNotExist(err) {
					t.Fatal("unsafe startup created a clean history")
				}
				if blocked, err := j.CheckWindowCoalitionHistory(reader.boot(), true, reader.bootTime(), at); err != nil || !blocked {
					t.Fatal("missing durable boot block", err)
				}
			}
			if tc.deleted {
				// A valid restored file must not mask the boot block when the journal replays.
				check(t, s.Close())
				check(t, j.Close())
				check(t, approval.WritePrivate(history, savedHistory))
				reopened, err := approval.OpenJournal(dir, at, "")
				check(t, err)
				j = reopened
				restarted := listen()
				defer restarted.Close()
				if restarted.WindowsAvailable() || restarted.sessions.unavailable != tc.want {
					t.Fatal("restart with restored history cleared the untracked boot block")
				}
			}
		})
	}
}
