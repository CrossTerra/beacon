package actsocket

import (
	"net"
	"os"
	"path/filepath"
	"testing"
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
	old, now := coalitions{1, 2}, coalitions{3, 4}
	if _, err := saveCoalitionHistory(dir, boot, old); err != nil {
		t.Fatal(err)
	}
	if got, err := saveCoalitionHistory(dir, boot, now); err != nil || len(got) != 2 || got[0] != old {
		t.Fatalf("history lost: %v %v", got, err)
	}
	if got, err := saveCoalitionHistory(dir, "00000000-0000-0000-0000-000000000002", now); err != nil || len(got) != 1 || got[0] != now {
		t.Fatalf("wrong boot: %v %v", got, err)
	}
	r := sessionReader{token: func(*net.UnixConn) auditPeer { return auditPeer{} }, boot: func() string { return boot }, self: func() uint32 { return 100001 }, coalitions: func(int, uint32) coalitions { return now }}
	if got := initSessionPolicy(dir, r, func(func(int) coalitions) coalitions { return old }); got.unavailable != "coalition_self_check_failed" {
		t.Fatal(got.unavailable)
	}
	r.coalitions = func(int, uint32) coalitions { return coalitions{} }
	if got := initSessionPolicy(dir, r, nil); got.unavailable != "service_coalition_unavailable" {
		t.Fatal(got.unavailable)
	}
	if err := os.Chmod(filepath.Join(dir, coalitionHistoryFile), 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := saveCoalitionHistory(dir, boot, now); err == nil {
		t.Fatal("unsafe history accepted")
	}
	if _, err := saveCoalitionHistory(filepath.Join(dir, "missing"), boot, now); err == nil {
		t.Fatal("unwritable history accepted")
	}
}
