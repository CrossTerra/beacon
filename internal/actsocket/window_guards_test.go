package actsocket

import (
	"bufio"
	"context"
	"crypto/sha256"
	"errors"
	"net"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
)

func fixtureSessionReader(at time.Time) sessionReader {
	return sessionReader{
		token: func(*net.UnixConn) auditPeer { return auditPeer{os.Getpid(), uint32(os.Getuid()), 100001, 7} },
		self:  func() uint32 { return 100001 }, identity: func(int) processID { return processID{123, 7} },
		coalitions: func(pid int, version uint32) coalitions {
			if version == 0 {
				return coalitions{1, 2}
			}
			return coalitions{3, 4}
		},
		holds: func(*net.UnixConn, auditPeer) bool { return true }, boot: func() string { return "00000000-0000-0000-0000-000000000001" },
		bootTime: func() time.Time { return at.Add(-time.Hour) },
	}
}

func fixtureAction(a approval.Action) (approval.Request, approval.Binding) {
	r := approval.Request{Type: a, Agent: "fixture", Reason: "fixture"}
	b := approval.Binding{}
	switch a {
	case approval.Merge:
		r.Params = object{"repo": "acme/app", "number": int64(1), "base": "main", "head": strings.Repeat("a", 40), "method": "squash"}
		b = approval.Binding{Origin: "https://api.github.com", Account: "github:user:1", Destination: object{"repository_id": int64(1), "pr": int64(1), "base": "main"}}
	case approval.Post:
		r.Params = object{"workspace": "T1", "channel": "C1", "thread_ts": nil, "text": "fixture"}
		b = approval.Binding{Origin: "https://slack.com", Account: "slack:user:U1", Destination: object{"workspace": "T1", "channel": "C1", "thread_ts": nil}}
	case approval.Run:
		r.Params = object{"checkout": "test", "model": "test/model", "prompt": "fixture"}
		b = approval.Binding{Account: "local:fixture", Destination: object{"checkout_id": "checkout", "branch": "main"}}
	}
	return r, b
}

func startFixtureAction(t *testing.T, j *approval.Journal, a approval.Action, at time.Time) {
	t.Helper()
	r, b := fixtureAction(a)
	p, err := j.Add(r, approval.PeerLabel{}, at)
	check(t, err)
	f, err := approval.Freeze(p, b, "")
	check(t, err)
	check(t, j.ApproveAll([]approval.Frozen{f}, []byte("credential"), nil, at))
	_, err = j.StartAsserted(p.ID, at)
	check(t, err)
}

func TestSocketWindowGuards(t *testing.T) {
	// These cases drive the shared socket protocol with a fixture session reader,
	// not beacon mcp or a real macOS peer. The MCP tests cover tool arguments and
	// submission separately; they do not exercise a covered start end to end.
	for _, tc := range []struct{ name, reason string }{
		{"eligible", ""}, {"window opened during frame", "before_open"}, {"run override", "run"},
		{"window renewed during frame", "before_open"},
		{"unavailable attribution", "attribution_unavailable"}, {"final recheck", "peer_changed"},
		{"desktop label default", ""}, {"desktop label explicit false", ""}, {"desktop label individual", "asked"}, {"desktop label no window", "before_open"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := testDir(t)
			at := time.Unix(1800000000, 0).UTC()
			j, err := approval.OpenJournal(dir, at, "")
			check(t, err)
			defer j.Close()
			vault := []byte("fixture vault")
			check(t, approval.EnrollPasskey(dir, 0, at, vault, func([]byte) error { return nil }, func() error { return nil }))
			open := func() {
				t.Helper()
				check(t, j.ApproveWindow(nil, []byte("credential"), make([]byte, 32), at, approval.NewWindowGrant(at), nil,
					approval.WindowGuard{VaultHash: sha256.Sum256(vault), Changed: func() approval.WindowEnd { return "" }, Bindings: map[approval.Action]bool{approval.Merge: true}}))
			}
			reader := fixtureSessionReader(at)
			var attrib, fired atomic.Int32
			if tc.name == "final recheck" {
				var reads int
				previous := reader.token
				reader.token = func(c *net.UnixConn) auditPeer {
					reads++
					p := previous(c)
					if reads >= 3 {
						p.version++
					}
					return p
				}
			}
			s, err := listenWithSessionReader(dir, j, Options{Origin: origin(t, approval.LocalOrigin, ""), Enabled: []approval.Action{approval.Merge}, Now: func() time.Time { return at },
				WindowProposed: func(string) { fired.Add(1) }, Attribute: func(int) (string, error) {
					if attrib.Add(1) > 1 {
						if tc.name == "run override" {
							return "run_01m6a6ft00e81840g2081040g3", nil
						}
						if tc.name == "unavailable attribution" {
							return "", errors.New("fixture")
						}
					}
					return "", nil
				}}, socketLimits, reader, func(func(int) coalitions) coalitions { return coalitions{1, 2} })
			check(t, err)
			defer s.Close()
			if tc.name != "window opened during frame" && tc.name != "desktop label no window" {
				open()
			}
			readEntered := make(chan struct{})
			done := make(chan struct{})
			go func() {
				defer close(done)
				c, err := s.listener.AcceptUnix()
				if err != nil {
					return
				}
				first := true
				s.serveConnWithRead(t.Context(), c, func(ctx context.Context, frames *stream) ([]byte, error) {
					if first {
						first = false
						close(readEntered)
					}
					return frames.next(ctx, s.limits.idle, s.limits.frame)
				})
			}()
			c, err := dial(t.Context(), dir)
			check(t, err)
			defer c.Close()
			c.SetDeadline(time.Now().Add(5 * time.Second))
			select {
			case <-readEntered:
			case <-time.After(5 * time.Second):
				t.Fatal("server did not sample before frame")
			}
			r, binding := fixtureAction(approval.Merge)
			// The MCP initialize name supplies only a display label, never peer evidence.
			if strings.HasPrefix(tc.name, "desktop label ") {
				r.Agent = "Claude-Desktop"
			}
			body := object{"op": "propose", "type": string(r.Type), "params": r.Params, "reason": r.Reason, "agent": object{"name": r.Agent}}
			switch tc.name {
			case "desktop label individual":
				body["approval_required"] = true
			case "desktop label explicit false":
				body["approval_required"] = false
			}
			wire, err := marshalFrame(body, FrameMax)
			check(t, err)
			if tc.name == "window opened during frame" || tc.name == "window renewed during frame" {
				_, err = c.Write(wire[:len(wire)-1])
				check(t, err)
				open()
				wire = wire[len(wire)-1:]
			}
			_, err = c.Write(wire)
			check(t, err)
			raw, err := bufio.NewReader(c).ReadBytes('\n')
			check(t, err)
			reply, err := approval.ParseObject(raw)
			check(t, err)
			id, _ := reply["id"].(string)
			p, status, err := j.WindowRequest(id, at)
			check(t, err)
			wantFired := int32(0)
			if tc.reason == "" {
				wantFired = 1
			}
			if p.Peer.Window == nil || p.Peer.Window.Reason != tc.reason || status.Covered != (tc.reason == "") || fired.Load() != wantFired {
				t.Fatalf("wrong peer verdict or queue: %+v %+v %d", p.Peer.Window, status, fired.Load())
			}
			f, err := approval.Freeze(p.Proposal, binding, "")
			check(t, err)
			started, err := j.BeginWindowDispatch(f, at, func() bool {
				if !status.Covered {
					t.Error("uncovered proposal reached credential acquisition")
				}
				return true
			})
			if status.Covered {
				check(t, err)
				if started.Status != "started" || started.WindowSequence != status.Sequence {
					t.Fatal("covered proposal did not start under the open window")
				}
			} else if !errors.Is(err, approval.ErrStale) || p.Status != "pending" || p.Frozen != nil {
				t.Fatalf("uncovered proposal did not remain pending for review: %v", err)
			}
			check(t, c.Close())
			<-done
		})
	}
}
