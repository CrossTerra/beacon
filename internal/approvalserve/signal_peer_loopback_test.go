package approvalserve

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/buildinfo"
	"github.com/CrossTerra/beacon/internal/egress/egresstest"
)

func TestCapabilityPeerLoopbackDiscoveryAndAdvertised404(t *testing.T) {
	const person = "act_01m6a6ft00e40r2081040g2081"
	full := egresstest.CapabilitiesReply(t)
	none := full[:strings.LastIndex(full, `[`)] + `[]}`
	var discovery, inbox atomic.Int32
	var stage atomic.Int32
	server := egresstest.NewSignalServer(t, egresstest.Bearer("approval_app", egresstest.ApprovalAppToken), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case approval.SignalCapabilitiesPath:
			discovery.Add(1)
			switch stage.Load() {
			case 0, 2:
				w.WriteHeader(503)
			case 3:
				fmt.Fprint(w, none)
			case 4:
				w.WriteHeader(http.StatusTooManyRequests)
			default:
				fmt.Fprint(w, full)
			}
		case "/api/queue":
			inbox.Add(1)
			http.NotFound(w, r)
		default:
			t.Error("unexpected route")
		}
	}), "capability_discovery", "playbook_inbox")
	defer server.Close()
	dir := t.TempDir()
	read := func(ctx context.Context) (approval.SignalCapabilities, error) {
		return approval.ReadSignalCapabilities(ctx, server.URL, buildinfo.App, egresstest.ApprovalApp, nil)
	}
	makePeer := func() *signalPeer {
		p := newSignalPeer(approval.NewBeaconBuild("dev", ""), read, func(entry approval.SignalPeerEntry) error {
			return approval.SaveSignalPeer(dir, server.URL, person, entry)
		})
		p.start(t.Context(), dir, server.URL, person)
		return p
	}
	check := func(wantUnknown bool, wantProblem approval.SignalPeerCheckProblem) *approval.SignalPeer {
		t.Helper()
		p, err := approval.LoadSignalPeer(dir, server.URL, person)
		must(t, err)
		if p == nil || p.Unknown() != wantUnknown || p.CheckProblem != wantProblem {
			t.Fatalf("peer: %+v", p)
		}
		return p
	}
	peer := makePeer()
	if p := check(true, approval.SignalPeerCheckUnavailable); len(p.Missing) != 0 {
		t.Fatal("initial 503 looked like a list")
	}
	stage.Store(1)
	peer.refresh(t.Context())
	check(false, "")
	client, err := approval.NewSignalPlaybook(server.URL, person, egresstest.ApprovalApp)
	must(t, err)
	defer client.Close()
	poll := playbookPoller{peer: peer, connect: func(_ context.Context, use func(*approval.SignalPlaybook) error) error { return use(client) }}
	if err := poll.refresh(t.Context()); err == nil || inbox.Load() != 1 {
		t.Fatalf("advertised inbox 404: %v", err)
	}
	select {
	case <-peer.request:
		peer.persist(peer.current())
	default:
		t.Fatal("wire 404 did not request a refresh")
	}
	if p := check(false, ""); len(p.AdvertisedFailed) != 1 || p.AdvertisedFailed[0] != "playbook.owner_queue" {
		t.Fatalf("404 not recorded: %+v", p)
	}
	stage.Store(2)
	peer = makePeer() // also preserve the bound list across startup during an outage
	if p := check(false, approval.SignalPeerCheckUnavailable); p.MissingFor("playbook_inbox") != "" {
		t.Fatalf("503 disabled the inbox: %+v", p)
	}
	stage.Store(3)
	peer.refresh(t.Context())
	poll.peer = peer
	if err := poll.refresh(t.Context()); err == nil || inbox.Load() != 1 || discovery.Load() != 4 {
		t.Fatalf("empty advertised list did not stop inbox reads: err=%v inbox=%d discovery=%d", err, inbox.Load(), discovery.Load())
	}
	stage.Store(4)
	peer.refresh(t.Context())
	if p := check(false, approval.SignalPeerCheckUnavailable); len(p.Names) != 0 || p.MissingFor("playbook_inbox") != "playbook.owner_queue" {
		t.Fatalf("rate-limited discovery replaced the last explicit empty list: %+v", p)
	}
	if err := poll.refresh(t.Context()); err == nil || inbox.Load() != 1 || discovery.Load() != 5 {
		t.Fatalf("rate-limited discovery re-enabled an unsupported inbox: err=%v inbox=%d discovery=%d", err, inbox.Load(), discovery.Load())
	}
}
