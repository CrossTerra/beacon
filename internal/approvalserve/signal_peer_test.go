//go:build goexperiment.synctest

package approvalserve

import (
	"context"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/egress/egresstest"
)

type peerFixtureTransport func(*http.Request) (*http.Response, error)

func (f peerFixtureTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestSignalPeerHourlyAndUnexpected404(t *testing.T) {
	full := egresstest.CapabilitiesReply(t)
	withdrawn := egresstest.CapabilitiesReply(t, "playbook.owner_queue")
	synctest.Run(func() {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		var probes atomic.Int32
		var recorded atomic.Pointer[approval.SignalPeerEntry]
		read := func(ctx context.Context) (approval.SignalCapabilities, error) {
			return approval.ReadSignalCapabilities(ctx, "https://signal.example.test", func(h http.Header) { h.Set("Authorization", "Bearer fixture") }, func([]string) http.RoundTripper {
				return peerFixtureTransport(func(r *http.Request) (*http.Response, error) {
					reply := full
					if probes.Add(1) == 3 {
						reply = withdrawn
					}
					return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(reply)), Request: r}, nil
				})
			})
		}
		peer := newSignalPeer(approval.NewBeaconBuild("dev", ""), read, func(e approval.SignalPeerEntry) error { recorded.Store(&e); return nil })
		peer.refresh(ctx)
		go func() { _ = peer.run(ctx) }()
		synctest.Wait()
		if probes.Load() != 1 || len(recorded.Load().SignalCapabilities.Missing()) != 0 {
			t.Fatal("startup did not discover full support")
		}
		peer.policy().Observe404("playbook_inbox")
		synctest.Wait()
		if e := recorded.Load(); probes.Load() != 2 || len(e.AdvertisedFailed) != 1 || e.AdvertisedFailed[0] != "playbook.owner_queue" {
			t.Fatalf("unexpected 404 was not diagnosed: %d %+v", probes.Load(), e)
		}
		peer.policy().Observe404("playbook_inbox")
		time.Sleep(time.Hour - time.Nanosecond)
		synctest.Wait()
		if probes.Load() != 2 {
			t.Fatal("repeated 404 bypassed the cooldown")
		}
		time.Sleep(time.Nanosecond)
		synctest.Wait()
		if e := recorded.Load(); probes.Load() != 3 || e.MissingFor("playbook_inbox") != "playbook.owner_queue" || len(e.AdvertisedFailed) != 0 {
			t.Fatal("hourly refresh missed the withdrawal")
		}
		p := &playbookPoller{peer: peer, latest: &approval.PlaybookInbox{}, connect: func(context.Context, func(*approval.SignalPlaybook) error) error {
			t.Error("withdrawing the capability did not stop the inbox request")
			return nil
		}}
		if _, ok := p.inbox(); ok {
			t.Fatal("withdrawn capability left a stale inbox available")
		}
		if err := p.refresh(ctx); err == nil || p.latest != nil {
			t.Fatal("withdrawal did not discard the projection")
		}
	})
}
