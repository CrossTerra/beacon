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
	"github.com/CrossTerra/beacon/internal/buildinfo"
	"github.com/CrossTerra/beacon/internal/egress/egresstest"
)

func TestSignalPeerHourlyAndUnexpected404(t *testing.T) {
	full := egresstest.CapabilitiesReply(t)
	withdrawn := egresstest.CapabilitiesReply(t, "playbook.owner_queue")
	synctest.Run(func() {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		var probes atomic.Int32
		var recorded atomic.Pointer[approval.SignalPeerEntry]
		transport := egresstest.SignalTransportFunc(t, egresstest.Bearer("approval_app", "fixture"), func(r *http.Request) (*http.Response, error) {
			reply := full
			switch probes.Add(1) {
			case 2:
				return &http.Response{StatusCode: 503, Body: http.NoBody, Request: r}, nil
			case 3:
				<-r.Context().Done()
				return nil, r.Context().Err()
			case 4:
				reply = withdrawn
			}
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(reply)), Request: r}, nil
		}, "capability_discovery")
		read := func(ctx context.Context) (approval.SignalCapabilities, error) {
			return approval.ReadSignalCapabilities(ctx, "https://signal.example.test", buildinfo.App, func(h http.Header) { h.Set("Authorization", "Bearer fixture") }, func([]string) http.RoundTripper {
				return transport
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
		if e := recorded.Load(); probes.Load() != 1 || len(e.AdvertisedFailed) != 1 || e.AdvertisedFailed[0] != "playbook.owner_queue" {
			t.Fatalf("unexpected 404 was not diagnosed: %d %+v", probes.Load(), e)
		}
		peer.policy().Observe404("playbook_inbox")
		time.Sleep(time.Hour - time.Nanosecond)
		synctest.Wait()
		if probes.Load() != 1 {
			t.Fatal("repeated 404 bypassed the cooldown")
		}
		time.Sleep(time.Nanosecond)
		synctest.Wait()
		if e := recorded.Load(); probes.Load() != 2 || e.CheckProblem != approval.SignalPeerCheckUnavailable || len(e.SignalCapabilities.Missing()) != 0 || !e.Unknown() {
			t.Fatalf("503 did not leave discovery unknown: %+v", e)
		}
		time.Sleep(capabilityRetry)
		synctest.Wait()
		if probes.Load() != 3 {
			t.Fatal("failed discovery did not retry soon")
		}
		time.Sleep(10 * time.Second) // the third read reaches its transport deadline
		synctest.Wait()
		if e := recorded.Load(); !e.Unknown() || e.CheckProblem != approval.SignalPeerCheckUnavailable {
			t.Fatalf("timeout inferred capabilities: %+v", e)
		}
		time.Sleep(2*capabilityRetry - time.Nanosecond)
		synctest.Wait()
		if probes.Load() != 3 {
			t.Fatal("failed discovery ignored exponential backoff")
		}
		time.Sleep(time.Nanosecond)
		synctest.Wait()
		if e := recorded.Load(); probes.Load() != 4 || e.MissingFor("playbook_inbox") != "playbook.owner_queue" || len(e.AdvertisedFailed) != 0 || e.CheckProblem != "" {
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
