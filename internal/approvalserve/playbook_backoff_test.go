//go:build goexperiment.synctest

package approvalserve

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
)

func TestPlaybookPollBacksOffAndRecovers(t *testing.T) {
	synctest.Run(func() {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		var calls atomic.Int32
		oldPeer := &signalPeer{caps: approval.SignalCapabilities{Status: approval.SignalCapabilitiesUnknown}, changed: make(chan struct{})}
		p := playbookPoller{peer: oldPeer, connect: func(context.Context, func(*approval.SignalPlaybook) error) error {
			if n := calls.Add(1); n == 1 || n == 8 {
				return nil
			}
			return errors.New("failed or unsupported Signal inbox")
		}}
		done := make(chan error, 1)
		go func() { done <- p.run(ctx) }()
		synctest.Wait()
		if calls.Load() != 1 {
			t.Fatal("did not poll at startup")
		}
		for i, delay := range []time.Duration{
			time.Minute, 5 * time.Minute, 10 * time.Minute, 20 * time.Minute,
			40 * time.Minute, time.Hour, time.Hour, time.Minute, 5 * time.Minute,
		} {
			time.Sleep(delay - time.Nanosecond)
			synctest.Wait()
			if _, ok := p.inbox(); calls.Load() != int32(i+1) || ok != (i == 0 || i == 7) {
				t.Fatalf("poll %d: early retry or incorrect inbox availability (calls=%d, available=%t)", i+1, calls.Load(), ok)
			}
			time.Sleep(time.Nanosecond)
			synctest.Wait()
			if calls.Load() != int32(i+2) {
				t.Fatalf("poll %d: no retry after %s", i+1, delay)
			}
		}
		cancel()
		must(t, <-done)
	})
}

func TestPlaybookPreviewWaitersCancelIndependently(t *testing.T) {
	synctest.Run(func() {
		work, stop := context.WithCancel(context.Background())
		defer stop()
		release := make(chan struct{})
		fetchErr := errors.New("fixture completed")
		var calls atomic.Int32
		var fetchCtx context.Context
		const id = "evt_01m0000000e008000000000001"
		p := playbookPoller{
			latest: &approval.PlaybookInbox{Asks: []approval.PlaybookAsk{{ID: id, Scope: approval.PlaybookOrg}}},
			connect: func(ctx context.Context, _ func(*approval.SignalPlaybook) error) error {
				if calls.Add(1) == 1 {
					fetchCtx = ctx
				}
				select {
				case <-release:
					return fetchErr
				case <-ctx.Done():
					return ctx.Err()
				}
			},
		}
		preview := p.settings(work, nil).Preview
		wait := func(ctx context.Context) <-chan error {
			done := make(chan error, 1)
			go func() {
				_, err := preview(ctx, approval.PlaybookOrg, []string{id})
				done <- err
			}()
			return done
		}
		first, cancel := context.WithCancel(work)
		defer cancel()
		aborted := wait(first)
		synctest.Wait()
		if fetchCtx == nil {
			t.Fatal("first browser did not start a fetch")
		}
		if deadline, ok := fetchCtx.Deadline(); !ok || time.Until(deadline) != approval.PlaybookDraftTimeout {
			t.Fatal("fetch did not get the service deadline")
		}
		short, cancelShort := context.WithTimeout(work, time.Second)
		defer cancelShort()
		timedOut := wait(short)
		otherBrowser := wait(work)
		cancel()
		if err := <-aborted; !errors.Is(err, context.Canceled) {
			t.Fatalf("first browser returned %v, want cancellation", err)
		}
		reload := wait(work)
		if err := <-timedOut; !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("short waiter returned %v, want its own timeout", err)
		}
		synctest.Wait()
		if calls.Load() != 1 || fetchCtx.Err() != nil || len(reload) != 0 || len(otherBrowser) != 0 {
			t.Fatal("concurrent browsers did not keep waiting for the original fetch")
		}
		close(release)
		for _, done := range []<-chan error{reload, otherBrowser} {
			if err := <-done; err != fetchErr {
				t.Fatalf("browser did not receive the shared fetch outcome: %v", err)
			}
		}
	})
}
