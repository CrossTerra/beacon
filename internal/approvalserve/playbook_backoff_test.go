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
		p := playbookPoller{connect: func(context.Context, func(*approval.SignalPlaybook) error) error {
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
