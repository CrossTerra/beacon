//go:build goexperiment.synctest

package approvalserve

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
)

func TestPlaybookChangeFlightsOwnTheirDeadline(t *testing.T) {
	synctest.Run(func() {
		work, stop := context.WithCancel(t.Context())
		defer stop()
		p := playbookPoller{batches: make(chan struct{}, 2), connect: func(ctx context.Context, use func(*approval.SignalPlaybook) error) error {
			return use(nil)
		}}
		var flight playbookFlights[string, int]
		calls := make(chan struct{}, 3)
		use := func(ctx context.Context, _ *approval.SignalPlaybook) (int, error) {
			calls <- struct{}{}
			<-ctx.Done()
			return 0, ctx.Err()
		}
		ctx, cancel := context.WithCancel(work)
		defer cancel()
		first, second := make(chan error, 1), make(chan error, 1)
		go func() { _, err := flight.read(ctx, work, &p, "org", use); first <- err }()
		<-calls
		go func() { _, err := flight.read(work, work, &p, "org", use); second <- err }()
		synctest.Wait()
		cancel()
		if err := <-first; !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
		synctest.Wait()
		if len(calls) != 0 || len(second) != 0 {
			t.Fatal("waiters didn't share an independent service flight")
		}
		time.Sleep(approval.PlaybookDraftTimeout)
		if err := <-second; !errors.Is(err, context.DeadlineExceeded) {
			t.Fatal(err)
		}
		value, err := flight.read(work, work, &p, "org", func(context.Context, *approval.SignalPlaybook) (int, error) { return 42, nil })
		if value != 42 || err != nil {
			t.Fatalf("deadline was cached: %d, %v", value, err)
		}
	})
}
