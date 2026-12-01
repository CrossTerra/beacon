//go:build goexperiment.synctest

package approvalserve

import (
	"context"
	"testing"
	"testing/synctest"
	"time"
)

func TestWindowDispatcherKeepsDeadlineAcrossSlowCredential(t *testing.T) {
	synctest.Run(func() {
		testWindowDispatcher(t, func(ctx context.Context) {
			deadline, ok := ctx.Deadline()
			if !ok || time.Until(deadline) != 12*time.Second {
				t.Fatal("expected the 12-second standing dispatch deadline")
			}
			time.Sleep(10 * time.Second) // fixture vault returns with two seconds left for provider reads
			if ctx.Err() != nil || time.Until(deadline) != 2*time.Second {
				t.Fatal("vault latency did not count toward the outer dispatch deadline")
			}
		})
	})
}
