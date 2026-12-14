//go:build goexperiment.synctest

package supervisor

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/sys/unix"
)

func TestDrainGivesUpAfterKill(t *testing.T) {
	// Model a process stuck in the kernel, without sending any signals to real processes.
	// Fake time keeps the first census inside the grace period however slow the host is.
	const pid = 1_000_000_000
	const grace, killWait = 50 * time.Millisecond, 300 * time.Millisecond
	for _, unreadable := range []bool{false, true} {
		synctest.Run(func() {
			e := newEngine("", sessionPrefix("fixture"), timing{grace: grace, killWait: killWait}, nil)
			e.list = func() (processTable, error) {
				if unreadable {
					return nil, errors.New("cannot read process table")
				}
				return processTable{pid: {pid: pid, group: pid}}, nil
			}
			e.jobs[pid] = &job{pid: pid, tag: 1}
			var signals []unix.Signal
			e.signal = func(target int, signal unix.Signal) {
				if target == -pid {
					signals = append(signals, signal)
				}
			}
			start := time.Now()
			if err := e.drain(context.Background()); !errors.Is(err, ErrUnconfirmed) {
				t.Fatalf("confirmed a stuck process (unreadable=%v): %v", unreadable, err)
			}
			if elapsed := time.Since(start); elapsed > grace+killWait+poll {
				t.Fatalf("drain outlived its deadline (unreadable=%v): %s", unreadable, elapsed)
			}
			if len(signals) < 2 || signals[0] != unix.SIGTERM {
				t.Fatalf("wrong signal sequence (unreadable=%v): %v", unreadable, signals)
			}
			for _, s := range signals[1:] {
				if s != unix.SIGKILL {
					t.Fatalf("wrong signal sequence (unreadable=%v): %v", unreadable, signals)
				}
			}
		})
	}
}
