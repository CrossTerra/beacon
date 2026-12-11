package approvalserve

import (
	"runtime"
	"testing"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
)

func TestDispatcherPeekDoesNotTakeIt(t *testing.T) {
	at := time.Unix(1_800_000_000, 0)
	j, err := approval.OpenJournal(options(t).StateDir, at, "")
	must(t, err)
	defer j.Close()
	d := newDispatcher(t.Context(), j, func() time.Time { return at }, nil)
	if d.inFlight.Held() {
		t.Fatal("a new dispatcher reported busy")
	}
	d.inFlight.Lock() // as a window attempt holds it
	if !d.inFlight.Held() || d.inFlight.TryLock() {
		t.Fatal("a held dispatcher was not reported busy")
	}
	d.inFlight.Unlock()
	if d.inFlight.Held() {
		t.Fatal("a released dispatcher reported busy")
	}
	if !d.inFlight.TryLock() || !d.inFlight.Held() {
		t.Fatal("peeking took the dispatcher")
	}
	d.inFlight.Unlock()
}

// The peek and the try-lock read the same state: once another holder's release
// makes the peek say free, nothing else holding it, the try-lock must succeed.
func TestDispatcherPeekMatchesTryLock(t *testing.T) {
	s := newDispatchSlot()
	for range 20000 {
		s.Lock()
		go s.Unlock()
		for s.Held() {
			runtime.Gosched()
		}
		if !s.TryLock() {
			t.Fatal("the peek said free while the dispatcher was still held")
		}
		s.Unlock()
	}
}
