//go:build goexperiment.synctest

package approvalserve

import (
	"context"
	"crypto/sha256"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/CrossTerra/beacon/internal/actionexec"
	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/keychain"
	"github.com/CrossTerra/beacon/internal/supervisor"
)

// windowRunFixture is a run handler whose checkout another run holds until the test releases it.
type windowRunFixture struct {
	stubHandler
	dir      string
	holder   string
	busy     atomic.Bool
	releases atomic.Uint64
	mu       sync.Mutex
	reads    map[string]int
}

func (h *windowRunFixture) Resolve(_ context.Context, p approval.Proposal) (approval.Resolved, error) {
	h.mu.Lock()
	h.reads[p.ID]++
	h.mu.Unlock()
	if p.Params["checkout"] == "gone" {
		return approval.Resolved{}, approval.FinalRefusal{Refusal: approval.Refusal{Code: "continue_other_target"}}
	}
	pin, err := supervisor.PinDirectory(h.dir)
	if err != nil {
		return approval.Resolved{}, err
	}
	return approval.Resolved{Binding: approval.Binding{Account: "local:fixture",
		Destination: approval.Object{"checkout_id": "vol:1/inode:2", "branch": "main"}}, Pin: pin}, nil
}

func (h *windowRunFixture) Reserve(*approval.Frozen, *supervisor.Directory) (func(), error) {
	if h.busy.Load() {
		return nil, approval.CheckoutBusy{Holder: h.holder}
	}
	return func() {}, nil
}

func (h *windowRunFixture) Releases() uint64 { return h.releases.Load() }

func (h *windowRunFixture) readsOf(id string) int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.reads[id]
}

// A covered run whose checkout is in use waits for it without a passkey or a retry deadline, and
// starts once the checkout is released. A covered run with a final refusal is closed as refused.
func TestWindowQueuedRunStartsWhenCheckoutIsReleased(t *testing.T) {
	synctest.Run(func() {
		opts := options(t)
		j, err := approval.OpenJournal(opts.StateDir, time.Now(), "")
		must(t, err)
		defer j.Close()
		j.SetWindowClock(time.Now)
		const vault = "fixture vault"
		must(t, approval.EnrollPasskey(opts.StateDir, 0, time.Now(), []byte(vault), func([]byte) error { return nil }, func() error { return nil }))
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		var started atomic.Int32
		h := &windowRunFixture{dir: t.TempDir(), reads: map[string]int{}, stubHandler: stubHandler{run: func(_ context.Context, j *approval.Journal, v approval.View, _ keychain.Secret) error {
			started.Add(1)
			return j.SetResult(v.ID, approval.Result{ConfirmedBy: "reply"}, time.Now())
		}}}
		d := newDispatcher(ctx, j, time.Now, map[approval.Action]actionexec.Handler{approval.Run: h})
		d.windowState = func() (approval.WindowGuard, error) {
			return approval.WindowGuard{VaultHash: sha256.Sum256([]byte(vault)), Changed: func() approval.WindowEnd { return "" }}, nil
		}
		must(t, d.submitWindow(func([]byte) (map[approval.Action]keychain.Secret, error) { return nil, nil },
			nil, []byte("cred"), make([]byte, 32), make([]byte, 32), nil, approval.NewWindowGrant(time.Now())))
		must(t, d.wait())
		w, err := j.Window(time.Now())
		must(t, err)
		peer := approval.PeerLabel{Window: &approval.WindowPeer{Sequence: w.Sequence, PID: 15, PIDVersion: 7, UniqueID: 8,
			AuditSession: 100001, ServiceSession: 100001, Coalitions: [2]uint64{3, 4}, ServiceCoalitions: [2]uint64{1, 2}, HoldsConnection: true}}
		add := func(checkout string, peer approval.PeerLabel) approval.Proposal {
			p, err := j.Add(approval.Request{Type: approval.Run, Agent: "fixture", Reason: "fixture",
				Params: approval.Object{"checkout": checkout, "prompt": "fixture", "model": "test/one"}}, peer, time.Now())
			must(t, err)
			return p
		}
		holder := add("a", approval.PeerLabel{}) // not covered: it stands in for the run holding the checkout
		h.holder = holder.ID
		h.busy.Store(true)
		time.Sleep(time.Second)
		queued, gone := add("a", peer), add("gone", peer)
		wake, done := make(chan struct{}, 1), make(chan error, 1)
		go func() { done <- d.windowLoop(wake) }()
		defer func() { cancel(); must(t, <-done) }()
		wake <- struct{}{}
		synctest.Wait()

		if v, _, err := j.Get(gone.ID, time.Now()); err != nil || v.Status != approval.RunRefused || v.TransitionReason != "continue_other_target" {
			t.Fatalf("a covered run with a final refusal was not closed: %s %q %v", v.Status, v.TransitionReason, err)
		}
		check := func(wantReads int) {
			t.Helper()
			v, _, passkey, _, err := j.ActionStatus(queued.ID, time.Now())
			must(t, err)
			if v.Status != "pending" || passkey || v.CheckoutWait == nil || v.CheckoutWait.Approved || v.CheckoutWait.HolderRunner != holder.RunnerID ||
				h.readsOf(queued.ID) != wantReads || started.Load() != 0 {
				t.Fatalf("queued run: status=%s passkey=%t wait=%+v reads=%d starts=%d", v.Status, passkey, v.CheckoutWait, h.readsOf(queued.ID), started.Load())
			}
		}
		check(1)
		// Well past the five-minute retry ceiling it is still queued, with no further checks.
		time.Sleep(10 * time.Minute)
		synctest.Wait()
		check(1)

		h.busy.Store(false)
		h.releases.Add(1)
		j.CheckoutReleased()
		wake <- struct{}{}
		synctest.Wait()
		v, _, err := j.Get(queued.ID, time.Now())
		must(t, err)
		if v.Status != "executed" || v.WindowSequence != w.Sequence || started.Load() != 1 || h.readsOf(queued.ID) != 2 {
			t.Fatalf("a released checkout did not start the covered run: %s (window %d) starts=%d", v.Status, v.WindowSequence, started.Load())
		}
	})
}
