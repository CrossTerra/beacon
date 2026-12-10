//go:build goexperiment.synctest

package approvalserve

import (
	"context"
	"crypto/sha256"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/CrossTerra/beacon/internal/actionexec"
	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/keychain"
)

// Browser routes that keep claiming and releasing the dispatcher, such as stale
// submissions, must not keep a due window attempt from ever running.
func TestDueWindowAttemptGetsHandoffUnderSustainedContention(t *testing.T) {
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
		var writes atomic.Int32
		h := windowProviderFixture{resolve: func(context.Context, approval.Proposal) (approval.Resolved, error) {
			return approval.Resolved{Binding: approval.Binding{Origin: "https://api.github.com", Account: "github:user:1",
				Destination: approval.Object{"repository_id": int64(1), "pr": int64(1), "base": "main"}}}, nil
		}, stubHandler: stubHandler{run: func(_ context.Context, j *approval.Journal, v approval.View, _ keychain.Secret) error {
			writes.Add(1)
			j.ClaimDispatch(v.ID)
			return j.SetResult(v.ID, approval.Result{ConfirmedBy: "reply", Native: "github:merge:" + strings.Repeat("a", 40)}, time.Now())
		}}}
		d := newDispatcher(ctx, j, time.Now, map[approval.Action]actionexec.Handler{approval.Merge: h})
		d.windowState = func() (approval.WindowGuard, error) {
			return approval.WindowGuard{VaultHash: sha256.Sum256([]byte(vault)), Changed: func() approval.WindowEnd { return "" }}, nil
		}
		must(t, d.submitWindow(nil, func([]byte) (map[approval.Action]keychain.Secret, error) {
			token, err := keychain.FromString("fixture-write-token")
			return map[approval.Action]keychain.Secret{approval.Merge: token}, err
		}, nil, []byte("cred"), make([]byte, 32), make([]byte, 32), nil, approval.NewWindowGrant(time.Now())))
		must(t, d.wait())
		w, err := j.Window(time.Now())
		must(t, err)
		peer := approval.PeerLabel{Window: &approval.WindowPeer{Sequence: w.Sequence, PID: 15, PIDVersion: 7, UniqueID: 8,
			AuditSession: 100001, ServiceSession: 100001, Coalitions: [2]uint64{3, 4}, ServiceCoalitions: [2]uint64{1, 2}, HoldsConnection: true}}

		// Claims are held across every one-second tick and released only briefly in between.
		var claims, refused atomic.Int32
		stop := make(chan struct{})
		hammer := make(chan struct{})
		go func() {
			defer close(hammer)
			time.Sleep(time.Millisecond)
			for {
				select {
				case <-stop:
					return
				default:
				}
				c, ok := d.tryClaim()
				if !ok {
					refused.Add(1)
					time.Sleep(10 * time.Millisecond)
					continue
				}
				claims.Add(1)
				time.Sleep(50 * time.Millisecond)
				c.Release()
			}
		}()
		p, err := j.Add(approval.Request{Type: approval.Merge, Agent: "fixture", Reason: "fixture", Params: approval.Object{
			"repo": "acme/app", "number": int64(1), "base": "main", "head": strings.Repeat("a", 40), "method": "squash"}}, peer, time.Now())
		must(t, err)
		wake, done := make(chan struct{}, 1), make(chan error, 1)
		go func() { done <- d.windowLoop(wake) }()
		time.Sleep(5 * time.Second)
		synctest.Wait()
		close(stop)
		<-hammer
		cancel()
		must(t, <-done)
		v, _, err := j.Get(p.ID, time.Now())
		must(t, err)
		if writes.Load() != 1 || v.Status != "executed" {
			t.Fatalf("due window attempt starved: status %s after %d claims", v.Status, claims.Load())
		}
		if claims.Load() < 50 || refused.Load() == 0 {
			t.Fatalf("the handoff should briefly refuse routes, not block them: %d claims, %d refusals", claims.Load(), refused.Load())
		}
		if d.inFlight.Busy() {
			t.Fatal("dispatcher left busy after the handoff")
		}
	})
}
