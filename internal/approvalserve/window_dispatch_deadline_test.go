//go:build goexperiment.synctest

package approvalserve

import (
	"context"
	"crypto/sha256"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/CrossTerra/beacon/internal/actionexec"
	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/keychain"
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

func TestWindowDispatcherAutomaticallyDrainsStartLimitInProposalOrder(t *testing.T) {
	synctest.Run(func() {
		opts := options(t)
		now := time.Now
		j, err := approval.OpenJournal(opts.StateDir, now(), "")
		must(t, err)
		defer j.Close()
		j.SetWindowClock(now)
		must(t, j.SetWindowStartsPerMinute(1))
		const vault = "fixture vault"
		must(t, approval.EnrollPasskey(opts.StateDir, 0, now(), []byte(vault), func([]byte) error { return nil }, func() error { return nil }))
		ctx, cancel := context.WithCancel(t.Context())
		var mu sync.Mutex
		var preflights int
		var starts []string
		snapshot := func() ([]string, int) {
			mu.Lock()
			defer mu.Unlock()
			return slices.Clone(starts), preflights
		}
		h := windowProviderFixture{resolve: func(_ context.Context, p approval.Proposal) (approval.Resolved, error) {
			mu.Lock()
			preflights++
			mu.Unlock()
			return approval.Resolved{Binding: approval.Binding{Origin: "https://api.github.com", Account: "github:user:1",
				Destination: approval.Object{"repository_id": int64(1), "pr": int64(1), "base": "main"}}}, nil
		}, stubHandler: stubHandler{run: func(_ context.Context, j *approval.Journal, v approval.View, token keychain.Secret) error {
			if token.Empty() || !j.ClaimDispatch(v.ID) || j.ClaimDispatch(v.ID) {
				t.Error("a window start must have one durable claim and a credential")
			}
			mu.Lock()
			starts = append(starts, v.ID)
			mu.Unlock()
			return j.SetResult(v.ID, approval.Result{ConfirmedBy: "reply", Native: "github:merge:" + strings.Repeat("a", 40)}, now())
		}}}
		d := newDispatcher(ctx, j, now, map[approval.Action]actionexec.Handler{approval.Merge: h})
		d.windowState = func() (approval.WindowGuard, error) {
			return approval.WindowGuard{VaultHash: sha256.Sum256([]byte(vault)), Changed: func() approval.WindowEnd { return "" }}, nil
		}
		grant := approval.NewWindowGrant(now().Add(150*time.Second - approval.WindowLifetime))
		must(t, d.submitWindow(func([]byte) (map[approval.Action]keychain.Secret, error) {
			token, err := keychain.FromString("fixture-write-token")
			return map[approval.Action]keychain.Secret{approval.Merge: token}, err
		}, nil, []byte("cred"), make([]byte, 32), make([]byte, 32), nil, grant))
		must(t, d.wait())
		w, err := j.Window(now())
		must(t, err)
		peer := approval.PeerLabel{Window: &approval.WindowPeer{Sequence: w.Sequence, PID: 15, PIDVersion: 7, UniqueID: 8,
			AuditSession: 100001, ServiceSession: 100001, Coalitions: [2]uint64{3, 4}, ServiceCoalitions: [2]uint64{1, 2}, HoldsConnection: true}}
		add := func() string {
			p, err := j.Add(approval.Request{Type: approval.Merge, Agent: "fixture", Reason: "fixture", Params: approval.Object{
				"repo": "acme/app", "number": int64(1), "base": "main", "head": strings.Repeat("a", 40), "method": "squash"}}, peer, now())
			must(t, err)
			return p.ID
		}
		first, withdrawn, second, third, expired := add(), add(), add(), add(), add()
		wake, done := make(chan struct{}, 1), make(chan error, 1)
		go func() { done <- d.windowLoop(wake) }()
		defer func() { cancel(); must(t, <-done) }()
		wake <- struct{}{} // coalesced intake wake for all five proposals
		synctest.Wait()
		if got, reads := snapshot(); !slices.Equal(got, []string{first}) || reads != 1 {
			t.Fatalf("expected only oldest start, got %v; preflights %d", got, reads)
		}
		for _, id := range []string{withdrawn, second, third, expired} {
			v, win, passkey, _, err := j.ActionStatus(id, now())
			must(t, err)
			_, status, err := j.WindowRequest(id, now())
			must(t, err)
			if v.Status != "pending" || !win.Open || passkey || status.NotReady != approval.WindowStartLimit {
				t.Fatalf("queued request isn't waiting for the start limit: %+v", status)
			}
		}
		_, err = j.Withdraw(withdrawn, "", now())
		must(t, err)
		time.Sleep(time.Minute - time.Millisecond)
		synctest.Wait()
		if got, reads := snapshot(); len(got) != 1 || reads != 1 {
			t.Fatal("retry ran before a slot was available")
		}
		time.Sleep(62 * time.Second)
		synctest.Wait()
		if got, reads := snapshot(); !slices.Equal(got, []string{first, second, third}) || reads != 3 {
			t.Fatalf("did not retry eligible requests in proposal order: %v", got)
		}
		time.Sleep(time.Minute)
		synctest.Wait()
		v, win, passkey, _, err := j.ActionStatus(expired, now())
		must(t, err)
		if got, reads := snapshot(); len(got) != 3 || reads != 3 || v.Status != "pending" || win.Open || !passkey {
			t.Fatalf("request retained standing authority after window expiry: %s", v.Status)
		}
	})
}
