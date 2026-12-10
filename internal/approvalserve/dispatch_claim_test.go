package approvalserve

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/CrossTerra/beacon/internal/actionexec"
	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/keychain"
)

func TestDispatchClaimIsTriedBeforeTheAssertionAndHandedToSubmit(t *testing.T) {
	at := time.Unix(1_800_000_000, 0)
	j, err := approval.OpenJournal(options(t).StateDir, at, "")
	must(t, err)
	defer j.Close()
	ran := 0
	h := stubHandler{run: func(context.Context, *approval.Journal, approval.View, keychain.Secret) error {
		ran++
		return nil
	}}
	d := newDispatcher(t.Context(), j, func() time.Time { return at }, map[approval.Action]actionexec.Handler{approval.Merge: h})
	other := newDispatcher(t.Context(), j, func() time.Time { return at }, nil)
	p, err := j.Add(approval.Request{Type: approval.Merge, Agent: "fixture", Reason: "fixture", Params: approval.Object{
		"repo": "acme/app", "number": int64(1), "base": "main", "head": strings.Repeat("a", 40), "method": "squash",
	}}, approval.PeerLabel{}, at)
	must(t, err)
	f, err := approval.Freeze(p, approval.Binding{Origin: "https://api.github.com", Account: "github:user:1",
		Destination: approval.Object{"repository_id": int64(1), "pr": int64(1), "base": "main"}}, "")
	must(t, err)
	key := make([]byte, 32)

	// A window attempt holds the dispatcher: a route cannot claim it, and the probe does not take it.
	d.inFlight.Lock()
	if _, ok := d.tryClaim(); ok || !d.inFlight.Busy() {
		t.Fatal("a route claimed a dispatcher held by a window attempt")
	}
	d.inFlight.Unlock()
	if d.inFlight.Busy() {
		t.Fatal("a free dispatcher reported busy")
	}

	// A refused or foreign claim stays with the route until it releases it, once.
	claim, ok := d.tryClaim()
	if !ok || !d.inFlight.Busy() {
		t.Fatal("free dispatcher was not claimed")
	}
	if err := d.submit(claim, []approval.Frozen{f}, []byte("cred"), nil, key[:31], nil); !errors.Is(err, approval.ErrTransition) || !d.inFlight.Busy() {
		t.Fatalf("an invalid submission released or took the route's claim: %v", err)
	}
	foreign, ok := other.tryClaim()
	if !ok {
		t.Fatal("second fixture dispatcher was busy")
	}
	if err := d.submit(foreign, []approval.Frozen{f}, []byte("cred"), nil, key, nil); !errors.Is(err, approval.ErrTransition) {
		t.Fatalf("another dispatcher's claim was accepted: %v", err)
	}
	foreign.Release()
	claim.Release()
	if d.inFlight.Busy() {
		t.Fatal("release did not return the dispatcher")
	}
	d.inFlight.Lock()
	claim.Release() // a stale release must not free someone else's hold
	if !d.inFlight.Busy() {
		t.Fatal("a second release freed another holder")
	}
	d.inFlight.Unlock()

	// Submit takes the claim over; the route's deferred release is then a no-op.
	claim, ok = d.tryClaim()
	if !ok {
		t.Fatal("free dispatcher was not claimed")
	}
	must(t, d.submit(claim, []approval.Frozen{f}, []byte("cred"), nil, key, nil))
	claim.Release()
	must(t, d.wait())
	if d.inFlight.Busy() || ran != 1 {
		t.Fatalf("submitted work ran %d times or kept the dispatcher", ran)
	}
	if err := d.submit(claim, []approval.Frozen{f}, []byte("cred"), nil, key, nil); !errors.Is(err, approval.ErrTransition) {
		t.Fatalf("a used claim was accepted again: %v", err)
	}
	d.windowState = func() (approval.WindowGuard, error) {
		return approval.WindowGuard{}, errors.New("fixture: claim was accepted")
	}
	if err := d.submitWindow(claim, nil, nil, []byte("cred"), nil, key, nil, approval.NewWindowGrant(at)); !errors.Is(err, approval.ErrTransition) {
		t.Fatalf("a used claim opened a window: %v", err)
	}
}
