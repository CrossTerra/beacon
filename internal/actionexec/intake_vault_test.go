//go:build goexperiment.synctest

package actionexec

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/keychain"
)

// A vault open that never returns must not keep an intake slot. Later intakes say the credential is
// unavailable, not busy, and the late credential is cleared when the vault finally returns.
func TestPRCreateIntakeStuckVaultReleasesSlots(t *testing.T) {
	synctest.Run(func() {
		f := testPR(t)
		returnVault := make(chan struct{})
		var mu sync.Mutex
		var late []keychain.Secret
		f.h.read = func() (keychain.Secret, error) {
			<-returnVault
			read := secret("fixture-read")
			mu.Lock()
			defer mu.Unlock()
			late = append(late, read)
			return read, nil
		}
		ctx, timing := approval.WithReviewTiming(context.Background())
		for i := range 2 {
			start := time.Now()
			err := f.h.validateIntake(ctx, f.request)
			code, detail := reason(err)
			if code != "credential_unavailable" || detail != "The vault did not open in time. This Mac may be busy." || time.Since(start) != intakeVaultDeadline {
				t.Fatalf("stuck vault %d: got %v after %s", i, err, time.Since(start))
			}
			if len(f.h.intake.slots) != 0 || len(f.h.intake.opens) != i+1 {
				t.Fatalf("stuck vault %d: %d slots and %d opens held", i, len(f.h.intake.slots), len(f.h.intake.opens))
			}
		}
		start := time.Now()
		err := f.h.validateIntake(ctx, f.request)
		if code, detail := reason(err); code != "credential_unavailable" || detail != "An earlier vault open has not returned." || time.Since(start) != 0 {
			t.Fatalf("intake with both opens stuck: got %v after %s", err, time.Since(start))
		}
		if len(f.h.intake.slots) != 0 || errors.Is(err, approval.ErrReadSlotBusy) {
			t.Fatal("a stuck vault left the intake slots busy")
		}
		if line := timing.Line(false); !strings.Contains(line, "vault_reads=2 vault_ms=8000 vault_ms_max=4000 vault=timeout reads=0 ") {
			t.Fatalf("vault waits not measured: %s", line)
		}
		close(returnVault)
		synctest.Wait()
		mu.Lock()
		defer mu.Unlock()
		if len(f.h.intake.opens) != 0 || len(late) != 2 {
			t.Fatal("late vault opens were not released")
		}
		for _, read := range late {
			assertCleared(t, read)
		}
		f.h.read = func() (keychain.Secret, error) { return secret("fixture-read"), nil }
		requireOK(t, f.h.validateIntake(context.Background(), f.request))
	})
}

// Every other intake bounds its vault wait the same way and releases its slot.
func TestIntakeVaultDeadlineForEveryIntake(t *testing.T) {
	stuck := func(returnVault chan struct{}) func() (keychain.Secret, error) {
		return func() (keychain.Secret, error) { <-returnVault; return keychain.Secret{}, errors.New("fixture") }
	}
	for _, tc := range []struct {
		name  string
		setup func(t *testing.T, returnVault chan struct{}) (*budget, func(context.Context) error)
	}{
		{"review loop", func(t *testing.T, returnVault chan struct{}) (*budget, func(context.Context) error) {
			f := testPR(t)
			f.h.read = stuck(returnVault)
			g := &reviewLoopGitHub{h: &mergeHandler{provider: f.h.provider}, repos: map[string]bool{}, reads: newBudget(120, 2)}
			params := approval.Object{"repo": "acme/project", "number": int64(1), "base": "main", "branch": "topic"}
			return g.reads, func(ctx context.Context) error { return g.intake(ctx, params) }
		}},
		{"hubspot", func(t *testing.T, returnVault chan struct{}) (*budget, func(context.Context) error) {
			h := (&hubFixture{t: t, at: time.Now()}).handler(t.TempDir())
			h.read = stuck(returnVault)
			return h.intake, func(ctx context.Context) error {
				return h.withIntakeRead(ctx, func(context.Context, hubAPI) error { return nil })
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Run(func() {
				returnVault := make(chan struct{})
				slots, intake := tc.setup(t, returnVault)
				start := time.Now()
				err := intake(context.Background())
				if code, _ := reason(err); code != "credential_unavailable" || time.Since(start) != intakeVaultDeadline || len(slots.slots) != 0 {
					t.Fatalf("got %v after %s with %d slots held", err, time.Since(start), len(slots.slots))
				}
				close(returnVault)
				synctest.Wait()
				if len(slots.opens) != 0 {
					t.Fatal("the late vault open was not released")
				}
			})
		})
	}
}
