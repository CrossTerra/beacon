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
		charged := quotaUsed(f.h.intake)
		start := time.Now()
		var err error
		for range 5 {
			err = f.h.validateIntake(ctx, f.request)
		}
		if code, detail := reason(err); code != "credential_unavailable" || detail != "An earlier vault open has not returned." || time.Since(start) != 0 {
			t.Fatalf("intake with both opens stuck: got %v after %s", err, time.Since(start))
		}
		if quotaUsed(f.h.intake) != charged {
			t.Fatal("intakes refused by the unfinished-open cap spent quota")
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

func quotaUsed(b *budget) int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.reads)
}

// A credential handed over exactly at the vault deadline is cleared, never returned for a fresh provider
// deadline, whichever of the handoff and the timer wins.
func TestIntakeOpenClearsACredentialArrivingAtTheDeadline(t *testing.T) {
	for _, tc := range []struct {
		name   string
		parent time.Duration
		code   string
	}{
		{"vault deadline", 0, "credential_unavailable"},
		{"caller deadline", time.Second, "unavailable"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Run(func() {
				for range 20 {
					b := newBudget(120, 2)
					ctx := context.Background()
					wait := intakeVaultDeadline
					if tc.parent != 0 {
						var cancel context.CancelFunc
						ctx, cancel = context.WithTimeout(ctx, tc.parent)
						defer cancel()
						wait = tc.parent
					}
					read := secret("fixture-read")
					release, err := b.reserveOpen()
					requireOK(t, err)
					got, err := intakeOpen(ctx, release, func() (keychain.Secret, error) {
						time.Sleep(wait)
						return read, nil
					}, keychain.Secret.Clear)
					if code, _ := reason(err); code != tc.code || !got.Empty() {
						t.Fatalf("got %v", err)
					}
					synctest.Wait()
					assertCleared(t, read)
					if len(b.opens) != 0 {
						t.Fatal("the open place was not released")
					}
				}
			})
		})
	}
}

// A panic in the second Gmail vault lookup clears the grants already decoded, both on the calling
// goroutine and through intake's bounded open.
func TestGmailReadPanicClearsDecodedGrants(t *testing.T) {
	synctest.Run(func() {
		for _, bounded := range []bool{false, true} {
			client, read := secret("fixture-client"), secret("fixture-read")
			open := func() (gmailReadGrant, error) {
				c, r, _, err := checkGmailRead(func() (keychain.Secret, keychain.Secret, error) { return client, read, nil },
					func(keychain.Secret) (string, error) { panic("fixture panic") })
				return gmailReadGrant{c, r}, err
			}
			if bounded {
				release, err := newBudget(60, 2).reserveOpen()
				requireOK(t, err)
				if _, err := intakeOpen(context.Background(), release, open, gmailReadGrant.clear); err != refusal("credential_unavailable") {
					t.Fatal(err)
				}
			} else {
				func() {
					defer func() { _ = recover() }()
					_, _ = open()
					t.Error("the panic did not continue")
				}()
			}
			assertCleared(t, client)
			assertCleared(t, read)
		}
	})
}

// expiringContext reports no error on its first Err call and an expired deadline afterwards, as if the
// vault timer fired during classification. It has no cancelCtx, so context.Cause falls back to Err.
type expiringContext struct {
	context.Context
	calls int
}

func (c *expiringContext) Err() error {
	c.calls++
	if c.calls == 1 {
		return nil
	}
	return context.DeadlineExceeded
}

// A timer that fires while a late handoff is classified must not turn a vault timeout into a cut-short
// wait: the classification reads ctx.Err once.
func TestIntakeVaultEndReadsTheContextOnce(t *testing.T) {
	at := time.Date(2026, 12, 14, 15, 0, 0, 0, time.UTC)
	vault := at.Add(intakeVaultDeadline)
	ctx := &expiringContext{Context: context.Background()}
	if end := intakeVaultEnd(ctx, vault, vault); end != approval.VaultTimeout || ctx.calls != 1 {
		t.Fatalf("got %v after %d Err calls", end, ctx.calls)
	}
	ctx = &expiringContext{Context: context.Background()}
	if end := intakeVaultEnd(ctx, at.Add(time.Second), vault); end != approval.VaultCutShort {
		t.Fatalf("caller deadline first: got %v", end)
	}
	synctest.Run(func() {
		parent, cancelParent := context.WithTimeout(context.Background(), time.Second)
		defer cancelParent()
		for _, tc := range []struct {
			name   string
			parent context.Context
			want   approval.VaultTiming
		}{
			{"vault timer fired", context.Background(), approval.VaultTimeout},
			{"caller deadline fired", parent, approval.VaultCutShort},
		} {
			vaultDeadline := time.Now().Add(intakeVaultDeadline)
			ctx, cancel := context.WithDeadlineCause(tc.parent, vaultDeadline, errIntakeVault)
			deadline, _ := ctx.Deadline()
			<-ctx.Done()
			if end := intakeVaultEnd(ctx, deadline, vaultDeadline); end != tc.want {
				t.Errorf("%s: got %v", tc.name, end)
			}
			cancel()
		}
		ctx, cancel := context.WithDeadlineCause(context.Background(), time.Now().Add(intakeVaultDeadline), errIntakeVault)
		cancel()
		if end := intakeVaultEnd(ctx, time.Now().Add(intakeVaultDeadline), time.Now().Add(intakeVaultDeadline)); end != approval.VaultFailed {
			t.Errorf("cancelled: got %v", end)
		}
	})
}
