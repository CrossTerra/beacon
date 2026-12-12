//go:build goexperiment.synctest

package approvalserve

import (
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/CrossTerra/beacon/internal/actionexec"
	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/keychain"
	"github.com/CrossTerra/beacon/internal/prgates"
)

type deferredFixture struct {
	stubHandler
	poll               func(int) prgates.Result
	polled, dispatched atomic.Int32
}

func (f *deferredFixture) MatchesWindowBinding(*approval.Frozen) bool { return true }

func (f *deferredFixture) Resolve(context.Context, approval.Proposal) (approval.Resolved, error) {
	return approval.Resolved{Binding: deferredBinding()}, nil
}

func deferredBinding() approval.Binding {
	return approval.Binding{Origin: "https://github.fixture.test", Account: "github:user:123",
		Destination: approval.Object{"repository_id": int64(456), "pr": int64(1), "base": "main"}}
}

func (f *deferredFixture) PollMerge(_ context.Context, v approval.View, write func() keychain.Secret) (prgates.Result, error) {
	if v.Frozen.MergeEvidence != approval.MergeEvidenceWriteTokenCheckRuns && write != nil {
		return prgates.Result{}, errors.New("poll received the write token without write-token evidence")
	}
	return f.poll(int(f.polled.Add(1))), nil
}

func (f *deferredFixture) Unlock(*approval.Frozen, []byte) (keychain.Secret, error) {
	return keychain.FromString(mergeWrite)
}

func (f *deferredFixture) MergeReady(_, _ context.Context, j *approval.Journal, v approval.View, token keychain.Secret, release func()) error {
	if token.Empty() {
		return approval.ErrTransition
	}
	if err := j.ClaimReadyMerge(v.ID, v.Frozen.Version, readyGates().Reasons(), time.Now()); err != nil {
		return err
	}
	release()
	f.dispatched.Add(1)
	return j.SetResult(v.ID, approval.Result{ConfirmedBy: "reply", Native: "github:merge:" + mergeSHA}, time.Now())
}

func readyGates() prgates.Result {
	return prgates.Result{HeadSHA: mergeHead, Verdict: "ready", Gates: prgates.Gates{
		Head: prgates.Gate{State: prgates.Pass, Reason: "head_verified"}, CI: prgates.Gate{State: prgates.Pass, Reason: "checks_passed_or_skipped"},
		Reviews: prgates.Gate{State: prgates.Pass, Reason: "no_changes_requested"}, BugbotCheck: prgates.Gate{State: prgates.Pass, Reason: "bugbot_check_successful"},
		BugbotThreads: prgates.Gate{State: prgates.Pass, Reason: "no_unresolved_bugbot_threads"}, MergeState: prgates.Gate{State: prgates.Pass, Reason: "clean"},
	}}
}

func TestDeferredMergeGateStopsAndBackoff(t *testing.T) {
	for _, tc := range []struct {
		name, final, reason string
		until               time.Duration
	}{
		{"ready after pending", "executed", "", 2 * time.Minute},
		{"head_moved", "blocked", "head_moved", 0},
		{"wrong head on ready", "blocked", "head_moved", 0},
		{"inconsistent ready gates", "blocked", "gates_blocked", 0},
		{"changes_requested", "blocked", "changes_requested", 0},
		{"check_run_failed", "blocked", "gates_blocked", 0},
		{"commit_status_failed", "blocked", "gates_blocked", 0},
		{"bugbot_check_not_successful", "blocked", "gates_blocked", 0},
		{"bugbot_thread_unresolved", "blocked", "gates_blocked", 6 * time.Minute},
		{"bugbot resolved during grace", "executed", "", 2 * time.Minute},
		{"bugbot grace with failed CI", "blocked", "gates_blocked", 0},
		{"deadline", "expired", "deadline_passed", time.Minute},
		{"cancel", "declined", "person_declined", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := options(t).StateDir
			synctest.Run(func() {
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				at := time.Now()
				j, err := approval.OpenJournal(dir, at, "")
				must(t, err)
				defer j.Close()
				r := approval.Request{Type: approval.Merge, Agent: "fixture", Reason: "fixture", Params: deferredParams()}
				if tc.name == "deadline" {
					r.Params["deadline"] = at.Add(time.Minute).UTC().Format(time.RFC3339)
				}
				p, err := j.Add(r, approval.PeerLabel{}, at)
				must(t, err)
				f, err := approval.Freeze(p, deferredBinding(), "")
				must(t, err)
				h := &deferredFixture{poll: func(n int) prgates.Result {
					r := readyGates()
					switch tc.name {
					case "ready after pending", "deadline", "cancel":
						if n == 1 {
							r.Gates.CI = prgates.Gate{State: prgates.Pending, Reason: "checks_pending"}
							r.Gates.MergeState = prgates.Gate{State: prgates.Fail, Reason: "blocked"}
							r.Verdict = "blocked"
						}
					case "head_moved":
						r.Gates.Head, r.Verdict = prgates.Gate{State: prgates.Fail, Reason: tc.name}, "blocked"
					case "wrong head on ready":
						r.HeadSHA = mergeSHA
					case "inconsistent ready gates":
						r.Gates.CI.Reason = "checks_pending" // ready state but no passing CI evidence
					case "changes_requested":
						r.Gates.Reviews, r.Verdict = prgates.Gate{State: prgates.Fail, Reason: tc.name}, "blocked"
					case "check_run_failed", "commit_status_failed":
						r.Gates.CI, r.Verdict = prgates.Gate{State: prgates.Fail, Reason: tc.name}, "blocked"
					case "bugbot_check_not_successful":
						r.Gates.BugbotCheck, r.Verdict = prgates.Gate{State: prgates.Fail, Reason: tc.name}, "blocked"
					default:
						if n == 1 || tc.name != "bugbot resolved during grace" {
							r.Gates.BugbotThreads, r.Verdict = prgates.Gate{State: prgates.Fail, Reason: "bugbot_thread_unresolved"}, "blocked"
						}
						if tc.name == "bugbot grace with failed CI" {
							r.Gates.CI = prgates.Gate{State: prgates.Fail, Reason: "check_run_failed"}
						}
					}
					return r
				}}
				d := newDispatcher(ctx, j, time.Now, map[approval.Action]actionexec.Handler{approval.Merge: h})
				must(t, d.submit([]approval.Frozen{f}, []byte("fixture credential"), nil, make([]byte, 32), nil))
				synctest.Wait()
				if tc.until > 0 {
					v, _, err := j.Get(p.ID, time.Now())
					must(t, err)
					if v.Status != "waiting" || h.dispatched.Load() != 0 || h.polled.Load() != 1 {
						t.Fatal("expected first poll to hold without a write", v.Status, h.polled.Load(), h.dispatched.Load())
					}
					time.Sleep(tc.until - time.Millisecond)
					synctest.Wait()
					if h.dispatched.Load() != 0 {
						t.Fatal("wrote before scheduled poll")
					}
					time.Sleep(time.Millisecond)
				} else if tc.name == "cancel" {
					must(t, j.Decline(p.ID, "", time.Now()))
				}
				synctest.Wait()
				v, _, err := j.Get(p.ID, time.Now())
				must(t, err)
				if v.Status != tc.final || v.MergeReason != tc.reason || (h.dispatched.Load() == 1) != (tc.final == "executed") || len(d.mergeSlots) != 0 {
					t.Fatalf("final state=%s reason=%s dispatches=%d slots=%d", v.Status, v.MergeReason, h.dispatched.Load(), len(d.mergeSlots))
				}
				time.Sleep(10 * time.Minute)
				must(t, d.wait())
				if h.dispatched.Load() > 1 || j.ClaimDispatch(p.ID) {
					t.Fatal("merge was retried")
				}
			})
		})
	}
}

func TestDeferredMergeWindowLifecycle(t *testing.T) {
	for _, mode := range []string{"commit failure", "end standing window", "end opening window", "restart standing wait"} {
		t.Run(mode, func(t *testing.T) {
			dir := options(t).StateDir
			synctest.Run(func() {
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				j, err := approval.OpenJournal(dir, time.Now(), "")
				must(t, err)
				defer func() { j.Close() }()
				const vault = "fixture vault"
				must(t, approval.EnrollPasskey(dir, 0, time.Now(), []byte(vault), func([]byte) error { return nil }, func() error { return nil }))
				h := &deferredFixture{poll: func(n int) prgates.Result {
					r := readyGates()
					if n == 1 {
						r.Gates.CI = prgates.Gate{State: prgates.Pending, Reason: "checks_pending"}
						r.Gates.MergeState = prgates.Gate{State: prgates.Fail, Reason: "blocked"}
						r.Verdict = "blocked"
					}
					return r
				}}
				handlers := map[approval.Action]actionexec.Handler{approval.Merge: h}
				d := newDispatcher(ctx, j, time.Now, handlers)
				d.windowState = func() (approval.WindowGuard, error) {
					return approval.WindowGuard{VaultHash: sha256.Sum256([]byte(vault)), Changed: func() approval.WindowEnd { return "" }}, nil
				}
				var locked, cleared atomic.Int32
				d.lockToken = func(token keychain.Secret) (windowToken, error) {
					l, err := lockWindowToken(token)
					if err == nil {
						locked.Add(1)
						clear := l.clear
						l.clear = func() { clear(); cleared.Add(1) }
					}
					return l, err
				}
				open := func(items []approval.Frozen) {
					t.Helper()
					must(t, d.submitWindow(func([]byte) (map[approval.Action]keychain.Secret, error) {
						token, err := keychain.FromString(mergeWrite)
						return map[approval.Action]keychain.Secret{approval.Merge: token}, err
					}, items, []byte("fixture"), make([]byte, 32), make([]byte, 32), make([]io.Closer, len(items)), approval.NewWindowGrant(time.Now())))
				}
				add := func(peer approval.PeerLabel) approval.Proposal {
					t.Helper()
					p, err := j.Add(approval.Request{Type: approval.Merge, Agent: "fixture", Reason: "fixture", Params: deferredParams()}, peer, time.Now())
					must(t, err)
					return p
				}
				var p approval.Proposal
				if mode == "end opening window" {
					p = add(approval.PeerLabel{})
					f, err := approval.Freeze(p, deferredBinding(), "")
					must(t, err)
					open([]approval.Frozen{f})
				} else {
					open(nil)
					must(t, d.wait())
					w, err := j.Window(time.Now())
					must(t, err)
					p = add(approval.PeerLabel{Window: &approval.WindowPeer{Sequence: w.Sequence, PID: 15, PIDVersion: 7, UniqueID: 8,
						AuditSession: 100001, ServiceSession: 100001, Coalitions: [2]uint64{3, 4}, ServiceCoalitions: [2]uint64{1, 2}, HoldsConnection: true}})
					if mode == "commit failure" {
						err := d.windowDispatchWith(p.ID, func(_ approval.Frozen, _ time.Time, acquire func() bool) (approval.View, error) {
							if !acquire() || len(d.mergeSlots) != 1 || locked.Load() != 2 {
								t.Fatal("fixture did not prepare the independent wait before simulating a commit failure")
							}
							return approval.View{}, approval.ErrJournalIO
						})
						if !errors.Is(err, approval.ErrJournalIO) || len(d.mergeSlots) != 0 || cleared.Load() != 1 || h.polled.Load() != 0 {
							t.Fatal("failed commit leaked custody, occupied a slot, or launched a worker", err)
						}
						must(t, j.LockWindows(time.Now()))
						return
					}
					must(t, d.windowDispatch(p.ID))
				}
				synctest.Wait()
				v, _, err := j.Get(p.ID, time.Now())
				must(t, err)
				if v.Status != "waiting" || h.polled.Load() != 1 || h.dispatched.Load() != 0 || len(d.mergeSlots) != 1 || locked.Load() != 2 {
					t.Fatal("window did not park an independent wait", v.Status)
				}
				if mode == "restart standing wait" {
					if v.WindowSequence == 0 {
						t.Fatal("did not exercise window_waiting")
					}
					cancel()
					must(t, d.wait())
					must(t, j.Close()) // deliberately skip Shutdown: replay must lapse the grant
					j, err = approval.OpenJournal(dir, time.Now(), "")
					must(t, err)
					d2 := newDispatcher(context.Background(), j, time.Now, handlers)
					must(t, d2.recoverPass())
					must(t, d2.windowDispatch(p.ID))
					time.Sleep(6 * time.Minute)
					v, _, err = j.Get(p.ID, time.Now())
					must(t, err)
					if v.Status != "needs_reapproval" || !approval.ValidMergeStopReason(v.MergeReason) || h.polled.Load() != 1 || h.dispatched.Load() != 0 || len(j.Unknowns()) != 0 {
						t.Fatal("restart recovered authority or failed to lapse", v.Status)
					}
					assertCredentialNotOnDisk(t, dir)
					return
				}
				must(t, j.LockWindows(time.Now()))
				if cleared.Load() != 1 || len(d.mergeSlots) != 1 {
					t.Fatal("ending window cleared the independent wait")
				}
				time.Sleep(2 * time.Minute)
				synctest.Wait()
				must(t, d.wait())
				if h.dispatched.Load() != 1 || cleared.Load() != 2 || len(d.mergeSlots) != 0 {
					t.Fatal("independent wait did not finish once and release its slot")
				}
			})
		})
	}
}
