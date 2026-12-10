//go:build goexperiment.synctest

package approvalserve

import (
	"context"
	"crypto/sha256"
	"os"
	"path/filepath"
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

func TestWindowPreflightRetry(t *testing.T) {
	for _, name := range []string{"success", "final", "ceiling", "deadline during read", "attempt timeout", "initial timeout", "unavailable", "refusal at deadline",
		"window expired", "window ended during read", "withdrawn", "replaced", "already merged", "read slot busy", "read quota exhausted"} {
		t.Run(name, func(t *testing.T) {
			synctest.Run(func() {
				testWindowPreflightRetry(t, name)
			})
		})
	}
}

func testWindowPreflightRetry(t *testing.T, name string) {
	t.Helper()
	opts := options(t)
	j, err := approval.OpenJournal(opts.StateDir, time.Now(), "")
	must(t, err)
	defer j.Close()
	j.SetWindowClock(time.Now)
	if name == "deadline during read" {
		must(t, j.SetWindowPreflightRetrySeconds(16))
	}
	const vault = "fixture vault"
	must(t, approval.EnrollPasskey(opts.StateDir, 0, time.Now(), []byte(vault), func([]byte) error { return nil }, func() error { return nil }))
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var mu sync.Mutex
	reads, writes := 0, 0
	var logs []string
	snapshot := func() (int, int, []string) {
		mu.Lock()
		defer mu.Unlock()
		return reads, writes, slices.Clone(logs)
	}
	first := "mergeability_unknown"
	if name == "already merged" {
		first = "already_merged"
	} else if name == "read slot busy" || name == "read quota exhausted" {
		first = "busy"
	} else if name == "initial timeout" {
		first = "unavailable"
	}
	initiallyFinal := name == "already merged" || name == "read quota exhausted" || name == "initial timeout"
	h := windowProviderFixture{resolve: func(ctx context.Context, _ approval.Proposal) (approval.Resolved, error) {
		mu.Lock()
		reads++
		attempt := reads
		mu.Unlock()
		if name == "initial timeout" || (name == "attempt timeout" || name == "refusal at deadline") && attempt == 2 {
			<-ctx.Done()
			if ctx.Err() != context.DeadlineExceeded {
				t.Error("expected per-attempt deadline")
			}
			if name == "attempt timeout" {
				return approval.Resolved{}, approval.Refusal{Code: approval.WindowPreflightReadTimeout}
			}
			if name == "refusal at deadline" {
				return approval.Resolved{}, approval.Refusal{Code: "unavailable", Detail: "GitHub account: HTTP 401"}
			}
			return approval.Resolved{}, approval.Refusal{Code: "unavailable"}
		}
		if attempt == 1 || name == "ceiling" {
			if name == "read slot busy" {
				return approval.Resolved{}, approval.ErrReadSlotBusy
			}
			return approval.Resolved{}, approval.Refusal{Code: first}
		}
		if name == "final" {
			return approval.Resolved{}, approval.Refusal{Code: "continue_other_target"}
		}
		if name == "unavailable" {
			return approval.Resolved{}, approval.Refusal{Code: "unavailable"}
		}
		if name == "deadline during read" || name == "window ended during read" {
			<-ctx.Done()
			// Model a read that races with cancellation and still returns success.
		}
		return approval.Resolved{Binding: approval.Binding{Origin: "https://api.github.com", Account: "github:user:1",
			Destination: approval.Object{"repository_id": int64(1), "pr": int64(1), "base": "main"}}}, nil
	}, stubHandler: stubHandler{run: func(_ context.Context, j *approval.Journal, v approval.View, token keychain.Secret) error {
		mu.Lock()
		writes++
		mu.Unlock()
		if token.Empty() || !j.ClaimDispatch(v.ID) || j.ClaimDispatch(v.ID) || v.Frozen.Params["head"] != strings.Repeat("a", 40) {
			t.Error("a window start must preserve its pin and have a credential and one durable claim")
		}
		return j.SetResult(v.ID, approval.Result{ConfirmedBy: "reply", Native: "github:merge:" + strings.Repeat("a", 40)}, time.Now())
	}}}
	d := newDispatcher(ctx, j, time.Now, map[approval.Action]actionexec.Handler{approval.Merge: h})
	d.logPreflight = func(timing *approval.ReviewTiming, ready bool) {
		mu.Lock()
		defer mu.Unlock()
		logs = append(logs, timing.Line(ready))
	}
	d.windowState = func() (approval.WindowGuard, error) {
		return approval.WindowGuard{VaultHash: sha256.Sum256([]byte(vault)), Changed: func() approval.WindowEnd { return "" }}, nil
	}
	open := func(lifetime time.Duration) {
		t.Helper()
		grant := approval.NewWindowGrant(time.Now().Add(lifetime - approval.WindowLifetime))
		must(t, d.submitWindow(func([]byte) (map[approval.Action]keychain.Secret, error) {
			token, err := keychain.FromString("fixture-write-token")
			return map[approval.Action]keychain.Secret{approval.Merge: token}, err
		}, nil, []byte("cred"), make([]byte, 32), make([]byte, 32), nil, grant))
		must(t, d.wait())
	}
	if name == "window expired" {
		open(10 * time.Second)
	} else {
		open(approval.WindowLifetime)
	}
	w, err := j.Window(time.Now())
	must(t, err)
	peer := approval.PeerLabel{Window: &approval.WindowPeer{Sequence: w.Sequence, PID: 15, PIDVersion: 7, UniqueID: 8,
		AuditSession: 100001, ServiceSession: 100001, Coalitions: [2]uint64{3, 4}, ServiceCoalitions: [2]uint64{1, 2}, HoldsConnection: true}}
	p, err := j.Add(approval.Request{Type: approval.Merge, Agent: "fixture", Reason: "fixture", Params: approval.Object{
		"repo": "acme/app", "number": int64(1), "base": "main", "head": strings.Repeat("a", 40), "method": "squash"}}, peer, time.Now())
	must(t, err)
	wake, done := make(chan struct{}, 1), make(chan error, 1)
	go func() { done <- d.windowLoop(wake) }()
	defer func() { cancel(); must(t, <-done) }()
	wake <- struct{}{}
	synctest.Wait()
	assert := func(wantReads, wantWrites int, status, code string, passkey bool) {
		t.Helper()
		v, _, waiting, _, err := j.ActionStatus(p.ID, time.Now())
		must(t, err)
		reads, writes, _ := snapshot()
		if reads != wantReads || writes != wantWrites || v.Status != status || v.WindowPreflightCode != code || waiting != passkey || v.Status == "pending" && (v.Frozen != nil || v.Version != p.Version) {
			t.Fatalf("reads=%d writes=%d status=%s code=%q passkey=%t (v%d)", reads, writes, v.Status, v.WindowPreflightCode, waiting, v.Version)
		}
	}
	if name == "initial timeout" {
		time.Sleep(12 * time.Second)
		synctest.Wait()
	}
	assert(1, 0, "pending", first, initiallyFinal)
	time.Sleep(14 * time.Second)
	synctest.Wait()
	assert(1, 0, "pending", first, initiallyFinal || name == "window expired")
	switch name {
	case "withdrawn":
		_, err := j.Withdraw(p.ID, "", time.Now())
		must(t, err)
	case "replaced":
		open(approval.WindowLifetime)
	case "window ended during read":
		time.Sleep(time.Second)
		synctest.Wait()
		assert(2, 0, "pending", first, false)
		must(t, j.EndWindow(w.Sequence, time.Now()))
		synctest.Wait()
		_, _, logs := snapshot()
		if len(logs) != 2 || !strings.Contains(logs[1], "outcome=cancelled") {
			t.Fatalf("window did not cancel the in-flight retry: %v", logs)
		}
	case "ceiling":
		for i, delay := range []time.Duration{time.Second, 30 * time.Second, 60 * time.Second, 60 * time.Second, 60 * time.Second, 60 * time.Second} {
			time.Sleep(delay)
			synctest.Wait()
			assert(2+i, 0, "pending", first, false)
		}
	case "attempt timeout":
		time.Sleep(13 * time.Second) // second read starts at 15s and times out at 27s
		synctest.Wait()
		assert(2, 0, "pending", first, false)
		time.Sleep(29 * time.Second)
		synctest.Wait()
		assert(2, 0, "pending", first, false)
		time.Sleep(time.Second)
		synctest.Wait()
		assert(3, 1, "executed", first, false)
	}
	time.Sleep(6 * time.Minute)
	synctest.Wait()
	_, _, gotLogs := snapshot()
	switch name {
	case "success", "read slot busy":
		assert(2, 1, "executed", first, false)
		if len(gotLogs) != 2 || !strings.Contains(gotLogs[1], "outcome=ok code=") {
			t.Fatalf("missing successful preflight diagnostic: %v", gotLogs)
		}
	case "final":
		assert(2, 0, "pending", "continue_other_target", true)
	case "attempt timeout":
		assert(3, 1, "executed", first, false)
		if len(gotLogs) != 3 || !strings.Contains(gotLogs[1], "outcome=refused code="+approval.WindowPreflightReadTimeout) {
			t.Fatalf("missing timeout diagnostic: %v", gotLogs)
		}
	case "unavailable", "refusal at deadline":
		assert(2, 0, "pending", "unavailable", true)
	case "ceiling":
		assert(7, 0, "pending", first, true)
	case "deadline during read", "window ended during read":
		assert(2, 0, "pending", first, true)
	case "withdrawn":
		assert(1, 0, "withdrawn", first, false)
	default:
		assert(1, 0, "pending", first, true)
	}
	if len(gotLogs) == 0 || !strings.Contains(gotLogs[0], "outcome=refused code="+first) {
		t.Fatalf("missing refusal diagnostic: %v", gotLogs)
	}
	if name == "ceiling" {
		b, err := os.ReadFile(filepath.Join(opts.StateDir, "journal.log"))
		must(t, err)
		if strings.Count(string(b), `"kind":"window_preflight"`) != 7 {
			t.Fatal("expected one journal frame for each refusal")
		}
	}
}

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
