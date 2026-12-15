package approvalserve

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/CrossTerra/beacon/internal/actionexec"
	"github.com/CrossTerra/beacon/internal/actsocket"
	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/egress/egresstest"
	"github.com/CrossTerra/beacon/internal/keychain"
	"github.com/CrossTerra/beacon/internal/vault"
)

func loopDispatchFixture(t *testing.T) (string, *approval.Journal, approval.Proposal, approval.Frozen, time.Time) {
	t.Helper()
	dir, err := os.MkdirTemp("", "bdl-")
	must(t, err)
	t.Cleanup(func() { os.RemoveAll(dir) })
	at := time.Unix(1_800_000_000, 0).UTC()
	j, err := approval.OpenJournal(dir, at, "")
	must(t, err)
	p, err := j.Add(approval.Request{Type: approval.ReviewLoop, Agent: "fixture", Reason: "fixture", Params: approval.Object{
		"repo": "acme/app", "base": "main", "branch": "feature/loop", "pr": int64(1), "checkout": "app",
		"builder":   approval.Object{"worktree": "b", "create_at": strings.Repeat("a", 40), "model": "anthropic/claude", "prompt": "Build {{head}}."},
		"reviewer":  approval.Object{"worktree": "r", "model": "openai/gpt-5"},
		"templates": approval.Object{"review": "Review {{head}}.", "fix": "Fix.", "gate_fix": "Fix gates.", "update": "Update."},
		"merge":     approval.Object{"mode": "off"},
	}}, approval.PeerLabel{}, at)
	must(t, err)
	limits := approval.ReviewLoopLimits{Builder: "b", Review: "r"}
	f, err := approval.Resolved{Binding: approval.Binding{Origin: "https://api.github.com", Account: "fixture", Destination: approval.Object{
		"repository_node": "R_1", "pr_node": "PR_1", "base": "main", "branch": "feature/loop", "checkout_id": "app",
		"read_account": int64(1), "write_account": int64(1)}}, Limits: &limits,
		Directories: &approval.ReviewLoopDirectories{Checkout: "vol:1/inode:2", Root: "vol:1/inode:5", Reviewer: "vol:1/inode:3"}}.FreezeLoop(p, "", "")
	must(t, err)
	return dir, j, p, f, at
}

// A handler without the loop engine records an asserted loop approval and starts nothing.
func TestDispatcherRecordsALoopApprovalAndStartsNothing(t *testing.T) {
	_, j, p, f, at := loopDispatchFixture(t)
	t.Cleanup(func() { j.Close() })
	ran := false
	h := stubHandler{run: func(context.Context, *approval.Journal, approval.View, keychain.Secret) error { ran = true; return nil }}
	d := newDispatcher(t.Context(), j, func() time.Time { return at }, map[approval.Action]actionexec.Handler{approval.ReviewLoop: h})
	must(t, d.submit([]approval.Frozen{f}, []byte("cred"), nil, make([]byte, 32), nil))
	must(t, d.wait())
	v, _, err := j.Get(p.ID, at)
	must(t, err)
	if v.Status != approval.LoopRunning || ran || d.inFlight.Held() {
		t.Fatalf("status %s, ran %v", v.Status, ran)
	}
}

type engineStub struct {
	stubHandler
	j        *approval.Journal
	started  []string
	checked  []string
	refusal  error
	statuses []string
}

func (e *engineStub) CheckReapproval(_ context.Context, id string) (approval.Frozen, error) {
	e.checked = append(e.checked, id)
	return approval.Frozen{}, e.refusal
}

func (e *engineStub) StartLoop(_ context.Context, id string) {
	v, _, _ := e.j.Get(id, time.Unix(1_800_000_000, 0).UTC())
	e.statuses = append(e.statuses, v.Status)
	e.started = append(e.started, id)
}

// The engine starts only after the loop's approval commits, and a reapproval checks every bound
// identity before the assertion is committed.
func TestDispatcherStartsTheLoopEngineAfterApproval(t *testing.T) {
	dir, j, p, f, at := loopDispatchFixture(t)
	e := &engineStub{j: j}
	d := newDispatcher(t.Context(), j, func() time.Time { return at }, map[approval.Action]actionexec.Handler{approval.ReviewLoop: e})
	must(t, d.submit([]approval.Frozen{f}, []byte("cred"), nil, make([]byte, 32), nil))
	if len(e.started) != 1 || e.statuses[0] != approval.LoopRunning || len(e.checked) != 0 {
		t.Fatalf("started %v (%v), checked %v", e.started, e.statuses, e.checked)
	}
	must(t, j.Close())
	j, err := approval.OpenJournal(dir, at, "")
	must(t, err)
	t.Cleanup(func() { j.Close() })
	v, _, err := j.Get(p.ID, at)
	must(t, err)
	next, err := approval.ReapproveReviewLoop(v.Proposal, *v.Frozen)
	must(t, err)
	next, err = next.WithDirectories(*v.Frozen.Directories)
	must(t, err)
	e = &engineStub{j: j, refusal: approval.Refusal{Code: "identity_changed"}}
	d = newDispatcher(t.Context(), j, func() time.Time { return at }, map[approval.Action]actionexec.Handler{approval.ReviewLoop: e})
	if err := d.submit([]approval.Frozen{next}, []byte("cred"), nil, make([]byte, 32), nil); err == nil || len(e.started) != 0 {
		t.Fatal("a reapproval with a changed identity was committed")
	}
	e.refusal = nil
	must(t, d.submit([]approval.Frozen{next}, []byte("cred"), nil, make([]byte, 32), nil))
	if len(e.checked) != 2 || len(e.started) != 1 {
		t.Fatalf("checked %v, started %v", e.checked, e.started)
	}
}

type slowReapproval struct {
	engineStub
	deadline time.Time
}

func (e *slowReapproval) CheckReapproval(ctx context.Context, id string) (approval.Frozen, error) {
	e.deadline, _ = ctx.Deadline()
	<-ctx.Done()
	return approval.Frozen{}, approval.Refusal{Code: "unavailable"}
}

// The reapproval's identity check runs under a bounded context while the dispatcher is held, and
// a check that does not finish refuses the reapproval instead of holding the dispatcher.
func TestDispatcherBoundsTheReapprovalCheck(t *testing.T) {
	dir, j, p, f, at := loopDispatchFixture(t)
	d := newDispatcher(t.Context(), j, func() time.Time { return at }, map[approval.Action]actionexec.Handler{approval.ReviewLoop: &engineStub{j: j}})
	must(t, d.submit([]approval.Frozen{f}, []byte("cred"), nil, make([]byte, 32), nil))
	must(t, j.Close())
	j, err := approval.OpenJournal(dir, at, "")
	must(t, err)
	t.Cleanup(func() { j.Close() })
	v, _, err := j.Get(p.ID, at)
	must(t, err)
	next, err := approval.ReapproveReviewLoop(v.Proposal, *v.Frozen)
	must(t, err)
	next, err = next.WithDirectories(*v.Frozen.Directories)
	must(t, err)
	saved := loopReapprovalWait
	loopReapprovalWait = 50 * time.Millisecond
	t.Cleanup(func() { loopReapprovalWait = saved })
	slow := &slowReapproval{engineStub: engineStub{j: j}}
	d = newDispatcher(t.Context(), j, func() time.Time { return at }, map[approval.Action]actionexec.Handler{approval.ReviewLoop: slow})
	start := time.Now()
	if err := d.submit([]approval.Frozen{next}, []byte("cred"), nil, make([]byte, 32), nil); err == nil {
		t.Fatal("a reapproval was committed without its identity check")
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second || slow.deadline.IsZero() || d.inFlight.Held() {
		t.Fatalf("the check was not bounded: %s, deadline %v", elapsed, slow.deadline)
	}
}

// The service runs the loop engine only when it has agent runs, supervision, GitHub actions and a
// playbook whose pairing startup verified: the socket then lists agent.review_loop and hands a
// loop proposal to the handler's intake. A legacy Signal configuration without a verified
// assistant pairing, or no Signal at all, neither lists nor accepts loops.
func TestServeEnablesReviewLoops(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name           string
		signal, paired bool
	}{{"verified legacy pairing", true, true}, {"legacy configuration, unpaired", true, false}, {"no Signal", false, false}} {
		t.Run(tc.name, func(t *testing.T) {
			const person = "act_01m6a6ft00e40r2081040g2081"
			const appActor = "act_01m6a6ft00e40r2081040g2082"
			const assistantActor = "act_01m6a6ft00e40r2081040g2084"
			key := func(tag, fill byte) []byte {
				return []byte("sig_01m6a6ft00e40r2081040g208" + string(tag) + "_" + base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{fill}, 32)))
			}
			appKey, collectorKey, assistantKey := key('5', 'a'), key('6', 'c'), key('7', 's')
			opts, _, _ := runOptions(t)
			opts.RequireHandlers = true
			opts.ProviderTransport = func([]string) http.RoundTripper {
				return transportFunc(func(*http.Request) (*http.Response, error) {
					t.Error("GitHub was contacted")
					return fixtureTransportAnswer(500, "{}")
				})
			}
			dir := opts.StateDir
			settings := actionexec.Settings{GitHub: &actionexec.GitHubSettings{Origin: "https://github.fixture.test", UserID: 123}}
			if tc.signal {
				caps := egresstest.CapabilitiesReply(t)
				server := egresstest.NewSignalServer(t, egresstest.Bearer("approval_app", string(appKey)), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if r.Method == http.MethodGet && r.URL.RequestURI() == approval.SignalCapabilitiesPath {
						io.WriteString(w, caps)
						return
					}
					http.NotFound(w, r)
				}))
				t.Cleanup(server.Close)
				origin := server.URL
				settings.Signal = &actionexec.SignalSettings{Origin: origin, Actor: appActor, Person: person, Handle: "fixture"}
				seedFastVault(t, dir)
				legacyCollector := vault.SignalCollectorBinding(origin, "fixture-collector")
				must(t, vault.Put(dir, vault.SignalRecordBinding(origin, appActor), string(appKey)))
				must(t, vault.Put(dir, legacyCollector, string(collectorKey)))
				if tc.paired {
					j, err := approval.OpenJournal(dir, opts.Now(), "")
					must(t, err)
					must(t, j.Close())
					lock, err := approval.LockOffline(dir)
					must(t, err)
					u, err := vault.BeginSignalPair(lock)
					must(t, err)
					commit := vault.SignalPairCommit{Prepare: func(bool) error { return nil }, Check: lock.Check}
					must(t, u.CommitLegacySignal(t.Context(), origin, person, appActor, assistantActor, legacyCollector, appKey, assistantKey, commit))
					u.Close()
					lock.Close()
				}
			}
			raw, err := json.Marshal(settings)
			must(t, err)
			must(t, os.WriteFile(filepath.Join(dir, "action-providers.json"), raw, 0o600))
			_, stop := signInBrowser(t, opts)
			data, err := actsocket.Call(t.Context(), dir, approval.Object{"op": "types"}, 0)
			must(t, err)
			listed := bytes.Contains(data, []byte(`"agent.review_loop"`))
			wire, err := actsocket.Call(t.Context(), dir, approval.Object{"op": "propose", "type": "agent.review_loop", "reason": "fixture",
				"agent": approval.Object{"name": "fixture"}, "params": approval.Object{
					"repo": "acme/app", "base": "main", "branch": "feature/loop", "pr": int64(1), "checkout": "a",
					"builder":   approval.Object{"worktree": "b", "model": "test/one", "prompt": "Build {{head}}."},
					"reviewer":  approval.Object{"worktree": "r", "model": "other/two"},
					"templates": approval.Object{"review": "Review {{head}}.", "fix": "Fix.", "gate_fix": "Fix gates.", "update": "Update."},
					"merge":     approval.Object{"mode": "include", "method": "squash"},
				}}, 0)
			must(t, err)
			stop()
			want := `{"error":"unavailable"}`
			if tc.paired {
				// The handler's own intake answered: include is refused before any read.
				want = approval.ReviewLoopMergeIncludeUnavailable
			}
			if listed != tc.paired || !strings.Contains(string(wire), want) {
				t.Fatalf("listed %v, propose %s", listed, wire)
			}
		})
	}
}
