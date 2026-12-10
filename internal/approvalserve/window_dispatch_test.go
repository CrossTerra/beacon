package approvalserve

import (
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/CrossTerra/beacon/internal/actionexec"
	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/keychain"
)

type windowProviderFixture struct {
	stubHandler
	resolve func(context.Context, approval.Proposal) (approval.Resolved, error)
}

func (h windowProviderFixture) Resolve(ctx context.Context, p approval.Proposal) (approval.Resolved, error) {
	return h.resolve(ctx, p)
}
func (windowProviderFixture) MatchesWindowBinding(*approval.Frozen) bool { return true }

func (d *dispatcher) windowDispatch(id string) error {
	return d.windowDispatchWith(id, d.j.BeginWindowDispatch)
}

// Drive one preflight directly in fixtures that exercise dispatch at a specific time.
func (d *dispatcher) windowDispatchWith(id string, begin func(approval.Frozen, time.Time, func() bool) (approval.View, error)) error {
	if !d.tryAcquire() {
		return errors.New("dispatcher is held")
	}
	defer d.release()
	return d.dispatchCovered(id, begin)
}

func TestWindowDispatcherRetriesPendingAndEndPreservesStartedUse(t *testing.T) {
	testWindowDispatcher(t, func(context.Context) {})
}

func TestPRCreateWindowOpeningAndStandingShareGitHubCustody(t *testing.T) {
	opts := options(t)
	now := windowTestClock()
	j, err := approval.OpenJournal(opts.StateDir, now(), "")
	must(t, err)
	defer j.Close()
	const vault = "fixture vault"
	must(t, approval.EnrollPasskey(opts.StateDir, 0, now(), []byte(vault), func([]byte) error { return nil }, func() error { return nil }))
	binding := approval.Binding{Origin: "https://api.github.com", Account: "github:user:1",
		Destination: approval.Object{"repository_id": int64(1), "head": "topic", "base": "main"}}
	r := approval.Request{Type: approval.PRCreate, Agent: "fixture", Reason: "fixture", Params: approval.Object{
		"repo": "acme/project", "head": "topic", "head_sha": strings.Repeat("a", 40), "base": "main", "title": "Fixture", "body": "", "draft": false,
	}}
	writes, locks := 0, 0
	h := windowProviderFixture{resolve: func(context.Context, approval.Proposal) (approval.Resolved, error) {
		return approval.Resolved{Binding: binding}, nil
	}, stubHandler: stubHandler{run: func(_ context.Context, j *approval.Journal, v approval.View, token keychain.Secret) error {
		want, err := keychain.FromString("fixture-github-write")
		must(t, err)
		defer want.Clear()
		if !token.Same(want) || !j.ClaimDispatch(v.ID) || j.ClaimDispatch(v.ID) {
			t.Error("wrong credential or claim")
		}
		writes++
		return j.SetResult(v.ID, approval.Result{ConfirmedBy: "reply", Native: "github:pr:acme/project#1", Text: approval.PRCreated}, now())
	}}}
	d := newDispatcher(t.Context(), j, now, map[approval.Action]actionexec.Handler{approval.PRCreate: h})
	d.windowState = func() (approval.WindowGuard, error) {
		return approval.WindowGuard{VaultHash: sha256.Sum256([]byte(vault)), Changed: func() approval.WindowEnd { return "" }}, nil
	}
	d.lockToken = func(s keychain.Secret) (windowToken, error) { locks++; return lockWindowToken(s) }
	add := func(peer approval.PeerLabel, individual bool) approval.Proposal {
		req := r
		req.ApprovalRequired = individual
		p, err := j.Add(req, peer, now())
		must(t, err)
		return p
	}
	first := add(approval.PeerLabel{}, false)
	f, err := approval.Freeze(first, binding, "")
	must(t, err)
	open := func(item approval.Frozen) error {
		return d.submitWindowNow(t, func([]byte) (map[approval.Action]keychain.Secret, error) {
			token, err := keychain.FromString("fixture-github-write")
			return map[approval.Action]keychain.Secret{approval.Merge: token}, err
		}, []approval.Frozen{item}, []byte("cred"), make([]byte, 32), make([]byte, 32), []io.Closer{nil}, approval.NewWindowGrant(now()))
	}
	optOut := add(approval.PeerLabel{}, true)
	optOutFrozen, err := approval.Freeze(optOut, binding, "")
	must(t, err)
	if err := open(optOutFrozen); err == nil || locks != 0 {
		t.Fatal("individual-only proposal entered opening sheet custody")
	}
	must(t, open(f))
	must(t, d.wait())
	w, err := j.Window(now())
	must(t, err)
	peer := approval.PeerLabel{Window: &approval.WindowPeer{Sequence: w.Sequence, PID: 15, PIDVersion: 7, UniqueID: 8, AuditSession: 100001, ServiceSession: 100001, Coalitions: [2]uint64{3, 4}, ServiceCoalitions: [2]uint64{1, 2}, HoldsConnection: true}}
	standing := add(peer, false)
	individual := add(peer, true)
	must(t, d.windowDispatch(individual.ID))
	must(t, d.windowDispatch(standing.ID))
	for _, p := range []approval.Proposal{first, standing, optOut, individual} {
		v, _, err := j.Get(p.ID, now())
		must(t, err)
		if want := !p.ApprovalRequired; (v.Status == "executed") != want || (!want && v.Status != "pending") {
			t.Fatalf("unexpected state: %s", v.Status)
		}
	}
	if locks != 1 || writes != 2 {
		t.Fatalf("got %d locked pages and %d writes", locks, writes)
	}
	must(t, j.LockWindows(now()))
}

func testWindowDispatcher(t *testing.T, checkReadContext func(context.Context)) {
	t.Helper()
	opts := options(t)
	now := windowTestClock()
	j, err := approval.OpenJournal(opts.StateDir, now(), "")
	must(t, err)
	defer j.Close()
	const vault = "fixture vault"
	must(t, approval.EnrollPasskey(opts.StateDir, 0, now(), []byte(vault), func([]byte) error { return nil }, func() error { return nil }))
	notReady := true
	writes, copies := 0, 0
	makeHandler := func(a approval.Action, tokenValue, native string) windowProviderFixture {
		return windowProviderFixture{resolve: func(ctx context.Context, p approval.Proposal) (approval.Resolved, error) {
			if notReady && a == approval.Merge {
				return approval.Resolved{}, approval.Refusal{Code: "head_moved", Detail: "secret text"}
			}
			if a == approval.Merge {
				checkReadContext(ctx)
				return approval.Resolved{Binding: approval.Binding{Origin: "https://api.github.com", Account: "github:user:1", Destination: approval.Object{"repository_id": int64(1), "pr": int64(1), "base": "main"}}}, nil
			}
			return approval.Resolved{Binding: approval.Binding{Origin: "https://slack.com", Account: "slack:user:U1", Destination: approval.Object{"workspace": "T1", "channel": "C1", "thread_ts": nil}}}, nil
		}, stubHandler: stubHandler{run: func(_ context.Context, j *approval.Journal, v approval.View, token keychain.Secret) error {
			want, err := keychain.FromString(tokenValue)
			must(t, err)
			defer want.Clear()
			if a == approval.Post {
				must(t, j.LockWindows(now()))
			}
			if token.Empty() || !token.Same(want) || !j.ClaimDispatch(v.ID) || j.ClaimDispatch(v.ID) {
				t.Fatal("missing scoped credential or one-shot claim after start")
			}
			writes++
			return j.SetResult(v.ID, approval.Result{ConfirmedBy: "reply", Native: native}, now())
		}}}
	}
	d := newDispatcher(t.Context(), j, now, map[approval.Action]actionexec.Handler{
		approval.Merge: makeHandler(approval.Merge, "write-merge", "github:merge:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
		approval.Post:  makeHandler(approval.Post, "xoxp-write-post", "slack:message:C1:1800000000.000001"),
	})
	d.windowState = func() (approval.WindowGuard, error) {
		return approval.WindowGuard{VaultHash: sha256.Sum256([]byte(vault)), Changed: func() approval.WindowEnd { return "" }}, nil
	}
	d.lockToken = func(secret keychain.Secret) (windowToken, error) {
		l, err := lockWindowToken(secret)
		if err == nil {
			copy := l.copy
			l.copy = func() keychain.Secret { copies++; return copy() }
		}
		return l, err
	}
	must(t, d.submitWindowNow(t, func([]byte) (map[approval.Action]keychain.Secret, error) {
		m, _ := keychain.FromString("write-merge")
		s, _ := keychain.FromString("xoxp-write-post")
		return map[approval.Action]keychain.Secret{approval.Merge: m, approval.Post: s}, nil
	}, nil, []byte("cred"), make([]byte, 32), make([]byte, 32), nil, approval.NewWindowGrant(now())))
	must(t, d.wait())
	w, err := j.Window(now())
	must(t, err)
	if w == nil {
		t.Fatal("expected an open window")
	}
	peer := approval.PeerLabel{Window: &approval.WindowPeer{Sequence: w.Sequence, PID: 15, PIDVersion: 7, UniqueID: 8, AuditSession: 100001, ServiceSession: 100001, Coalitions: [2]uint64{3, 4}, ServiceCoalitions: [2]uint64{1, 2}, HoldsConnection: true}}
	merge, err := j.AddMerge(approval.Request{Type: approval.Merge, Agent: "fixture", Reason: "secret text", Params: approval.Object{"repo": "acme/app", "number": int64(1), "base": "main", "head": strings.Repeat("a", 40), "method": "squash"}}, peer, now(),
		approval.MergeDisplay{Title: "secret intake title", Author: "secret intake author"})
	must(t, err)
	must(t, d.windowDispatch(merge.ID))
	v, status, err := j.WindowRequest(merge.ID, now())
	must(t, err)
	if v.Status != "pending" || status.NotReady != "head_moved" || copies != 0 {
		t.Fatalf("unresolved proposal touched custody: %+v", status)
	}
	notReady = false
	j.RetryWindowDispatch(merge.ID, now())
	if !d.tryAcquire() {
		t.Fatal("dispatcher is held")
	}
	err = d.drainWindowDispatch()
	d.release()
	must(t, err)
	_, status, err = j.WindowRequest(merge.ID, now())
	must(t, err)
	if status.NotReady != "" || status.RetryFor > 0 {
		t.Fatalf("dispatcher contention changed the queued request: %+v", status)
	}
	for _, tc := range []struct {
		err  error
		want string
	}{
		{approval.Refusal{Code: approval.WindowStartLimit}, "outcome=ok code="},
		{approval.ErrStale, "outcome=refused code=stale"},
		{approval.Refusal{Code: "credential_unavailable"}, "outcome=refused code=credential_unavailable"},
	} {
		var lines []string
		d.logPreflight = func(timing *approval.ReviewTiming, ready bool) { lines = append(lines, timing.Line(ready)) }
		must(t, d.windowDispatchWith(merge.ID, func(approval.Frozen, time.Time, func() bool) (approval.View, error) {
			return approval.View{}, tc.err
		}))
		if len(lines) != 1 || !strings.HasSuffix(lines[0], tc.want) {
			t.Fatalf("expected one %q line for %v, got %v", tc.want, tc.err, lines)
		}
		j.RetryWindowDispatch(merge.ID, now())
	}
	d.logPreflight = nil
	must(t, d.windowDispatch(merge.ID))
	post, err := j.AddSlack(approval.Request{Type: approval.Post, Agent: "fixture", Reason: "secret text", Params: approval.Object{"workspace": "T1", "channel": "C1", "thread_ts": nil, "text": "secret draft"}}, peer, now(),
		approval.SlackPlacement{Account: "slack:user:U1", Visibility: approval.SlackPublic, Conversation: "#fixture", WorkspaceLabel: "fixture"})
	must(t, err)
	must(t, d.windowDispatch(post.ID))
	for _, p := range []approval.Proposal{merge, post} {
		v, _, err := j.Get(p.ID, now())
		must(t, err)
		if v.Status != "executed" || v.WindowSequence != w.Sequence {
			t.Fatalf("wrong outcome %s", v.Status)
		}
	}
	later, err := j.Add(merge.Request, peer, now())
	must(t, err)
	must(t, d.windowDispatch(later.ID))
	if copies != 2 || writes != 2 || len(d.custody) != 0 {
		t.Fatalf("unexpected effects: %d copies %d writes", copies, writes)
	}
}
