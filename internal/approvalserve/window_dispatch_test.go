package approvalserve

import (
	"context"
	"crypto/sha256"
	"strings"
	"testing"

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

func TestWindowDispatcherRetriesPendingAndEndPreservesStartedUse(t *testing.T) {
	testWindowDispatcher(t, func(context.Context) {})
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
	var notices []string
	d.notifyWindow = func(_ context.Context, msg string) { notices = append(notices, msg) }
	must(t, d.submitWindow(func([]byte) (map[approval.Action]keychain.Secret, error) {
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
	if copies != 2 || writes != 2 || len(d.custody) != 0 || len(notices) != 2 || notices[1] != "Approve-all: Slack post started for #fixture." || strings.Contains(strings.Join(notices, " "), "secret") {
		t.Fatalf("unexpected effects: %d copies %d writes %v", copies, writes, notices)
	}
}
