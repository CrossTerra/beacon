package approvalserve

import (
	"crypto/sha256"
	"errors"
	"testing"
	"time"

	"github.com/CrossTerra/beacon/internal/actionexec"
	"github.com/CrossTerra/beacon/internal/approval"
)

func TestDispatcherApprovesPermitsOnlyWithoutAVaultKey(t *testing.T) {
	at := time.Unix(1_800_000_000, 0)
	j, err := approval.OpenJournal(options(t).StateDir, at, "")
	must(t, err)
	defer j.Close()
	h, err := actionexec.NewCommandPermitHandler(func() time.Time { return at })
	must(t, err)
	d := newDispatcher(t.Context(), j, func() time.Time { return at }, map[approval.Action]actionexec.Handler{approval.CommandPermit: h})
	permit := func() approval.Frozen {
		t.Helper()
		p, err := j.Add(approval.Request{Type: approval.CommandPermit, Agent: "opencode-build", Reason: "held", Params: approval.Object{
			"program": "gh", "subcommand": []any{"pr", "merge"}, "arguments": []any{"1"}, "options": []any{}, "as_written": "gh pr merge 1", "cwd": "/w",
		}}, approval.PeerLabel{}, at)
		must(t, err)
		r, err := h.Resolve(t.Context(), p)
		must(t, err)
		f, err := r.Freeze(p, "")
		must(t, err)
		return f
	}
	first, second := permit(), permit()
	if err := d.submit([]approval.Frozen{first}, []byte("cred"), nil, make([]byte, 32), nil); err == nil {
		t.Fatal("a permit was approved with a vault key")
	}
	post, err := j.Add(approval.Request{Type: approval.Post, Agent: "a", Reason: "r", Params: approval.Object{"workspace": "T1", "channel": "C1", "thread_ts": nil, "text": "x"}}, approval.PeerLabel{}, at)
	must(t, err)
	postFrozen, err := approval.Freeze(post, approval.Binding{Origin: "https://slack.com", Account: "slack:user:U1", Destination: approval.Object{"workspace": "T1", "channel": "C1", "thread_ts": nil}}, "")
	must(t, err)
	if err := d.submit([]approval.Frozen{postFrozen}, []byte("cred"), nil, nil, nil); !errors.Is(err, approval.ErrTransition) {
		t.Fatalf("a Slack post was approved without a vault key: %v", err)
	}
	// A click needs an open window; a refused click leaves the dispatcher free.
	if err := d.allowByClick(first, []byte("cred"), 1); !errors.Is(err, approval.ErrTransition) {
		t.Fatalf("a click with no window: %v", err)
	}
	if d.inFlight.Held() {
		t.Fatal("a refused click kept the dispatcher")
	}
	must(t, d.submit([]approval.Frozen{first, second}, []byte("cred"), make([]byte, 32), nil, nil))
	must(t, d.wait())
	for _, f := range []approval.Frozen{first, second} {
		v, _, err := j.Get(f.ID, at)
		must(t, err)
		if v.Status != "executed" {
			t.Fatalf("%s is %s", f.ID, v.Status)
		}
	}
}

// While approve-all is open, the dispatcher allows each new permit, from any peer, with no click (DEC-123).
func TestDispatcherAllowsNewPermitsUnderApproveAll(t *testing.T) {
	at := time.Unix(1_800_000_000, 0)
	dir := options(t).StateDir
	j, err := approval.OpenJournal(dir, at, "")
	must(t, err)
	defer j.Close()
	h, err := actionexec.NewCommandPermitHandler(func() time.Time { return at })
	must(t, err)
	d := newDispatcher(t.Context(), j, func() time.Time { return at }, map[approval.Action]actionexec.Handler{approval.CommandPermit: h})
	permit := func(peer approval.PeerLabel) string {
		t.Helper()
		p, err := j.Add(approval.Request{Type: approval.CommandPermit, Agent: "opencode-build", Reason: "held", Params: approval.Object{
			"program": "gh", "subcommand": []any{"pr", "create"}, "arguments": []any{}, "options": []any{}, "as_written": "gh pr create", "cwd": "/w",
		}}, peer, at)
		must(t, err)
		return p.ID
	}
	status := func(id string) string {
		v, _, err := j.Get(id, at)
		must(t, err)
		return v.Status
	}
	older := permit(approval.PeerLabel{})
	must(t, d.drainWindowPermits())
	if status(older) != "pending" {
		t.Fatal("a permit was allowed with approve-all off")
	}
	const vault = "fixture vault"
	must(t, approval.EnrollPasskey(dir, 0, at, []byte(vault), func([]byte) error { return nil }, func() error { return nil }))
	at = at.Add(time.Second)
	must(t, j.ApproveWindow(nil, []byte("cred"), make([]byte, 32), at, approval.NewWindowGrant(at), nil,
		approval.WindowGuard{VaultHash: sha256.Sum256([]byte(vault)), Changed: func() approval.WindowEnd { return "" }, Bindings: map[approval.Action]bool{approval.Merge: true}}))
	at = at.Add(time.Second)
	fromRun := permit(approval.PeerLabel{RunID: "run_01m6a6ft00e81840g2081040g3"})
	mine := permit(approval.PeerLabel{})
	must(t, d.drainWindowPermits())
	if status(fromRun) != "executed" || status(mine) != "executed" {
		t.Fatalf("under approve-all: run's permit %s, own permit %s", status(fromRun), status(mine))
	}
	if status(older) != "pending" {
		t.Fatal("approve-all allowed a permit proposed before it opened")
	}
	if d.inFlight.Held() {
		t.Fatal("the dispatcher was left held")
	}
}
