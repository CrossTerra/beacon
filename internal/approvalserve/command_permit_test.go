package approvalserve

import (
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
