package approvalserve

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/CrossTerra/beacon/internal/actionexec"
	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/keychain"
)

// With no loop engine, an asserted loop approval is recorded and nothing is started.
func TestDispatcherRecordsALoopApprovalAndStartsNothing(t *testing.T) {
	dir, err := os.MkdirTemp("", "bdl-")
	must(t, err)
	t.Cleanup(func() { os.RemoveAll(dir) })
	at := time.Unix(1_800_000_000, 0).UTC()
	j, err := approval.OpenJournal(dir, at, "")
	must(t, err)
	t.Cleanup(func() { j.Close() })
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
		Directories: &approval.ReviewLoopDirectories{Checkout: "vol:1/inode:2", Reviewer: "vol:1/inode:3"}}.FreezeLoop(p, "", "")
	must(t, err)
	ran := false
	h := stubHandler{run: func(context.Context, *approval.Journal, approval.View, keychain.Secret) error { ran = true; return nil }}
	d := newDispatcher(t.Context(), j, func() time.Time { return at }, map[approval.Action]actionexec.Handler{approval.ReviewLoop: h})
	must(t, d.submit([]approval.Frozen{f}, []byte("cred"), nil, make([]byte, 32), nil))
	must(t, d.wait())
	v, _, err := j.Get(p.ID, at)
	must(t, err)
	if v.Status != "approved" || ran || d.inFlight.Held() {
		t.Fatalf("status %s, ran %v", v.Status, ran)
	}
}
