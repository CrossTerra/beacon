package actionexec

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/keychain"
)

func TestCommandPermitHandlerPermitsWithoutACredential(t *testing.T) {
	at := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	j, err := approval.OpenJournal(filepath.Join(t.TempDir(), "journal"), at, "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = j.Close() })
	h, err := NewCommandPermitHandler(func() time.Time { return at })
	if err != nil {
		t.Fatal(err)
	}
	params := approval.Object{"program": "gh", "subcommand": []any{"pr", "merge"}, "arguments": []any{"12"}, "options": []any{},
		"as_written": "gh pr merge 12", "cwd": "/work/repo"}
	p, err := j.Add(approval.Request{Type: approval.CommandPermit, Agent: "opencode-build", Reason: "held", Params: params}, approval.PeerLabel{}, at)
	if err != nil {
		t.Fatal(err)
	}
	resolved, err := h.Resolve(context.Background(), p)
	if err != nil || resolved.Origin != "" || resolved.Destination["program"] != "gh" || resolved.DestinationLabel != "Runs gh in /work/repo" {
		t.Fatalf("Resolve = %+v, %v", resolved, err)
	}
	f, err := resolved.Freeze(p, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.Unlock(&f, make([]byte, 32)); !errors.Is(err, approval.ErrStale) {
		t.Fatal("a permit accepted a vault key")
	}
	other := f
	other.Account = "darwin:user:someone-else"
	if _, err := h.Unlock(&other, nil); !errors.Is(err, approval.ErrStale) {
		t.Fatal("a permit bound to another account unlocked")
	}
	token, err := h.Unlock(&f, nil)
	if err != nil || !token.Empty() {
		t.Fatalf("Unlock = %v", err)
	}
	if err := j.ApproveAll([]approval.Frozen{f}, []byte{1}, nil, at); err != nil {
		t.Fatal(err)
	}
	v, err := j.StartAsserted(p.ID, at)
	if err != nil {
		t.Fatal(err)
	}
	if err := h.Run(context.Background(), j, v, keychain.Secret{}); err != nil {
		t.Fatal(err)
	}
	v, _, err = j.Get(p.ID, at)
	if err != nil || v.Status != "executed" || v.Outcome == nil || v.Outcome.Text != "Allowed once." {
		t.Fatalf("after Run: %s %+v %v", v.Status, v.Outcome, err)
	}
	if _, err := h.Resolve(context.Background(), approval.Proposal{Request: approval.Request{Type: approval.Run}}); err == nil {
		t.Fatal("resolved another type")
	}
}
