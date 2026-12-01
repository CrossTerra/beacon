package approvalserve

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/CrossTerra/beacon/internal/actionexec"
	"github.com/CrossTerra/beacon/internal/actsocket"
	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/keychain"
	"github.com/CrossTerra/beacon/internal/passkey"
)

type windowMerge struct{ stubHandler }

func (windowMerge) UnlockForWindow(_ *approval.Frozen, key []byte) (keychain.Secret, error) {
	clear(key)
	return keychain.FromString("fixture write token")
}

func TestWindowDoesNotChangeLiveSocketDispatch(t *testing.T) {
	for _, end := range []string{"lock", "token save", "vault edit", "pairing edit", "passkey reset", "sleep"} {
		t.Run(end, func(t *testing.T) {
			// Use a short fixture path for Unix sockets on macOS.
			dir, err := os.MkdirTemp("", "bwin-")
			must(t, err)
			t.Cleanup(func() { os.RemoveAll(dir) })
			_, prf := registerFixturePasskey(t, dir)
			at := proposedAt
			j, err := approval.OpenJournal(dir, at, "")
			must(t, err)
			defer j.Close()
			o, err := approval.ParseOrigin(approval.LocalOrigin, "")
			must(t, err)
			sock, err := actsocket.Listen(dir, j, actsocket.Options{Origin: o, Enabled: []approval.Action{approval.Merge},
				Now: func() time.Time { return proposedAt }})
			must(t, err)
			ctx, cancel := context.WithCancel(t.Context())
			done := make(chan error, 1)
			go func() { done <- sock.Serve(ctx) }()
			defer func() { cancel(); must(t, <-done) }()
			call := func(o approval.Object) approval.Object {
				t.Helper()
				b, err := actsocket.Call(ctx, dir, o, 0)
				must(t, err)
				r, err := approval.ParseObject(b)
				must(t, err)
				return r
			}
			propose := func() string {
				t.Helper()
				r := call(approval.Object{"op": "propose", "type": "github.merge", "reason": "fixture", "agent": approval.Object{"name": "fixture"},
					"params": approval.Object{"repo": "acme/app", "number": int64(1), "base": "main", "method": "squash", "head": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}})
				id, _ := r["id"].(string)
				if r["status"] != "pending" || id == "" {
					t.Fatalf("expected pending proposal, got %v", r)
				}
				return id
			}
			id, earlier := propose(), propose()
			v, _, err := j.Get(id, at)
			must(t, err)
			f, err := approval.Freeze(v.Proposal, approval.Binding{Origin: "https://api.github.com", Account: "github:user:1",
				Destination: approval.Object{"repository_id": int64(1), "pr": int64(1), "base": "main"}}, "")
			must(t, err)
			writes := 0 // observed only after dispatcher.wait has joined the worker
			h := windowMerge{stubHandler{run: func(_ context.Context, j *approval.Journal, v approval.View, token keychain.Secret) error {
				want, _ := keychain.FromString("fixture write token")
				defer want.Clear()
				if !token.Same(want) || !j.ClaimDispatch(v.ID) {
					t.Error("initial approved action did not receive its exact write token and one-shot claim")
				}
				writes++
				return j.SetResult(v.ID, approval.Result{ConfirmedBy: "reply", Native: "github:merge:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}, at)
			}}}
			d := newDispatcher(ctx, j, func() time.Time { return at }, map[approval.Action]actionexec.Handler{approval.Merge: h})
			d.windowState = func() (approval.WindowGuard, error) { return d.watchWindowFiles(dir) }
			creds, err := passkey.List(dir)
			must(t, err)
			dataKey, err := passkey.OpenVault(dir, creds[0].ID, bytes.Clone(prf), o.URL())
			must(t, err)
			grant := approval.NewWindowGrant(approval.Merge, at)
			must(t, d.submitWindow(f, creds[0].ID, dataKey, nil, grant))
			must(t, d.wait())
			if writes != 1 || !bytes.Equal(dataKey, make([]byte, 32)) {
				t.Fatal("opening did not dispatch exactly once or retained the data key")
			}
			later := propose()
			for _, id := range []string{earlier, later} {
				if got := call(approval.Object{"op": "get", "id": id}); got["status"] != "pending" {
					t.Fatalf("window changed pending decision: %v", got)
				}
				if _, err := j.StartAsserted(id, at); err == nil {
					t.Fatal("action started without its own assertion")
				}
			}
			for _, op := range []string{"approve", "approve-window", "open-window", "extend-window"} {
				if got := call(approval.Object{"op": op}); got["field"] != "/op" {
					t.Fatalf("socket accepted %s: %v", op, got)
				}
			}
			listed := call(approval.Object{"op": "windows"})["windows"].([]any)
			if len(listed) != 1 || listed[0].(approval.Object)["not_after"] != grant.NotAfter {
				t.Fatalf("status did not report the original expiry: %v", listed)
			}
			switch end {
			case "lock":
				if got := call(approval.Object{"op": "lock"}); got["locked"] != true {
					t.Fatalf("lock failed: %v", got)
				}
			case "token save":
				must(t, d.saveTokens(func() error {
					return os.WriteFile(filepath.Join(dir, "write-github.sealed"), []byte("test ciphertext"), 0o600)
				}))
			case "vault edit":
				must(t, os.WriteFile(filepath.Join(dir, "write-github.sealed"), []byte("changed test ciphertext"), 0o600))
			case "pairing edit":
				must(t, os.WriteFile(filepath.Join(dir, "settings.json"), []byte(`{"fixture":"changed"}`), 0o600))
			case "passkey reset":
				must(t, passkey.Reset(dir, at, j.RecordLocal))
			case "sleep":
				at = at.Add(approval.WindowLifetime + time.Second)
			}
			must(t, j.Expire(at))
			windows, err := j.Windows(at)
			must(t, err)
			if len(windows) != 0 || writes != 1 {
				t.Fatal("window survived its end or changed dispatch")
			}
		})
	}
}
