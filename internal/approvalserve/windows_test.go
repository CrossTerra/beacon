package approvalserve

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/CrossTerra/beacon/internal/actionexec"
	"github.com/CrossTerra/beacon/internal/actsocket"
	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/keychain"
	"github.com/CrossTerra/beacon/internal/passkey"
	"github.com/CrossTerra/beacon/internal/supervisor"
)

type windowMerge struct{ stubHandler }

func (windowMerge) MatchesWindowBinding(*approval.Frozen) bool { return true }

// Keep fixture wall time in step with the journal's real monotonic clock.
func windowTestClock() func() time.Time {
	start := time.Now()
	return func() time.Time { return proposedAt.Add(time.Since(start)) }
}

func TestWindowDoesNotChangeLiveSocketDispatch(t *testing.T) {
	for _, end := range []string{"lock", "token save", "vault edit", "pairing edit", "passkey reset", "sleep", "restart"} {
		t.Run(end, func(t *testing.T) {
			// Use a short fixture path for Unix sockets on macOS.
			dir, err := os.MkdirTemp("", "bwin-")
			must(t, err)
			t.Cleanup(func() { os.RemoveAll(dir) })
			_, prf := registerFixturePasskey(t, dir)
			now := windowTestClock()
			j, err := approval.OpenJournal(dir, now(), "")
			must(t, err)
			defer j.Close()
			o, err := approval.ParseOrigin(approval.LocalOrigin, "")
			must(t, err)
			sock, err := actsocket.Listen(dir, j, actsocket.Options{Origin: o, Enabled: []approval.Action{approval.Merge},
				Now: now})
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
			v, _, err := j.Get(id, now())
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
				return j.SetResult(v.ID, approval.Result{ConfirmedBy: "reply", Native: "github:merge:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}, now())
			}}}
			d := newDispatcher(ctx, j, now, map[approval.Action]actionexec.Handler{approval.Merge: h})
			d.windowState = func() (approval.WindowGuard, error) { return d.watchWindowFiles(dir) }
			var locked, destroyed atomic.Int32
			d.lockToken = func(token keychain.Secret) (windowToken, error) {
				erase, err := lockWindowToken(token)
				if err != nil {
					return windowToken{}, err
				}
				locked.Add(1)
				return windowToken{erase.copy, func() { erase.clear(); destroyed.Add(1) }}, nil
			}
			creds, err := passkey.List(dir)
			must(t, err)
			dataKey, err := passkey.OpenVault(dir, creds[0].ID, bytes.Clone(prf), o.URL())
			must(t, err)
			grant := approval.NewWindowGrant(now())
			must(t, d.submitWindowNow(t, func([]byte) (map[approval.Action]keychain.Secret, error) {
				token, _ := keychain.FromString("fixture write token")
				slack, _ := keychain.FromString("xoxp-fixture")
				return map[approval.Action]keychain.Secret{approval.Merge: token, approval.Post: slack}, nil
			}, []approval.Frozen{f}, creds[0].ID, make([]byte, 32), dataKey, []io.Closer{nil}, grant))
			must(t, d.wait())
			if writes != 1 || locked.Load() != 2 || destroyed.Load() != 0 || !bytes.Equal(dataKey, make([]byte, 32)) {
				t.Fatal("opening did not dispatch exactly once or retained the data key")
			}
			later := propose()
			for _, id := range []string{earlier, later} {
				if got := call(approval.Object{"op": "get", "id": id}); got["status"] != "pending" {
					t.Fatalf("window changed pending decision: %v", got)
				}
				if _, err := j.StartAsserted(id, now()); err == nil {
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
			at := now()
			switch end {
			case "lock":
				if got := call(approval.Object{"op": "lock"}); got["locked"] != true {
					t.Fatalf("lock failed: %v", got)
				}
			case "token save":
				must(t, d.saveTokens(d.heldTurn(t), func() error {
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
			case "restart":
				must(t, j.Shutdown(at))
			}
			must(t, j.Expire(at))
			window, err := j.Window(at)
			must(t, err)
			if window != nil || writes != 1 || destroyed.Load() != 2 {
				t.Fatal("window survived its end or changed dispatch")
			}
		})
	}
}

func TestApproveAllDispatchesMixedSheetWithPinnedRuns(t *testing.T) {
	const variant = "test/two#high"
	opts, a, b := runOptions(t)
	opts.Now = windowTestClock()
	_, prf := registerFixturePasskey(t, opts.StateDir)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var sup *supervisor.Supervisor
	j, err := approval.OpenJournalBeforeReplay(opts.StateDir, opts.Now(), "", func(lock *approval.InstanceLock) (func() error, error) {
		var err error
		sup, err = supervisor.Open(ctx, opts.StateDir, lock, *opts.Supervision)
		if err != nil {
			return nil, err
		}
		return sup.Close, nil
	})
	must(t, err)
	defer j.Close()
	defer sup.Close()
	settings, err := actionexec.LoadRunSettings(opts.StateDir)
	must(t, err)
	runs, err := actionexec.NewRunHandler(ctx, *settings, opts.StateDir, j, sup, opts.Now)
	must(t, err)
	sock, err := actsocket.Listen(opts.StateDir, j, actsocket.Options{Origin: opts.Origin, Enabled: []approval.Action{approval.Run}, RunModels: settings.Models, Now: opts.Now, Attribute: sup.Attribute})
	must(t, err)
	done := make(chan error, 1)
	go func() { done <- sock.Serve(ctx) }()
	defer func() { cancel(); must(t, <-done); runs.BeginShutdown(); must(t, sup.Close()); must(t, runs.Join()) }()
	for _, path := range []string{a, b} {
		must(t, os.WriteFile(filepath.Join(path, "finish"), nil, 0o600))
	}
	mk := func(r approval.Request, b approval.Binding) approval.Frozen {
		t.Helper()
		p, err := j.Add(r, approval.PeerLabel{}, opts.Now())
		must(t, err)
		f, err := approval.Freeze(p, b, "")
		must(t, err)
		return f
	}
	merge := mk(approval.Request{Type: approval.Merge, Agent: "fixture", Reason: "fixture", Params: approval.Object{"repo": "acme/app", "number": int64(1), "base": "main", "head": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "method": "squash"}}, approval.Binding{Origin: "https://api.github.com", Account: "github:user:1", Destination: approval.Object{"repository_id": int64(1), "pr": int64(1), "base": "main"}})
	post := mk(approval.Request{Type: approval.Post, Agent: "fixture", Reason: "fixture", Params: approval.Object{"workspace": "T1", "channel": "C1", "thread_ts": nil, "text": "fixture"}}, approval.Binding{Origin: "https://slack.com", Account: "slack:user:U1", Destination: approval.Object{"workspace": "T1", "channel": "C1", "thread_ts": nil}})
	items := []approval.Frozen{merge, post}
	pins := []io.Closer{nil, nil}
	for _, tc := range []struct{ name, model string }{{"a", variant}, {"b", "test/one"}} {
		p := proposeRunModel(t, opts.StateDir, tc.name, "pinned fixture "+tc.name, tc.model)
		v, _, err := j.Get(p.ID, opts.Now())
		must(t, err)
		resolved, err := runs.Resolve(ctx, v.Proposal)
		must(t, err)
		defer resolved.Pin.Close()
		f, err := resolved.Freeze(v.Proposal, "")
		must(t, err)
		if tc.model == variant {
			low, err := resolved.Freeze(v.Proposal, "test/two#low")
			must(t, err)
			if f.Params["model"] != variant || f.OriginalModel != "" || f.ParamsHash != v.ParamsHash ||
				f.Hash == low.Hash || f.ParamsHash == low.ParamsHash {
				t.Fatal("approve-all freeze did not bind the unchanged variant")
			}
		}
		items = append(items, f)
		pins = append(pins, resolved.Pin)
	}
	handler := func(secret, native string) windowMerge {
		return windowMerge{stubHandler{run: func(_ context.Context, j *approval.Journal, v approval.View, token keychain.Secret) error {
			expected, _ := keychain.FromString(secret)
			defer expected.Clear()
			if !token.Same(expected) || !j.ClaimDispatch(v.ID) {
				t.Error("wrong token or dispatch claim")
			}
			return j.SetResult(v.ID, approval.Result{ConfirmedBy: "reply", Native: native}, opts.Now())
		}}}
	}
	d := newDispatcher(ctx, j, opts.Now, map[approval.Action]actionexec.Handler{approval.Merge: handler("fixture-merge", "github:merge:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"), approval.Post: handler("xoxp-fixture-post", "slack:message:C1:1800000000.000001"), approval.Run: runs})
	d.windowState = func() (approval.WindowGuard, error) { return d.watchWindowFiles(opts.StateDir) }
	creds, err := passkey.List(opts.StateDir)
	must(t, err)
	unseal := func([]byte) (map[approval.Action]keychain.Secret, error) {
		m, _ := keychain.FromString("fixture-merge")
		s, _ := keychain.FromString("xoxp-fixture-post")
		return map[approval.Action]keychain.Secret{approval.Merge: m, approval.Post: s}, nil
	}
	submit := func(pins []io.Closer) error {
		data, err := passkey.OpenVault(opts.StateDir, creds[0].ID, bytes.Clone(prf), opts.Origin.URL())
		must(t, err)
		return d.submitWindowNow(t, unseal, items, creds[0].ID, make([]byte, 32), data, pins, approval.NewWindowGrant(opts.Now()))
	}
	broken := append([]io.Closer(nil), pins...)
	broken[3] = nil
	if err := submit(broken); err == nil {
		t.Fatal("committed without second checkout pin")
	}
	if w, err := j.Window(opts.Now()); err != nil || w != nil {
		t.Fatalf("failed approval left a window: %v, %v", w, err)
	}
	for _, f := range items {
		v, _, err := j.Get(f.ID, opts.Now())
		must(t, err)
		if v.Status != "pending" {
			t.Fatal("partial approval")
		}
	}
	must(t, submit(pins))
	must(t, d.wait())
	variantRun := items[2]
	for _, f := range items {
		v, _, err := j.Get(f.ID, opts.Now())
		must(t, err)
		if v.Status != "executed" {
			t.Fatalf("%s: %s (%+v)", v.Type, v.Status, v.Outcome)
		}
		if f.ID == variantRun.ID && (v.Params["model"] != variant || v.Frozen.Params["model"] != variant ||
			v.Frozen.OriginalModel != "" || v.Frozen.Hash != f.Hash || v.Frozen.ParamsHash != f.ParamsHash) {
			t.Fatal("journal lost the unedited model variant or frozen hashes")
		}
	}
	for _, tc := range []struct{ path, model string }{{a, variant}, {b, "test/one"}} {
		inv := waitInvocation(t, tc.path)
		if inv.Cwd != tc.path || inv.NestedProposal == "" ||
			!slices.Equal(inv.Args, []string{"run", "--standalone", "--format", "json", "--auto", "--model", tc.model}) {
			t.Fatalf("wrong checkout or model: %+v", inv)
		}
		v, _, err := j.Get(inv.NestedProposal, opts.Now())
		must(t, err)
		if v.Status != "pending" {
			t.Fatal("later run dispatched")
		}
	}
	var listed, approved bool
	_, err = j.Drain(ctx, approval.SignalIdentity{Person: "act_01m6a6ft00e40r2081040g2081", Handle: "fixture"}, recordsFunc(func(_ context.Context, body []byte) approval.RecordAnswer {
		o, err := approval.ParseObject(body)
		must(t, err)
		m := o["metadata"].(approval.Object)
		if o["type"] == "app.window.opened" {
			listed = slices.ContainsFunc(m["approved"].([]any), func(a any) bool {
				item := a.(approval.Object)
				return item["proposal"] == variantRun.ID && item["approved_hash"] == variantRun.Hash
			})
		}
		if o["type"] == "app.action.approved" && m["proposal"] == variantRun.ID {
			sealed := o["sealed"].(approval.Object)["metadata"].(approval.Object)
			approved = m["approved_hash"] == variantRun.Hash && m["approved_params_hash"] == variantRun.ParamsHash &&
				len(m["edited"].([]any)) == 0 && sealed["original_model"] == nil && sealed["params"].(approval.Object)["model"] == variant
		}
		return approval.RecordAnswer{EventID: "evt_01m6a6ft00e81840g2081040g2"}
	}))
	must(t, err)
	if !listed || !approved {
		t.Fatal("window opening or approved record lost the variant or its hashes")
	}

	// An independent, verified later proposal uses the same real Run handler and checkout pin.
	cfg := *settings
	fresh := filepath.Join(filepath.Dir(a), "checkout c")
	must(t, os.MkdirAll(filepath.Join(fresh, ".git"), 0o700))
	must(t, os.WriteFile(filepath.Join(fresh, ".git", "HEAD"), []byte("ref: refs/heads/fixture\n"), 0o600))
	must(t, os.WriteFile(filepath.Join(fresh, "state"), []byte(opts.StateDir), 0o600))
	must(t, os.WriteFile(filepath.Join(fresh, "finish"), nil, 0o600))
	cfg.Checkouts = append(cfg.Checkouts, actionexec.Checkout{Name: "c", Path: fresh})
	auto, err := actionexec.NewRunHandler(ctx, cfg, opts.StateDir, j, sup, opts.Now)
	must(t, err)
	defer func() { auto.BeginShutdown(); must(t, sup.Close()); must(t, auto.Join()) }()
	d.handlers[approval.Run] = auto
	w, err := j.Window(opts.Now())
	must(t, err)
	if w == nil {
		end, _ := j.LastWindowEnd(opts.Now())
		t.Fatalf("expected the window to survive the opening batch, last end: %q", end.End)
	}
	peer := approval.PeerLabel{Window: &approval.WindowPeer{Sequence: w.Sequence, PID: 42, PIDVersion: 1, UniqueID: 42,
		AuditSession: 100001, ServiceSession: 100001, Coalitions: [2]uint64{3, 4}, ServiceCoalitions: [2]uint64{1, 2}, HoldsConnection: true}}
	proposal := func(model string) approval.Request {
		return approval.Request{Type: approval.Run, Agent: "fixture", Reason: "fixture", Params: approval.Object{
			"checkout": "c", "model": model, "prompt": "fresh window run",
		}}
	}
	unlisted, err := j.Add(proposal("test/two#medium"), peer, opts.Now())
	must(t, err)
	must(t, d.windowDispatch(unlisted.ID))
	pending, _, err := j.Get(unlisted.ID, opts.Now())
	must(t, err)
	if pending.Status != "pending" || pending.Frozen != nil {
		t.Fatal("a window authorized an unlisted variant")
	}
	p, err := j.Add(proposal(variant), peer, opts.Now())
	must(t, err)
	must(t, d.windowDispatch(p.ID))
	v, _, err := j.Get(p.ID, opts.Now())
	must(t, err)
	if v.Status != "executed" || v.WindowSequence != w.Sequence || v.Frozen.Params["model"] != variant ||
		v.Frozen.OriginalModel != "" || v.Frozen.ParamsHash != p.ParamsHash {
		t.Fatalf("wrong window-run outcome: %s (%+v)", v.Status, v.Outcome)
	}
	inv := waitInvocation(t, fresh)
	if inv.Cwd != fresh || !slices.Equal(inv.Args, []string{"run", "--standalone", "--format", "json", "--auto", "--model", variant}) {
		t.Fatalf("window run lost its pinned checkout or model variant: %+v", inv)
	}
}
