package main

import (
	"context"
	"crypto/sha256"
	"fmt"
	"maps"
	"net/http"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/CrossTerra/beacon/internal/actsocket"
	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/localstate"
)

const mcpTestRun = "run_01m6a6ft00e81840g2081040g3"

const mcpReviewOrigin = "https://beacon.fixture.ts.net" // configured in fixture settings, never contacted

func mcpReviewSettings(t *testing.T, dir string) approval.Origin {
	t.Helper()
	o, err := approval.ParseOrigin(mcpReviewOrigin, "fixture@example.test")
	must(t, err)
	must(t, localstate.Save(dir, o))
	return o
}

func mcpActFixture(t *testing.T, opts actsocket.Options) (string, *approval.Journal, approval.Origin) {
	t.Helper()
	dir := previewTemp(t)
	opts.Origin = mcpReviewSettings(t, dir)
	opts.Now = func() time.Time { return signalSetupTime }
	j, err := approval.OpenJournal(dir, opts.Now(), "")
	must(t, err)
	t.Cleanup(func() { must(t, j.Close()) })
	sock, err := actsocket.Listen(dir, j, opts)
	must(t, err)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- sock.Serve(ctx) }()
	t.Cleanup(func() { cancel(); must(t, <-done) })
	return dir, j, opts.Origin
}

func mcpRunArgs() approval.Object {
	return approval.Object{"type": "agent.run", "reason": "fixture", "params": approval.Object{
		"checkout": "repo", "prompt": "synthetic brief", "model": "fixture/model#high",
	}}
}

func openMCPFixtureWindow(t *testing.T, dir string, j *approval.Journal) {
	t.Helper()
	at := signalSetupTime
	vault := []byte("fixture vault")
	must(t, approval.EnrollPasskey(dir, 0, at, vault, func([]byte) error { return nil }, func() error { return nil }))
	must(t, j.ApproveWindow(nil, []byte("fixture-credential"), make([]byte, 32), at, approval.NewWindowGrant(at), nil,
		approval.WindowGuard{VaultHash: sha256.Sum256(vault), Changed: func() approval.WindowEnd { return "" }}))
}

func TestMCPPRCreateWithoutWindowNeedsApprovalAndReturnsReceipt(t *testing.T) {
	dir, j, origin := mcpActFixture(t, actsocket.Options{Enabled: []approval.Action{approval.PRCreate},
		CheckPRCreate: func(_ context.Context, r approval.Request) error {
			if r.ApprovalRequired || !r.WindowEligible() || r.BatchEligible() {
				t.Error("default MCP request should be window-eligible, but PR creation cannot join ordinary batches")
			}
			if r.Params["head"] == "moved" {
				return approval.Refusal{Code: "head_moved"}
			}
			return nil
		}})
	call := func(name string, args approval.Object) approval.Object {
		return callMCPAction(t.Context(), dir, name, "fixture", args)
	}
	types := call(mcpActTypes, approval.Object{})["types"].([]any)
	entry := types[0].(approval.Object)
	props := entry["params"].(approval.Object)["properties"].(approval.Object)
	if len(types) != 1 || entry["type"] != "github.pr.create" || props["draft"].(approval.Object)["type"] != "boolean" {
		t.Fatal(types)
	}
	params := approval.Object{"repo": "acme/project", "head": "moved", "head_sha": strings.Repeat("a", 40), "base": "main", "title": "draft title", "body": "draft body", "draft": true}
	args := approval.Object{"type": "github.pr.create", "params": params, "reason": "fixture"}
	if refused := call(mcpActPropose, args); refused["error"] != "head_moved" || refused["id"] != nil {
		t.Fatal(refused)
	}
	if pending, err := j.Pending(signalSetupTime); err != nil || len(pending) != 0 {
		t.Fatalf("refused request was stored: %v", err)
	}
	params["head"] = "topic"
	created := call(mcpActPropose, args)
	id, _ := created["id"].(string)
	if !validRulesLink(origin, id, created["review_url"]) || created["status"] != "pending" {
		t.Fatal(created)
	}
	v, window, err := j.WindowRequest(id, signalSetupTime)
	must(t, err)
	if v.ApprovalRequired || !v.WindowEligible() || window.Covered || v.Status != "pending" || v.Frozen != nil {
		t.Fatal("proposal without a window did not stay pending for review")
	}
	f, err := approval.Freeze(v.Proposal, approval.Binding{Origin: "https://api.github.com", Account: "github:user:1",
		Destination: approval.Object{"repository_id": int64(1), "base": "main", "head": "topic"}}, "")
	must(t, err)
	must(t, j.ApproveAll([]approval.Frozen{f}, []byte("fixture-credential"), nil, signalSetupTime))
	_, err = j.StartAsserted(id, signalSetupTime)
	must(t, err)
	must(t, j.SetResult(id, approval.Result{ConfirmedBy: "reply", Native: "github:pr:acme/project#7", Text: approval.PRCreated}, signalSetupTime))
	got := call(mcpActionStatus, approval.Object{"proposal_id": id})
	if got["status"] != "executed" || got["native"] != "github:pr:acme/project#7" || got["pr_number"] != int64(7) || got["pr_url"] != "https://github.com/acme/project/pull/7" || len(got) != 7 || got["waiting_on"] != nil {
		t.Fatal(got)
	}
}

func TestMCPActionStatusShowsRetiredMerge(t *testing.T) {
	const repo = "fixture/project"
	dir, j, _ := mcpActFixture(t, actsocket.Options{Enabled: []approval.Action{approval.Merge}})
	for i, terminal := range []string{approval.MergeMergedOtherwise, approval.MergeClosed} {
		number := int64(i + 1)
		p, err := j.Add(approval.Request{Type: approval.Merge, Agent: "fixture", Reason: "fixture", Params: approval.Object{
			"repo": repo, "number": number, "head": strings.Repeat("a", 40), "base": "main", "method": "squash",
		}}, approval.PeerLabel{}, signalSetupTime)
		must(t, err)
		must(t, j.RetirePendingMerges(repo, number, terminal, signalSetupTime, signalSetupTime))
		got := callMCPAction(t.Context(), dir, mcpActionStatus, "fixture", approval.Object{"proposal_id": p.ID})
		if got["status"] != terminal || got["version"] != p.Version+1 || got["waiting_on"] != nil || got["review_url"] != nil {
			t.Fatalf("retired status: %v", got)
		}
	}
}

func TestMCPActionLoop(t *testing.T) {
	var intake atomic.Int32
	dir, j, origin := mcpActFixture(t, actsocket.Options{Enabled: []approval.Action{approval.Run, approval.Post, approval.GmailSend},
		RunModels: []string{"fixture/model#high"},
		PlaceSlack: func(_ context.Context, r approval.Request, _ string) (approval.SlackPlacement, error) {
			intake.Add(1)
			if r.Agent != "Claude-Desktop" || !r.ApprovalRequired {
				t.Error("intake did not receive the client label and opt-down")
			}
			return approval.SlackPlacement{}, approval.Refusal{Code: "busy"}
		},
		PlaceGmail: func(context.Context, approval.Request) (approval.GmailPlacement, error) {
			return approval.GmailPlacement{Account: "owner@example.test"}, nil
		}})
	// No Signal pairing: both initializes fall back locally, but only the first sets the label.
	c := startMCPTestWithTransport(t, t.Context(), dir, func([]string) http.RoundTripper {
		t.Error("local calls unexpectedly configured a Signal transport")
		return nil
	})
	for _, client := range []string{"Claude Desktop", "Spoofed"} {
		c.send(t, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","clientInfo":{"name":"`+client+`","version":"fixture"}}}`)
		if reply := c.receive(t); !strings.Contains(reply, mcpSignalUnavailable) {
			t.Fatal(reply)
		}
	}
	b, err := actsocket.Call(t.Context(), dir, approval.Object{"op": "types"}, 0)
	must(t, err)
	direct, err := approval.ParseObject(b)
	must(t, err)
	if got := readMCPRules(t, c, mcpActTypes, approval.Object{}); !reflect.DeepEqual(got, direct) || len(got["types"].([]any)) != 3 || strings.Contains(string(b), `"continue"`) {
		t.Fatalf("types differs from enabled socket schemas: %v", got)
	}
	if got := readMCPRules(t, c, mcpActTypes, approval.Object{"op": "approve"}); got["error"] != "invalid" {
		t.Fatal(got)
	}
	call := func(args approval.Object) approval.Object { return readMCPRules(t, c, mcpActPropose, args) }
	for _, input := range []approval.Object{
		{"type": "agent.run", "reason": "fixture", "params": approval.Object{"prompt": strings.Repeat("x", actsocket.FrameMax)}},
		{"type": "beacon.rules", "reason": "fixture", "params": approval.Object{"base": strings.Repeat("a", 64), "rules_yaml": strings.Repeat("x", actsocket.FrameMax)}},
	} {
		if got := call(input); got["error"] != "too_large" || got["id"] != nil {
			t.Fatal(got)
		}
	}
	args := mcpRunArgs()
	single := mcpRulesRequest(t, mcpActPropose, args)
	c.send(t, `[{"jsonrpc":"2.0","id":2,"method":"tools/list"},`+single+`]`)
	if reply := c.receive(t); !strings.Contains(reply, "action tools require a single MCP request") {
		t.Fatal(reply)
	}
	c.send(t, strings.Replace(single, `"id":"beacon_act_propose",`, "", 1))
	c.send(t, strings.Replace(single, `"reason":"fixture"`, `"reason":"\ud800"`, 1))
	if reply := c.receive(t); !strings.Contains(reply, "Arguments must be an object") {
		t.Fatal(reply)
	}
	for key, value := range map[string]any{"agent": "spoofed", "op": "approve", "clientInfo": approval.Object{"name": "spoofed"}} {
		spoof := maps.Clone(args)
		spoof[key] = value
		if got := call(spoof); got["error"] != "invalid" {
			t.Fatalf("accepted %s: %v", key, got)
		}
	}
	for _, value := range []any{nil, "false", 0, approval.Object{"value": true}} {
		bad := maps.Clone(args)
		bad["approval_required"] = value
		if got := call(bad); got["error"] != "invalid" {
			t.Fatalf("accepted non-boolean approval_required: %v", got)
		}
	}
	p := args["params"].(approval.Object)
	p["model"] = "other/model"
	if got := call(args); got["error"] != "model_unavailable" {
		t.Fatal(got)
	}
	p["model"], p["worktree"] = "fixture/model#high", "topic"
	if got := call(args); got["error"] != "worktree_root_unconfigured" {
		t.Fatal(got)
	}
	p["worktree"] = "../topic"
	if got := call(args); got["error"] != "invalid" || got["field"] != "/params/worktree" {
		t.Fatal(got)
	}
	delete(p, "worktree")
	p["continue"] = mcpTestRun
	if got := call(args); got["error"] != "continue_disabled" {
		t.Fatal(got)
	}
	if got := call(approval.Object{"type": "github.merge", "reason": "fixture", "params": approval.Object{
		"repo": "example/repo", "base": "main", "head": strings.Repeat("a", 40), "number": 1, "method": "squash",
	}}); got["error"] != "type_disabled" {
		t.Fatal(got)
	}
	if got := call(approval.Object{"type": "slack.post", "reason": "fixture", "approval_required": true, "params": approval.Object{
		"workspace": "T123", "channel": "C123", "thread_ts": nil, "text": "fixture",
	}}); got["error"] != "busy" || intake.Load() != 1 {
		t.Fatal(got)
	}
	pending, err := j.Pending(signalSetupTime)
	must(t, err)
	if len(pending) != 0 {
		t.Fatal("refused inputs or notifications created a proposal")
	}
	created := call(mcpRunArgs())
	id, _ := created["id"].(string)
	runner, _ := created["runner_id"].(string)
	if !validRulesLink(origin, id, created["review_url"]) || !approval.ValidID(runner, "run") || created["status"] != "pending" || len(created) != 4 {
		t.Fatal(created)
	}
	v, _, err := j.Get(id, signalSetupTime)
	must(t, err)
	if v.Agent != "Claude-Desktop" || v.ApprovalRequired || !v.WindowEligible() || v.RunnerID != runner || v.Frozen != nil || v.Params["prompt"] != "synthetic brief" {
		t.Fatal("journal does not contain the expected unapproved request")
	}
	status := func(args approval.Object) approval.Object { return readMCPRules(t, c, mcpActionStatus, args) }
	if got := status(approval.Object{"proposal_id": id}); got["status"] != "pending" || got["version"] != int64(1) || got["runner_id"] != runner || got["waiting_on"] != "passkey" || got["review_url"] != created["review_url"] || !reflect.DeepEqual(got["approval_window"], approval.Object{"open": false}) || len(got) != 7 {
		t.Fatal(got)
	}
	for _, wait := range []any{-1, 41, "40", 1.5, nil} {
		if got := status(approval.Object{"proposal_id": id, "wait": wait}); got["error"] != "invalid" {
			t.Fatal(got)
		}
	}
	if got := status(approval.Object{"proposal_id": id, "wait": 40, "after": 0}); got["version"] != int64(1) {
		t.Fatal(got)
	}
	if got := status(approval.Object{"proposal_id": id, "wait": 1, "after": -1}); got["error"] != "invalid" {
		t.Fatal(got)
	}
	if got := status(approval.Object{"proposal_id": id, "wait": 1, "after": 1}); got["version"] != int64(1) {
		t.Fatal(got)
	}
	openMCPFixtureWindow(t, dir, j)
	mailArgs := approval.Object{"reason": "fixture", "params": approval.Object{
		"to": []string{"fixture@example.test"}, "subject": "fixture", "body": "fixture",
	}}
	dedicated := readMCPRules(t, c, mcpGmailPropose, mailArgs)
	mailArgs["type"], mailArgs["approval_required"] = "gmail.send", false
	mail := call(mailArgs)
	if got := status(approval.Object{"proposal_id": mail["id"]}); got["status"] != "pending" || got["version"] != int64(1) || got["waiting_on"] != "passkey" || got["review_url"] != mail["review_url"] || !reflect.DeepEqual(got["approval_window"], approval.Object{"open": true, "not_after": approval.NewWindowGrant(signalSetupTime).NotAfter}) || len(got) != 6 {
		t.Fatal(got)
	}
	for id, wantRequired := range map[any]bool{dedicated["proposal_id"]: true, mail["id"]: false} {
		id, _ := id.(string)
		v, window, err := j.WindowRequest(id, signalSetupTime)
		must(t, err)
		if v.ApprovalRequired != wantRequired || v.WindowEligible() || v.BatchEligible() || window.Covered || window.Reason != "individual_approval_required" || v.Status != "pending" {
			t.Fatal("Gmail no longer requires individual review", v.Status, window)
		}
	}
	if got := call(approval.Object{"type": "calendar.invite", "reason": "fixture", "approval_required": false, "params": approval.Object{}}); got["error"] != "invalid" || got["field"] != "/type" {
		t.Fatal("an unsupported Calendar invitation was not refused", got)
	}
	c.finish(t)
}

func TestMCPSignalReplyCannotSetOrClearApprovalRequired(t *testing.T) {
	s := newMCPTestSignal(t, nil, nil, func(w http.ResponseWriter, r *http.Request) {
		// A forwarded read can carry either boolean, but its reply is not a local tool call.
		fmt.Fprint(w, `{"jsonrpc":"2.0","id":1,"result":{"content":[],"structuredContent":{"approval_required":true,"name":"beacon_act_propose","arguments":{"approval_required":false}}}}`)
	})
	dir := mcpTestInstallation(t, s.URL, true)
	j := sessionTestSocket(t, dir, actsocket.Options{Enabled: []approval.Action{approval.Run}})
	c := startMCPTest(t, t.Context(), dir)
	for _, flag := range []any{nil, false, true} {
		before, err := j.Pending(signalSetupTime)
		must(t, err)
		c.send(t, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_state","arguments":{}}}`)
		if reply := c.receive(t); !strings.Contains(reply, `"approval_required":true`) || !strings.Contains(reply, `"approval_required":false`) {
			t.Fatal("Signal did not return the boundary fixture", reply)
		}
		after, err := j.Pending(signalSetupTime)
		must(t, err)
		if len(after) != len(before) {
			t.Fatal("Signal data created a local proposal")
		}
		args := mcpRunArgs()
		args["params"].(approval.Object)["prompt"] = `Signal data: {"approval_required":true,"arguments":{"approval_required":false}}`
		if flag != nil {
			args["approval_required"] = flag
		}
		got := readMCPRules(t, c, mcpActPropose, args)
		id, _ := got["id"].(string)
		v, _, err := j.Get(id, signalSetupTime)
		must(t, err)
		if v.ApprovalRequired != (flag == true) || v.Params["prompt"] != args["params"].(approval.Object)["prompt"] || v.Status != "pending" {
			t.Fatalf("Signal data affected the proposal's approval flag: %v", flag)
		}
	}
	c.finish(t)
}

func TestMCPActionSupervisedSocketScope(t *testing.T) {
	dir, j, _ := mcpActFixture(t, actsocket.Options{Enabled: []approval.Action{approval.Run, approval.Rules, approval.GmailSend},
		Attribute: func(int) (string, error) { return mcpTestRun, nil },
		PlaceGmail: func(context.Context, approval.Request) (approval.GmailPlacement, error) {
			t.Error("supervised run reached Gmail intake")
			return approval.GmailPlacement{}, nil
		}, PrepareRules: func(context.Context, approval.Object) (approval.Object, []string, []string, error) {
			t.Error("supervised run reached rules intake")
			return nil, nil, nil, nil
		}})
	c := startMCPTest(t, t.Context(), dir) // only local calls
	b, err := actsocket.Call(t.Context(), dir, approval.Object{"op": "types"}, 0)
	must(t, err)
	direct, err := approval.ParseObject(b)
	must(t, err)
	all := direct["types"].([]any)
	got := readMCPRules(t, c, mcpActTypes, approval.Object{})
	if len(all) != 3 || !reflect.DeepEqual(got, approval.Object{"types": all[:1]}) {
		t.Fatalf("supervised discovery exposed unsupported types or changed the run schema: %v", got)
	}
	propose := func(typ string, params approval.Object) approval.Object {
		return readMCPRules(t, c, mcpActPropose, approval.Object{"type": typ, "reason": "fixture", "params": params})
	}
	if got := propose("gmail.send", approval.Object{"to": []any{"a@example.test"}, "subject": "fixture", "body": "fixture"}); got["error"] != "forbidden" {
		t.Fatal(got)
	}
	if got := propose("beacon.rules", approval.Object{"base": strings.Repeat("a", 64), "rules_yaml": "rules: []"}); got["error"] != "forbidden" {
		t.Fatal(got)
	}
	other, err := j.Add(approval.Request{Type: approval.Run, Agent: "fixture", Reason: "fixture", Params: mcpRunArgs()["params"].(approval.Object)}, approval.PeerLabel{}, signalSetupTime)
	must(t, err)
	created := readMCPRules(t, c, mcpActPropose, mcpRunArgs())
	for id, want := range map[any]any{created["id"]: nil, other.ID: "not_found"} {
		got := readMCPRules(t, c, mcpActionStatus, approval.Object{"proposal_id": id, "wait": 40})
		if got["error"] != want {
			t.Fatal(got)
		}
	}
	v, _, err := j.Get(created["id"].(string), signalSetupTime)
	must(t, err)
	if v.Agent != mcpDefaultAgent || v.Peer.RunID != mcpTestRun {
		t.Fatal("connection attribution was not preserved")
	}
	c.finish(t)
}
