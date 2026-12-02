package main

import (
	"context"
	"encoding/json"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/CrossTerra/beacon/internal/actionexec"
	"github.com/CrossTerra/beacon/internal/actsocket"
	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/config"
	"github.com/CrossTerra/beacon/internal/keychain"
	"github.com/CrossTerra/beacon/internal/localstate"
	"github.com/CrossTerra/beacon/internal/seal"
)

func mcpRulesRequest(t *testing.T, tool string, args approval.Object) string {
	t.Helper()
	b, err := json.Marshal(approval.Object{"jsonrpc": "2.0", "id": tool, "method": "tools/call", "params": approval.Object{"name": tool, "arguments": args}})
	must(t, err)
	return string(b)
}

func readMCPRules(t *testing.T, c mcpTestClient, tool string, args approval.Object) approval.Object {
	t.Helper()
	c.send(t, mcpRulesRequest(t, tool, args))
	raw := c.receive(t)
	assertNoPrivateEntries(t, raw)
	o, err := approval.ParseObject([]byte(raw))
	must(t, err)
	result, _ := o["result"].(approval.Object)
	answer, ok := result["structuredContent"].(approval.Object)
	if !ok || o["id"] != tool || result["isError"] != (answer["error"] != nil) {
		t.Fatalf("invalid rules result: %v", o)
	}
	return answer
}

func assertNoPrivateEntries(t *testing.T, output string) {
	t.Helper()
	for _, entry := range []string{"fixture-private-word", "FixtureExactWord", "fixture-private-sender.test", "FixturePrivateLabel", "FixtureAddedLabel"} {
		if strings.Contains(output, entry) {
			t.Fatal("response exposed a private-list entry")
		}
	}
}

func TestMCPRulesBatchAndNotificationNeverReachSignal(t *testing.T) {
	// A failing transport verifies that even the Signal identity gate is bypassed.
	c := startMCPTestWithTransport(t, t.Context(), t.TempDir(), func([]string) http.RoundTripper {
		t.Error("local rules request unexpectedly configured a Signal transport")
		return nil
	})
	local := mcpRulesRequest(t, mcpRulesPropose, approval.Object{"rules_yaml": "synthetic-policy", "private": approval.Object{"words": []string{"synthetic-private"}}})
	mixedCase := strings.Replace(local, `"name":"beacon_rules_propose"`, `"name":" \tBeacon_rules_propose "`, 1)
	c.send(t, `[{"jsonrpc":"2.0","id":1,"method":"tools/list"},`+mixedCase+`]`)
	mcpEqual(t, c.receive(t), `{"jsonrpc":"2.0","id":null,"error":{"code":-32600,"message":"Beacon rules tools require a single MCP request","data":{"reason":"invalid_request"}}}`)
	c.send(t, strings.Replace(local, `"id":"beacon_rules_propose",`, "", 1))
	c.finish(t)
	if c.err.Len() != 0 {
		t.Fatal("rules batch or notification caused a Signal verification diagnostic")
	}
}

func TestMCPRulesShowProposeAndStatus(t *testing.T) {
	dir, p, cfg := pairedRulesFixture(t)
	cfg.Sources = []config.Source{{Kind: "gmail", Account: "fixture@example.test"}}
	cfg.Seal.Owner = seal.OwnerList{Words: []seal.Word{{Text: "fixture-private-word"}, {Text: "FixtureExactWord", Exact: true}},
		Senders: []string{"fixture-private-sender.test"}, Labels: []string{"FixturePrivateLabel"}}
	const current = "# synthetic fixture\nrules:\n  - {name: mail, match: {source: gmail}, tier: hold, fields: [subject], seal: owner}\n"
	writeRulesFixture(t, dir, p, cfg, current)
	settings, err := actionexec.LoadSettings(dir)
	must(t, err)
	origin, err := localstate.Load(dir)
	must(t, err)
	now := func() time.Time { return signalSetupTime }
	h := settings.Signal.RulesHandler(dir, now, nil)
	policy := h.(actionexec.RulesPolicy)
	j, err := approval.OpenJournal(dir, now(), "")
	must(t, err)
	t.Cleanup(func() { must(t, j.Close()) })
	socket, err := actsocket.Listen(dir, j, actsocket.Options{Origin: origin, Now: now, Enabled: []approval.Action{approval.Rules, approval.Run},
		ShowRules: policy.Show, PrepareRules: policy.PrepareProposal})
	must(t, err)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- socket.Serve(ctx) }()
	t.Cleanup(func() { cancel(); must(t, <-done) })

	c := startMCPTestWithTransport(t, ctx, dir, func([]string) http.RoundTripper {
		t.Error("local rules request unexpectedly configured a Signal transport")
		return nil
	})
	show := func() approval.Object { return readMCPRules(t, c, " \tBeacon_rules_show ", approval.Object{}) }
	journalBase, err := actionexec.RulesBase([]byte(current), cfg.Seal.Owner)
	must(t, err)
	before := show()
	base, _ := before["base"].(string)
	summary, _ := before["summary"].(string)
	counts := approval.Object{"words": int64(2), "senders": int64(1), "labels": int64(1)}
	if before["rules_yaml"] != current || len(base) != 64 || base == journalBase || before["pin_status"] != "matches" || before["email_text_on"] != false ||
		before["private"] != nil || !reflect.DeepEqual(before["private_counts"], counts) || !reflect.DeepEqual(before["pending"], []any{}) ||
		!strings.Contains(summary, `"mail": hold for review; sealed for you only; fields: subject`) || !strings.Contains(summary, "not sent to Signal") {
		t.Fatalf("bad show result: %v", before)
	}
	socketShow, err := actsocket.Call(ctx, dir, approval.Object{"op": "rules-show"}, 0)
	must(t, err)
	assertNoPrivateEntries(t, string(socketShow))
	if strings.Contains(string(socketShow), journalBase) {
		t.Fatal("socket exposed the unkeyed journal base")
	}
	propose := func(body string) approval.Object {
		return readMCPRules(t, c, mcpRulesPropose, approval.Object{"base": base, "rules_yaml": body, "reason": "Synthetic review"})
	}
	const bad = "rules:\n  - {name: mail, match: {source: gmail}, tier: send, fields: [body]}\n"
	refused := propose(bad)
	if refused["error"] != "rules_invalid" || !strings.Contains(refused["message"].(string), "a personal body leaves only sealed") {
		t.Fatalf("body without seal was not refused: %v", refused)
	}
	sealedBody := strings.Replace(bad, "[body]", "[body], seal: owner", 1)
	if got := propose(sealedBody); got["error"] != "gmail_headers_only" || got["needs_google_consent"] != true {
		t.Fatalf("headers-only scope not enforced: %v", got)
	}
	if pending, err := j.Pending(now()); len(pending) != 0 || err != nil {
		t.Fatal("refused edit created a proposal")
	}
	const next = "rules:\n  - {name: mail, match: {source: gmail}, tier: send, fields: [subject], seal: owner}\n"
	created := propose(next)
	id, _ := created["proposal_id"].(string)
	link := origin.URL() + "/p/" + id
	if !approval.ValidID(id, "apr") || created["review_url"] != link || created["needs_google_consent"] != false || len(created["widens"].([]any)) == 0 {
		t.Fatalf("bad proposal receipt: %v", created)
	}
	v, _, err := j.Get(id, now())
	must(t, err)
	private, err := approval.RulesPrivateJSON(cfg.Seal.Owner)
	must(t, err)
	if v.Type != approval.Rules || v.Params["rules"] != next || v.Params["base"] != journalBase || v.Params["private"] != string(private) || j.DeliveryStatus().Waiting != 0 {
		t.Fatal("proposal was not an exact local beacon.rules action")
	}
	still := show()
	if still["rules_yaml"] != current || !reflect.DeepEqual(still["pending"], []any{approval.Object{"proposal_id": id, "review_url": link}}) {
		t.Fatalf("proposal updated files or did not appear in show: %v", still)
	}
	status := func(otherID string) approval.Object {
		return readMCPRules(t, c, mcpRulesStatus, approval.Object{"proposal_id": otherID})
	}
	if got := status(id)["status"]; got != "pending" {
		t.Fatalf("unapproved proposal: %v", got)
	}
	// Exercise the action with a synthetic credential, not a passkey or live service.
	resolved, err := h.Resolve(ctx, v.Proposal)
	must(t, err)
	frozen, err := resolved.Freeze(v.Proposal, "")
	must(t, err)
	must(t, j.ApproveAll([]approval.Frozen{frozen}, []byte("fixture"), nil, now()))
	started, err := j.StartAsserted(id, now())
	must(t, err)
	if got := status(id)["status"]; got != "pending" {
		t.Fatalf("started proposal was reported as final: %v", got)
	}
	must(t, h.Run(ctx, j, started, keychain.Secret{}))
	if got := status(id); got["status"] != "applied" || got["application"] != "Rules saved. Applies at next start." {
		t.Fatalf("confirmed proposal did not report the recorded application state: %v", got)
	}
	if got := propose(current); got["error"] != "base_changed" {
		t.Fatalf("stale proposal base was accepted: %v", got)
	}
	unrelated, err := j.Add(approval.Request{Type: approval.Run, Reason: "synthetic", Agent: "test", Params: approval.Object{
		"checkout": "test", "prompt": "test", "model": "fixture/model",
	}}, approval.PeerLabel{}, now())
	must(t, err)
	if got := status(unrelated.ID); got["error"] != "not_found" {
		t.Fatalf("non-rules status returned: %v", got)
	}
	after := show()
	if got := readMCPRules(t, c, mcpRulesPropose, approval.Object{
		"base": after["base"], "private": approval.Object{}, "reason": "Synthetic private-list replacement",
	}); got["error"] != "invalid" {
		t.Fatal("MCP accepted a full-list replacement")
	}
	edited := readMCPRules(t, c, mcpRulesPropose, approval.Object{
		"base": after["base"], "reason": "Synthetic private-list edits",
		"private_add":    approval.Object{"labels": []string{"FixtureAddedLabel"}},
		"private_remove": approval.Object{"words": []any{approval.Object{"exact": "FixtureExactWord"}}},
	})
	editedID, _ := edited["proposal_id"].(string)
	privateOnly, _, err := j.Get(editedID, now())
	must(t, err)
	if privateOnly.Params["rules"] != next || privateOnly.Params["private"] != `{"labels":["FixturePrivateLabel","FixtureAddedLabel"],"senders":["fixture-private-sender.test"],"words":["fixture-private-word"]}` || len(edited["widens"].([]any)) == 0 {
		t.Fatal("private-list edits did not preserve untouched policy or flag removal")
	}
	editReview, err := h.Resolve(ctx, privateOnly.Proposal)
	must(t, err)
	if got := editReview.RulesReview.PrivateChanges; !reflect.DeepEqual(got, []string{`Remove word: exact "FixtureExactWord"`, `Add label: "FixtureAddedLabel"`}) {
		t.Fatal("owner review did not identify exactly what changed")
	}
	socketEdit, err := actsocket.Call(ctx, dir, approval.Object{"op": "rules-propose", "base": after["base"], "reason": "Synthetic absent removal",
		"private_remove": approval.Object{"labels": []any{"FixtureAddedLabel"}}}, 0)
	must(t, err)
	assertNoPrivateEntries(t, string(socketEdit))
	socketReply, err := approval.ParseObject(socketEdit)
	must(t, err)
	if socketReply["status"] != "pending" || socketReply["params_hash"] != nil || !reflect.DeepEqual(socketReply["widens"], edited["widens"]) {
		t.Fatal("socket released materialized parameters or whether the entry existed")
	}
	editFrozen, err := editReview.Freeze(privateOnly.Proposal, "")
	must(t, err)
	must(t, j.ApproveAll([]approval.Frozen{editFrozen}, []byte("fixture"), nil, now()))
	editedStart, err := j.StartAsserted(editedID, now())
	must(t, err)
	must(t, h.Run(ctx, j, editedStart, keychain.Secret{}))
	saved, savedRules, err := localstate.LoadPairedCollector(dir, p)
	must(t, err)
	savedPrivate, err := approval.RulesPrivateJSON(saved.Seal.Owner)
	must(t, err)
	if string(savedRules) != next || string(savedPrivate) != privateOnly.Params["private"] || status(editedID)["status"] != "applied" {
		t.Fatal("approved edits did not reach exactly the saved local policy")
	}
	must(t, approval.WritePrivate(cfg.RulesPath(), []byte("# unverified\n")))
	if got := show(); got["pin_status"] != "mismatch" || got["rules_yaml"] != nil || got["private_counts"] != nil || got["base"] != nil {
		t.Fatalf("pin mismatch released unverified policy: %v", got)
	}
	must(t, approval.WritePrivate(cfg.RulesPath(), []byte(current)))
	writeSealFixture(t, dir, p, *cfg)
	if got := show(); got["pin_status"] != "unpinned" || got["rules_yaml"] != current || got["base"] != base {
		t.Fatalf("older policy was not identified as unpinned: %v", got)
	}
	// Simulate an existing terminal opt-in in the authenticated collector config.
	cfg.Sources[0].EmailText = true
	writeRulesFixture(t, dir, p, cfg, current)
	if got := show(); got["email_text_on"] != true || got["pin_status"] != "matches" {
		t.Fatalf("saved email-text opt-in was not shown: %v", got)
	}
	withoutPrivate := readMCPRules(t, c, mcpRulesPropose, approval.Object{
		"base": base, "rules_yaml": sealedBody, "reason": "Synthetic private-list removal",
		"private_remove": approval.Object{"words": []any{"fixture-private-word", approval.Object{"exact": "FixtureExactWord"}},
			"labels": []string{"FixturePrivateLabel"}, "senders": []string{"fixture-private-sender.test"}},
	})
	if withoutPrivate["error"] != "private_list_invalid" || withoutPrivate["proposal_id"] != nil {
		t.Fatalf("sealed Gmail body without a private list was not refused: %v", withoutPrivate)
	}
	if got := propose(sealedBody); got["error"] != nil || got["needs_google_consent"] != false || got["proposal_id"] == nil {
		t.Fatalf("sealed Gmail body after opt-in was not queued: %v", got)
	}
	c.finish(t)
	if c.err.Len() != 0 {
		t.Fatalf("unexpected local rules diagnostics: %s", c.err)
	}
}

func TestMCPRulesShowRefusesLegacyListReply(t *testing.T) {
	got := projectRulesShow("", approval.Object{
		"pin_status": "matches", "base": strings.Repeat("a", 64), "rules_yaml": "rules: []\n",
		"private": approval.Object{"words": []any{"fixture-private-word"}}, "pending": []any{},
	})
	b, err := json.Marshal(got)
	must(t, err)
	assertNoPrivateEntries(t, string(b))
	if got["error"] != "unavailable" || got["base"] != nil {
		t.Fatal("legacy policy response was not refused")
	}
}

func TestMCPRulesStatusMapping(t *testing.T) {
	for from, want := range map[string]string{"pending": "pending", "approved": "pending", "started": "pending", "outcome_unknown": "pending",
		"executed": "applied", "declined": "declined", "withdrawn": "declined", "failed": "failed", "expired": "expired", "unexpected": ""} {
		if got := mcpRulesStatusValue(from); got != want {
			t.Errorf("status %s = %q, want %q", from, got, want)
		}
	}
}
