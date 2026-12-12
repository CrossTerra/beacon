package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/CrossTerra/beacon/internal/actionexec"
	"github.com/CrossTerra/beacon/internal/actsocket"
	"github.com/CrossTerra/beacon/internal/approval"
)

func TestMCPHubSpotDraftDiscoveryAndStatus(t *testing.T) {
	place := approval.HubSpotPlacement{Account: "owner@example.test", Portal: 123, UIDomain: "app-eu1.hubspot.com", UpdatedAt: signalSetupTime.UTC().Format(time.RFC3339Nano)}
	options := actsocket.Options{Enabled: []approval.Action{approval.HubSpotDraft},
		PlaceHubSpot: func(_ context.Context, _ approval.Request) (approval.HubSpotPlacement, error) { return place, nil }}
	params := approval.Object{"template_id": int64(42), "name": "Synthetic name", "subject": "Synthetic subject", "replacements": []any{}}
	args := approval.Object{"type": string(approval.HubSpotDraft), "reason": "fixture", "params": params, "approval_required": false}
	dir, j, origin := mcpActFixture(t, options)
	call := func(name string, args approval.Object) approval.Object {
		return callMCPAction(t.Context(), dir, name, "fixture", args)
	}
	openMCPFixtureWindow(t, dir, j)
	types := call(mcpActTypes, approval.Object{})["types"].([]any)
	if len(types) != 1 {
		t.Fatal("configured type not discovered")
	}
	entry := types[0].(approval.Object)
	props := entry["params"].(approval.Object)["properties"].(approval.Object)
	if entry["type"] != string(approval.HubSpotDraft) || props["replacements"].(approval.Object)["type"] != "array" || props["preview_text"] != nil {
		t.Fatal("incorrect discovery schema")
	}
	for _, status := range []string{"executed", approval.HubSpotPartial} {
		proposed := call(mcpActPropose, args)
		id, _ := proposed["id"].(string)
		if !validRulesLink(origin, id, proposed["review_url"]) {
			t.Fatal("missing review link")
		}
		v, ws, err := j.WindowRequest(id, signalSetupTime)
		must(t, err)
		if !v.ApprovalRequired || ws.Covered || v.Frozen != nil {
			t.Fatal("standing window covered a HubSpot draft")
		}
		get := approval.Object{"proposal_id": id}
		if p := call(mcpActionStatus, get); p["waiting_on"] != "passkey" {
			t.Fatal(p)
		}
		f, err := approval.Freeze(v.Proposal, approval.Binding{Origin: approval.HubSpotOrigin, Account: place.Account, Destination: place.Destination(v.Params)}, "")
		must(t, err)
		must(t, j.ReserveHubSpotDraft(f, signalSetupTime, 10))
		must(t, j.ApproveAll([]approval.Frozen{f}, []byte{1}, nil, signalSetupTime))
		_, err = j.StartAsserted(id, signalSetupTime)
		must(t, err)
		must(t, j.ClaimHubSpotClone(id, signalSetupTime))
		result := approval.Result{Native: "hubspot:email:84", ConfirmedBy: "read_back", Text: approval.HubSpotDraftCreated}
		if status == "executed" {
			must(t, j.ClaimHubSpotPatch(id, approval.HubSpotPatch{ID: "84", ContentHash: strings.Repeat("a", 64)}, signalSetupTime))
		} else {
			result.Text, result.Error = approval.HubSpotDraftIncomplete, approval.HubSpotPartial
		}
		must(t, j.SetResult(id, result, signalSetupTime))
		out := call(mcpActionStatus, get)
		if out["status"] != status || out["draft_id"] != "84" || out["draft_url"] != "https://app-eu1.hubspot.com/email/123/edit/84/content" || out["params"] != nil {
			t.Fatal(out)
		}
	}
	options.Attribute = func(int) (string, error) { return mcpTestRun, nil }
	options.PlaceHubSpot = func(context.Context, approval.Request) (approval.HubSpotPlacement, error) {
		t.Error("supervised peer reached intake")
		return place, nil
	}
	supervised, _, _ := mcpActFixture(t, options)
	if n := len(callMCPAction(t.Context(), supervised, mcpActTypes, "fixture", approval.Object{})["types"].([]any)); n != 0 {
		t.Fatal("supervised peer discovered HubSpot drafts")
	}
	if out := callMCPAction(t.Context(), supervised, mcpActPropose, "fixture", args); out["error"] != "forbidden" {
		t.Fatal(out)
	}
	disabled, _, _ := mcpActFixture(t, actsocket.Options{})
	if out := callMCPAction(t.Context(), disabled, mcpActPropose, "fixture", args); out["error"] != "not_configured" {
		t.Fatal(out)
	}
}

func TestHubSpotDraftEgress(t *testing.T) {
	dir := previewTemp(t)
	must(t, os.WriteFile(filepath.Join(dir, "action-providers.json"), []byte(`{"hubspot":{"portal":123,"account":"owner@example.test"}}`), 0o600))
	a, out, stderr := previewCLI()
	if code := a.main(t.Context(), []string{"egress", "--state-dir", dir}); code != 0 {
		t.Fatalf("egress exited %d: %s", code, stderr)
	}
	if !strings.Contains(out.String(), "api.hubapi.com:443") {
		t.Fatalf("missing HubSpot host in egress: %s", out)
	}
	settings, err := actionexec.LoadSettings(dir)
	must(t, err)
	hosts := settings.Hosts()
	if len(hosts) != 1 {
		t.Fatal("unexpected hosts in inventory")
	}
	routes := strings.Join(hosts[0].Routes, "\n")
	for _, want := range []string{"GET /account-info/2026-09/details", "POST /marketing/emails/2026-09/clone", "PATCH /marketing/emails/2026-09/{emailId}"} {
		if !strings.Contains(routes, want) {
			t.Errorf("egress omitted %s", want)
		}
	}
	if strings.Contains(routes, "publish") || strings.Contains(routes, "single-send") {
		t.Fatal("send route in inventory")
	}
}
