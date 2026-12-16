package main

import (
	"strings"
	"testing"

	"github.com/CrossTerra/beacon/internal/actsocket"
	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/commandgate"
)

func TestActCommandCheckUsesTheServiceRules(t *testing.T) {
	var store *commandgate.Store
	dir, _, _ := mcpActFixture(t, actsocket.Options{CheckCommand: func(c approval.Command) (string, error) {
		return store.Check(c)
	}})
	store = commandgate.NewStore(dir, nil)
	check := func(command string) actCLIResult {
		t.Helper()
		a, stdout, stderr := previewCLI()
		a.stdin = strings.NewReader(command)
		code := a.main(t.Context(), []string{"act", "--state-dir", dir, "command-check"})
		return actCLIResult{code: code, raw: strings.TrimSpace(stdout.String() + stderr.String())}.parse(t)
	}
	view := check(`{"program":"gh","subcommand":["pr","view"],"options":[{"name":"--json","value":"title"}],"arguments":["7"]}`)
	if view.code != 0 || view.out["rule"] != "seed-gh-pr-view" {
		t.Fatalf("view: exit %d %s", view.code, view.raw)
	}
	merge := check(`{"program":"gh","subcommand":["pr","merge"],"options":[],"arguments":["7"]}`)
	if merge.code != 0 || merge.out["rule"] != nil || len(merge.out) != 1 {
		t.Fatalf("merge: exit %d %s", merge.code, merge.raw)
	}
	bad := check(`{"program":"gh"}`)
	if bad.code != 1 || bad.out["error"] != "invalid" {
		t.Fatalf("bad: exit %d %s", bad.code, bad.raw)
	}
	a, _, _ := previewCLI()
	a.stdin = strings.NewReader("not json")
	if code := a.main(t.Context(), []string{"act", "--state-dir", dir, "command-check"}); code != 1 {
		t.Fatalf("not json: exit %d", code)
	}
}

func TestMCPRefusesCommandPermitsAndPassesTheDeclineNote(t *testing.T) {
	dir, j, origin := mcpActFixture(t, actsocket.Options{Enabled: []approval.Action{approval.CommandPermit}})
	params := approval.Object{"program": "gh", "subcommand": []any{"pr", "merge"}, "arguments": []any{"12"}, "options": []any{},
		"as_written": "gh pr merge 12", "cwd": "/work/repo"}
	refused := callMCPAction(t.Context(), dir, mcpActPropose, "fixture", approval.Object{"type": "command.permit", "params": params, "reason": "r"})
	if refused["error"] != "invalid" {
		t.Fatalf("MCP proposed a permit: %v", refused)
	}
	p, err := j.Add(approval.Request{Type: approval.CommandPermit, Agent: "opencode-build", Reason: "held", Params: params}, approval.PeerLabel{}, signalSetupTime)
	must(t, err)
	must(t, j.Decline(p.ID, "Merges go through Beacon.", signalSetupTime))
	got := runActCLI(t, dir, "get", p.ID)
	if got.code != 0 || got.out["status"] != "declined" || got.out["note"] != "Merges go through Beacon." {
		t.Fatalf("get: exit %d %s", got.code, got.raw)
	}
	entry := waitEntries(t, runActCLI(t, dir, "wait", p.ID, "--until", "ended", "--timeout", "5"))[0]
	if entry["note"] != "Merges go through Beacon." || entry["ended"] != true {
		t.Fatalf("wait entry %v", entry)
	}
	// A note on anything but a declined answer is dropped.
	if out := projectMCPActionStatus("apr_x", approval.Object{"id": "apr_x", "status": "pending", "version": int64(1), "note": "x"}, origin); out["note"] != nil {
		t.Fatalf("pending note passed: %v", out)
	}
}
