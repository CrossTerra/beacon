package main

import (
	"strings"
	"testing"

	"github.com/CrossTerra/beacon/internal/actsocket"
	"github.com/CrossTerra/beacon/internal/commandgate"
)

func TestActCommandCheckUsesTheServiceRules(t *testing.T) {
	var store *commandgate.Store
	dir, _, _ := mcpActFixture(t, actsocket.Options{CheckCommand: func(c commandgate.Command) (string, error) {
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
