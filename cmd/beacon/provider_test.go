package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/CrossTerra/beacon/internal/actionexec"
	"github.com/CrossTerra/beacon/internal/approval"
)

func TestProviderSetupGuideCommands(t *testing.T) {
	dir := t.TempDir()
	must(t, os.Chmod(dir, 0o700))
	a, out, stderr := previewCLI()
	a.pairTerminal = func() bool { return false }
	run := func(want int, args ...string) string {
		t.Helper()
		out.Reset()
		stderr.Reset()
		if c := a.main(t.Context(), append(slices.Clone(args), "--state-dir", dir)); c != want {
			t.Fatalf("%v: exit %d (want %d): %s %s", args, c, want, out, stderr)
		}
		return out.String()
	}
	if show := run(0, "provider", "show"); !strings.Contains(show, "Provider settings: absent") {
		t.Fatal(show)
	}
	run(0, "provider", "add", "github", "--origin", "https://api.github.com", "--user-id", "123456", "--yes")
	path := actionexec.ProviderConfigPath(dir)
	_, err := approval.CheckPrivate(path, 0o600)
	must(t, err)
	added := run(0, "provider", "add", "workflow", "--repo", "orchard/catalog", "--workflow", "refresh-preview.yml", "--non-production", "--no-window", "--branch", "main", "--input", "region=one_of:eu,us", "--input", "rebuild=boolean", "--warn", "rebuild=true", "--follow", "60m", "--yes")
	if !strings.Contains(added, "github-actions (github.actions): not_saved") {
		t.Fatal(added)
	}
	if show := run(0, "provider", "show"); !strings.Contains(show, "staged only: orchard/catalog refresh-preview.yml") || !strings.Contains(show, "github-read (github.read): not_saved") || !strings.Contains(show, "github-actions (github.actions): not_saved") {
		t.Fatal(show)
	}
	must(t, os.WriteFile(filepath.Join(dir, "write-github.sealed"), []byte("fixture without a receipt"), 0o600))
	if show := run(0, "provider", "show"); !strings.Contains(show, "github-write (github.write): stored, not confirmed") {
		t.Fatal(show)
	}
	var show struct{ Slots []actionexec.ProviderSlot }
	must(t, json.Unmarshal([]byte(run(0, "provider", "show", "--json")), &show))
	if !slices.Contains(show.Slots, actionexec.ProviderSlot{Name: "github-write", Kind: "github.write", Status: "unconfirmed"}) {
		t.Fatalf("provider show --json did not return the status token: %v", show.Slots)
	}
	run(0, "provider", "check")
	before, err := os.ReadFile(path)
	must(t, err)
	a.pairTerminal = func() bool { return true }
	a.stdin = strings.NewReader("n\n")
	if declined := run(0, "provider", "remove", "workflow", "--repo", "orchard/catalog", "--workflow", "refresh-preview.yml"); !strings.Contains(declined, "Proposed change: remove the staged workflow entry.") || strings.Contains(declined, "Saved ") {
		t.Fatalf("declined edit was not clearly labeled: %q", declined)
	}
	a.pairTerminal = func() bool { return false }
	after, err := os.ReadFile(path)
	must(t, err)
	if string(before) != string(after) {
		t.Fatal("declined edit changed the file")
	}
	if invalid := run(1, "provider", "add", "workflow", "--repo", "orchard/catalog", "--workflow", "other.yml", "--production", "--input", "revision=one_of:$bad", "--yes"); !strings.Contains(invalid, "unsafe_value") || strings.Contains(invalid, "staged workflow entry") || strings.Contains(invalid, "Saved ") {
		t.Fatalf("invalid edit did not report just validation problems: %q", invalid)
	}
	after, err = os.ReadFile(path)
	must(t, err)
	if string(before) != string(after) {
		t.Fatal("invalid edit changed the file")
	}
	run(0, "provider", "remove", "workflow", "--repo", "ORCHARD/catalog", "--workflow", "refresh-preview.yml", "--yes")
	if added := run(0, "provider", "add", "github", "--origin", "https://code.example.test/api/v3", "--user-id", "123456", "--yes"); !strings.Contains(added, "GitHub merges and pull request creation will be disabled when Beacon restarts") {
		t.Fatal(added)
	}
	run(0, "provider", "remove", "github", "--yes")
	if show := run(0, "provider", "show"); !strings.Contains(show, "github: disabled") {
		t.Fatal(show)
	}
}

func TestProviderRepairsOnlyTheSelectedWorkflow(t *testing.T) {
	for _, mode := range []string{"replace", "remove", "remove all"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			must(t, os.Chmod(dir, 0o700))
			path := actionexec.ProviderConfigPath(dir)
			const entries = `[{"repo":"orchard/catalog","workflow":"broken.yml","production":"not a bool"},{"repo":"orchard/reports","workflow":"weekly.yml","read_slot":"reports-read","write_slot":"reports-actions"}]`
			section := entries
			if mode == "remove all" {
				section = `{"not":"an array"}`
			}
			body := []byte(`{"github":{"origin":"https://api.github.com","user_id":1,"workflow_dispatch":` + section + `},"window_starts_per_hour":12}`)
			must(t, os.WriteFile(path, body, 0o600))
			a, out, stderr := previewCLI()
			a.pairTerminal = func() bool { return false }
			run := func(args ...string) int {
				out.Reset()
				stderr.Reset()
				return a.main(t.Context(), append(slices.Clone(args), "--state-dir", dir))
			}
			if mode != "remove all" {
				if got := run("provider", "remove", "workflow", "--repo", "orchard/reports", "--workflow", "weekly.yml", "--yes"); got == 0 {
					t.Fatal("saved a workflow section that was still broken")
				}
				if report := out.String(); !strings.Contains(report, `"/github/workflow_dispatch/0/production": wrong_type`) || strings.Contains(report, "staged workflow entry") || strings.Contains(report, "Saved ") {
					t.Fatalf("failed repair did not report just validation problems: %q", report)
				}
				after, err := os.ReadFile(path)
				must(t, err)
				if string(after) != string(body) {
					t.Fatal("failed repair changed the file")
				}
			}
			args := []string{"provider", "remove", "workflow", "--repo", "ORCHARD/catalog", "--workflow", "broken.yml", "--yes"}
			if mode == "replace" {
				args[1] = "add"
				args = append(args, "--production")
			} else if mode == "remove all" {
				args = []string{"provider", "remove", "workflow", "--all", "--yes"}
			}
			if got := run(args...); got != 0 {
				t.Fatalf("repair failed: exit %d: %s %s", got, out, stderr)
			}
			if preview, saved := strings.Index(out.String(), "Proposed change:"), strings.Index(out.String(), "Saved action-providers.json."); preview < 0 || saved <= preview {
				t.Fatalf("successful repair did not report preview then save: %q", out.String())
			}
			cfg := actionexec.ReadProviderConfig(path)
			if cfg.Status != "ok" || cfg.Settings().WindowStartsPerHour == nil || *cfg.Settings().WindowStartsPerHour != 12 {
				t.Fatalf("repair didn't preserve shared settings: %+v", cfg)
			}
			kept := cfg.Settings().GitHub.WorkflowDispatch
			switch mode {
			case "replace":
				if len(kept) != 2 || kept[0].Workflow != "broken.yml" || kept[0].Production == nil || !*kept[0].Production || kept[1].Workflow != "weekly.yml" {
					t.Fatalf("replacement changed an unrelated entry: %+v", kept)
				}
			case "remove":
				if len(kept) != 1 || kept[0].Workflow != "weekly.yml" || kept[0].WriteSlot != "reports-actions" {
					t.Fatalf("removal changed an unrelated entry: %+v", kept)
				}
			case "remove all":
				if len(kept) != 0 {
					t.Fatalf("did not clear malformed section: %+v", kept)
				}
			}
			if mode != "remove all" && (!strings.Contains(out.String(), "reports-read (github.read): not_saved") || !strings.Contains(out.String(), "reports-actions (github.actions): not_saved")) {
				t.Fatal(out.String())
			}
		})
	}
}
