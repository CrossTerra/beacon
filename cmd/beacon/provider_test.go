package main

import (
	"os"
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
	run(0, "provider", "add", "workflow", "--repo", "orchard/catalog", "--workflow", "refresh-preview.yml", "--non-production", "--no-window", "--branch", "main", "--input", "region=one_of:eu,us", "--input", "rebuild=boolean", "--warn", "rebuild=true", "--follow", "60m", "--yes")
	if show := run(0, "provider", "show"); !strings.Contains(show, "staged only: orchard/catalog refresh-preview.yml") || !strings.Contains(show, "github-read (github.read): not_saved") {
		t.Fatal(show)
	}
	run(0, "provider", "check")
	before, err := os.ReadFile(path)
	must(t, err)
	run(1, "provider", "add", "workflow", "--repo", "orchard/catalog", "--workflow", "other.yml", "--production", "--input", "revision=one_of:$bad", "--yes")
	after, err := os.ReadFile(path)
	must(t, err)
	if string(before) != string(after) {
		t.Fatal("invalid edit changed the file")
	}
	run(0, "provider", "remove", "workflow", "--repo", "ORCHARD/catalog", "--workflow", "refresh-preview.yml", "--yes")
	run(0, "provider", "remove", "github", "--yes")
	if show := run(0, "provider", "show"); !strings.Contains(show, "github: disabled") {
		t.Fatal(show)
	}
}
