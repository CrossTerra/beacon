package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLegacySentSourceResolvesTheSelectedCollectorState(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	const cfg = `signal:
  url: https://signal.example.test
person:
  handle: "@fixture"
state: collector-state
rules: rules.yaml
mode: dry-run
sources: []
`
	if err := os.WriteFile(path, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	source, _ := legacyCollectorViews(path)
	if source.Dir != filepath.Join(dir, "collector-state") || source.SignalURL != "https://signal.example.test" {
		t.Fatalf("wrong collector source: %+v", source)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if source, _ := legacyCollectorViews(path); source.Dir != "" || source.SignalURL != "" {
		t.Fatal("unsafe config selected for review")
	}
}
