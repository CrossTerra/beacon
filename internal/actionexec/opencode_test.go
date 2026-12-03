package actionexec

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/CrossTerra/beacon/internal/approval"
)

func TestOpenCodeRunSettingsAndPathRecheck(t *testing.T) {
	cwd, err := os.Getwd()
	checkWorktreeFixture(t, err)
	cwd, err = filepath.EvalSymlinks(cwd)
	checkWorktreeFixture(t, err)
	root, err := os.MkdirTemp(cwd, ".opencode-fixture-")
	checkWorktreeFixture(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(root) })
	bin := filepath.Join(root, "bin")
	checkWorktreeFixture(t, os.Mkdir(bin, 0o700))
	path := filepath.Join(bin, "opencode")
	alias := filepath.Join(root, "opencode-alias")
	checkWorktreeFixture(t, os.WriteFile(path, []byte("#!/bin/sh\nexit 99\n"), 0o700))
	checkWorktreeFixture(t, os.Symlink("bin/opencode", alias))
	state := t.TempDir()
	checkWorktreeFixture(t, os.WriteFile(filepath.Join(state, runSettingsName), []byte(fmt.Sprintf(`{"opencode":%q,"models":["fixture/model"],"checkouts":[{"name":"test","path":"/checkout"}]}`, alias)), 0o600))
	s, err := LoadRunSettings(state)
	checkWorktreeFixture(t, err)
	if s.Opencode != path {
		t.Fatalf("kept alias as executable: %q", s.Opencode)
	}
	h := RunHandler{settings: *s}
	checkWorktreeFixture(t, h.checkOpenCode())
	checkWorktreeFixture(t, os.Remove(alias))
	checkWorktreeFixture(t, os.Symlink("/usr/bin/false", alias))
	checkWorktreeFixture(t, h.checkOpenCode()) // The configured alias is no longer used.
	checkWorktreeFixture(t, os.Chmod(root, 0o770))
	if _, err := LoadRunSettings(state); !errors.Is(err, ErrOpenCodeUnsafe) {
		t.Fatalf("settings load with writable ancestor: %v", err)
	}
	var refused approval.Refusal
	if err := h.checkOpenCode(); !errors.As(err, &refused) || refused.Code != "opencode_unsafe" {
		t.Fatalf("launch with writable ancestor: %v", err)
	}
	checkWorktreeFixture(t, os.Chmod(root, 0o700))
	checkWorktreeFixture(t, os.Rename(path, path+".original"))
	checkWorktreeFixture(t, os.Symlink(path+".original", path))
	if err := CheckOpenCode(path); !errors.Is(err, ErrOpenCodeUnsafe) {
		t.Fatalf("a new symlink on the resolved path was accepted: %v", err)
	}
	if _, err := ProbeOpenCode(t.Context(), path); !errors.Is(err, ErrOpenCodeUnsafe) {
		t.Fatalf("version check did not refuse the swapped link: %v", err)
	}
}

func TestOpenCodeRunSettingsInvalidRecord(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	state := t.TempDir()
	checkWorktreeFixture(t, os.WriteFile(filepath.Join(state, runSettingsName), []byte(`{"models":["fixture/model"],"checkouts":[{"name":"test","path":"/checkout"}]}`), 0o600))
	path := openCodeReceipt(home)
	checkWorktreeFixture(t, os.MkdirAll(filepath.Dir(path), 0o700))
	for _, tc := range []struct{ name, content string }{
		{"malformed", "relative/path\n"},
		{"multiline", "/one\n/two\n"},
		{"empty", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			checkWorktreeFixture(t, os.WriteFile(path, []byte(tc.content), 0o600))
			if s, err := LoadRunSettings(state); s == nil || s.Opencode != "" || !errors.Is(err, ErrOpenCodeRecordInvalid) || errors.Is(err, ErrOpenCodeUnsafe) {
				t.Fatalf("settings=%+v; error=%v", s, err)
			}
		})
	}
}
