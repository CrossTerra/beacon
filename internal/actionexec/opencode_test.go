package actionexec

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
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

func TestOpenCodeRunSettingsDiscovery(t *testing.T) {
	cwd, err := os.Getwd()
	checkWorktreeFixture(t, err)
	cwd, err = filepath.EvalSymlinks(cwd)
	checkWorktreeFixture(t, err)
	home, err := os.MkdirTemp(cwd, ".opencode-fixture-")
	checkWorktreeFixture(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(home) })
	t.Setenv("HOME", home)
	pathDir := filepath.Join(home, "tools")
	standard := filepath.Join(home, ".opencode", "bin")
	t.Setenv("PATH", pathDir)
	state := t.TempDir()
	checkWorktreeFixture(t, os.WriteFile(filepath.Join(state, runSettingsName), []byte(`{"models":["fixture/model"],"checkouts":[{"name":"test","path":"/checkout"}]}`), 0o600))
	for _, dir := range []string{pathDir, standard} {
		checkWorktreeFixture(t, os.MkdirAll(dir, 0o700))
		checkWorktreeFixture(t, os.WriteFile(filepath.Join(dir, "opencode"), []byte("#!/bin/sh\nexit 99\n"), 0o700))
	}
	assertPath := func(want string) {
		t.Helper()
		s, err := LoadRunSettings(state)
		if err != nil || s == nil || s.Opencode != want {
			t.Fatalf("OpenCode settings = %+v, %v; want %s", s, err, want)
		}
	}
	assertPath(filepath.Join(pathDir, "opencode"))
	checkWorktreeFixture(t, os.Chmod(pathDir, 0o770))
	assertPath(filepath.Join(standard, "opencode"))
	_, err = findOpenCode([]string{pathDir})
	if !errors.Is(err, ErrOpenCodeUnsafe) || !strings.Contains(err.Error(), `"`+pathDir+`" is group- or world-writable`) {
		t.Fatalf("unsafe PATH entry: %v", err)
	}
	_, err = findOpenCode([]string{"bin", "", filepath.Join(home, "missing")})
	if !errors.Is(err, ErrOpenCodeMissing) {
		t.Fatalf("no executable: %v", err)
	}
}
