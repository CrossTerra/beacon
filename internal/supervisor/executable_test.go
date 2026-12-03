package supervisor

import (
	"os"
	"path/filepath"
	"testing"
)

func TestOpenCodeRejectsForeignOwner(t *testing.T) {
	// Owner IDs are supplied by lstat in the actual check. Exercise the rule
	// without chown or root privileges on shared development and CI machines.
	if trustedOwner(501, 502) || !trustedOwner(501, 501) || !trustedOwner(501, 0) {
		t.Fatal("incorrect executable ownership policy")
	}
}

func TestOpenCodeGatedLaunchRechecksResolvedPath(t *testing.T) {
	cwd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	cwd, err = filepath.EvalSymlinks(cwd)
	if err != nil {
		t.Fatal(err)
	}
	dir, err := os.MkdirTemp(cwd, ".opencode-fixture-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	path := filepath.Join(dir, "opencode")
	if err := os.WriteFile(path, []byte("#!/bin/sh\nexit 99\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := CheckTrustedExecutable(path); err != nil {
		t.Fatal(err)
	}
	assertGatedLaunchRefused(t, Command{Path: path, CheckExecutable: true}, func() error {
		if err := os.Remove(path); err != nil {
			return err
		}
		return os.Symlink("/usr/bin/true", path)
	}, ErrUnsafeExecutable)
}
