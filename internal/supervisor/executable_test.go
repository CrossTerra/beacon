package supervisor

import (
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func TestOpenCodePathComponentPermissions(t *testing.T) {
	const user = 501
	// Use synthetic stat results so the cases don't depend on the host's
	// groups, directory inheritance, umask, or privileges to chown.
	for _, tc := range []struct {
		name, goos string
		stat       unix.Stat_t
		want       bool
	}{
		{"macOS Homebrew directory", "darwin", unix.Stat_t{Uid: user, Gid: 80, Mode: unix.S_IFDIR | 0o775}, true},
		{"macOS staff directory", "darwin", unix.Stat_t{Uid: user, Gid: 20, Mode: unix.S_IFDIR | 0o775}, false},
		{"macOS world-writable directory", "darwin", unix.Stat_t{Uid: user, Gid: 80, Mode: unix.S_IFDIR | 0o777}, false},
		{"macOS other owner's directory", "darwin", unix.Stat_t{Uid: user + 1, Gid: 80, Mode: unix.S_IFDIR | 0o775}, false},
		{"macOS root-owned admin-writable directory", "darwin", unix.Stat_t{Uid: 0, Gid: 80, Mode: unix.S_IFDIR | 0o775}, false},
		{"Linux group 80 directory", "linux", unix.Stat_t{Uid: user, Gid: 80, Mode: unix.S_IFDIR | 0o775}, false},
		{"macOS admin-writable executable", "darwin", unix.Stat_t{Uid: user, Gid: 80, Mode: unix.S_IFREG | 0o775}, false},
		{"macOS owner-writable executable", "darwin", unix.Stat_t{Uid: user, Gid: 80, Mode: unix.S_IFREG | 0o755}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := trustedComponentPermissions(tc.goos, user, tc.stat); got != tc.want {
				t.Fatalf("allowed = %t, want %t", got, tc.want)
			}
		})
	}
}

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
