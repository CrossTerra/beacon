package supervisor

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"golang.org/x/sys/unix"
)

var (
	ErrUnsafeExecutable = errors.New("unsafe executable path: use a regular executable and directories owned by you or root; only user-owned macOS admin-group directories may be group-writable, and nothing may be world-writable")
	ErrExecutableLink   = fmt.Errorf("%w: resolved path contains a symbolic link", ErrUnsafeExecutable)
)

// ResolveTrustedExecutable follows links only in trusted directories and returns
// the actual executable path. Keep that path, not the alias, for later execution.
func ResolveTrustedExecutable(path string) (string, error) {
	return trustedPath(path, true, false)
}

// CheckTrustedExecutable rechecks a resolved path. A new symlink anywhere in the
// path is a failure even if it leads back into a trusted directory.
func CheckTrustedExecutable(path string) error {
	_, err := trustedPath(path, false, false)
	return err
}

// CheckTrustedDirectory uses the same policy for every directory from / down.
func CheckTrustedDirectory(path string) error {
	_, err := trustedPath(path, false, true)
	return err
}

func trustedPath(path string, resolve, directory bool) (string, error) {
	const root = "/"
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || strings.ContainsAny(path, ":\x00\r\n") {
		return "", ErrUnsafeExecutable
	}
	uid := uint32(os.Geteuid())
	var st unix.Stat_t
	if unix.Lstat(root, &st) != nil || st.Uid != 0 || st.Mode&0o022 != 0 {
		return "", ErrUnsafeExecutable
	}
	current := root
	links := 0
	parts := strings.Split(path[1:], "/")
	for len(parts) != 0 {
		part := parts[0]
		parts = parts[1:]
		switch part {
		case "", ".":
			continue
		case "..":
			current = filepath.Dir(current)
			continue
		}
		next := filepath.Join(current, part)
		if err := unix.Lstat(next, &st); err != nil {
			if errors.Is(err, unix.ENOENT) {
				return "", os.ErrNotExist
			}
			return "", ErrUnsafeExecutable
		}
		if !trustedOwner(uid, st.Uid) {
			return "", fmt.Errorf("%q is not owned by you or root: %w", next, ErrUnsafeExecutable)
		}
		kind := st.Mode & unix.S_IFMT
		if kind == unix.S_IFLNK {
			if !resolve {
				return "", ErrExecutableLink
			}
			if links == 40 {
				return "", ErrUnsafeExecutable
			}
			links++
			target, err := os.Readlink(next)
			if err != nil || strings.ContainsAny(target, ":\r\n") {
				return "", ErrUnsafeExecutable
			}
			if filepath.IsAbs(target) {
				current = root
			}
			parts = append(strings.Split(target, "/"), parts...)
			continue
		}
		if !trustedComponentPermissions(runtime.GOOS, uid, st) {
			if st.Mode&0o002 != 0 {
				return "", fmt.Errorf("%q is world-writable: %w", next, ErrUnsafeExecutable)
			}
			return "", fmt.Errorf("%q is writable by group %d: %w", next, st.Gid, ErrUnsafeExecutable)
		}
		if len(parts) == 0 && !directory {
			if kind != unix.S_IFREG || st.Mode&(unix.S_ISUID|unix.S_ISGID) != 0 {
				return "", ErrUnsafeExecutable
			}
			if unix.Access(next, unix.X_OK) != nil {
				return "", os.ErrNotExist
			}
			return next, nil
		}
		if kind != unix.S_IFDIR {
			return "", ErrUnsafeExecutable
		}
		current = next
	}
	if directory {
		return current, nil
	}
	return "", ErrUnsafeExecutable
}

func trustedComponentPermissions(goos string, uid uint32, st unix.Stat_t) bool {
	if st.Mode&unix.S_IFMT == unix.S_IFDIR {
		return safeRunPathPermissions(goos, uid, st.Uid, st.Gid, uint32(st.Mode))
	}
	return trustedOwner(uid, st.Uid) && st.Mode&0o022 == 0
}

func trustedOwner(uid, owner uint32) bool { return owner == 0 || owner == uid }
