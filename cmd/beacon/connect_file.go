package main

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

const connectFileLimit = 32 << 20

type connectFile struct {
	path string
	info os.FileInfo
	data []byte
}

// Don't follow a final symlink, block on a FIFO, or propagate an error from a
// parser or an external program. Only a known config path goes into diagnostics.
func readConnectFile(path string) (connectFile, error) {
	return readConnectFileAt(unix.AT_FDCWD, path, path)
}

func readConnectFileAt(dir int, name, path string) (connectFile, error) {
	f := connectFile{path: path}
	fd, err := unix.Openat(dir, name, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NONBLOCK|unix.O_NOFOLLOW, 0)
	if os.IsNotExist(err) {
		return f, nil
	}
	if err == unix.ELOOP {
		var info unix.Stat_t
		if unix.Fstatat(dir, name, &info, unix.AT_SYMLINK_NOFOLLOW) == nil && info.Mode&unix.S_IFMT == unix.S_IFLNK {
			return f, connectSymlinkError{f}
		}
	}
	if err != nil {
		return f, f.problem("could not read a regular config file; check its permissions and retry")
	}
	open := os.NewFile(uintptr(fd), path)
	defer open.Close()
	f.info, err = open.Stat()
	if err != nil || !f.info.Mode().IsRegular() || f.info.Size() > connectFileLimit {
		return f, f.problem("not a readable, supported regular config file; inspect it in the app")
	}
	f.data, err = io.ReadAll(io.LimitReader(open, connectFileLimit+1))
	if err != nil || len(f.data) > connectFileLimit {
		return f, f.problem("could not read the config safely; inspect it in the app")
	}
	return f, nil
}

type connectSymlinkError struct{ file connectFile }

func (e connectSymlinkError) Error() string {
	return e.file.problem("Beacon does not follow symlinked config files").Error()
}

func connectManualEntry(app, binary string, removing bool) string {
	if removing {
		return "review the linked file and remove the user-level signal entry by hand if it is Beacon's"
	}
	path, _ := json.Marshal(binary)
	switch app {
	case "codex":
		return "review the linked file and add this table by hand (do not add a duplicate):\n" + connectCodexEntry(binary)
	case "claude":
		return `review the linked file and merge this entry by hand into mcpServers (do not overwrite other entries):` + "\n" +
			`"signal": {"type":"stdio","command":` + string(path) + `,"args":["mcp"],"env":{}}`
	case connectClaudeDesktopTarget:
		return "review the linked file and merge this entry by hand into mcpServers (do not overwrite other entries):\n" + connectClaudeDesktopEntry(binary)
	default:
		return `review the linked file and merge this entry by hand into mcp.servers (do not overwrite other entries):` + "\n" +
			`"signal": {"type":"local","command":[` + string(path) + `,"mcp"]}`
	}
}

func (f connectFile) problem(message string) error {
	return fmt.Errorf("%q: %s", f.path, message)
}

func (f connectFile) unchanged(now connectFile) error {
	if f.path == now.path && (f.info == nil && now.info == nil ||
		f.info != nil && now.info != nil && os.SameFile(f.info, now.info) &&
			f.info.Mode() == now.info.Mode() && f.info.ModTime() == now.info.ModTime() && bytes.Equal(f.data, now.data)) {
		return nil
	}
	return f.problem("configuration changed while Beacon was checking it; quit the app and close any config editors, then retry")
}

// Only for validated direct edits. The directory lock serializes Beacon's
// writers (not the app), so cleanup cannot unlink another run's active stage.
// A stage is always 0600. Restore the original mode on the open descriptor
// only after rename: a killed run can leave either a private stage or a
// complete installed config whose permissions are temporarily more restrictive.
func (f connectFile) save(data []byte) error {
	mode, err := f.writableMode()
	if err != nil {
		return err
	}
	dir, base := filepath.Dir(f.path), filepath.Base(f.path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return f.problem("could not create the config directory; check its permissions and retry")
	}
	parent, err := os.Open(dir)
	if err != nil {
		return f.problem("could not open the config directory; check its permissions and retry")
	}
	defer parent.Close()
	dirfd := int(parent.Fd())
	parentInfo, err := parent.Stat()
	if err != nil || !parentInfo.IsDir() || unix.Flock(dirfd, unix.LOCK_EX|unix.LOCK_NB) != nil {
		return f.problem("could not lock the config directory; finish any other Beacon config edit and retry")
	}
	prefix := ".beacon-connect-" + base + "-"
	if err := cleanConnectStages(parent, prefix); err != nil {
		return f.problem("could not clean an interrupted Beacon config edit; check directory permissions and retry")
	}
	var nonce [16]byte
	rand.Read(nonce[:])
	stage := prefix + hex.EncodeToString(nonce[:])
	fd, err := unix.Openat(dirfd, stage, unix.O_CREAT|unix.O_EXCL|unix.O_WRONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0600)
	if err != nil {
		return f.problem("could not stage the config; check directory permissions and retry")
	}
	defer func() { _ = unix.Unlinkat(dirfd, stage, 0) }()
	tmp := os.NewFile(uintptr(fd), stage)
	defer tmp.Close()
	if tmp.Chmod(0600) != nil {
		return f.problem("could not make the staging file private; check directory permissions and retry")
	}
	if _, err := tmp.Write(data); err != nil || tmp.Sync() != nil {
		return f.problem("could not stage the config; check disk space and permissions and retry")
	}
	if current, err := os.Stat(dir); err != nil || !os.SameFile(parentInfo, current) {
		return f.problem("configuration directory changed; quit the app and close any config editors, then retry")
	}
	now, err := readConnectFileAt(dirfd, base, f.path)
	if err != nil {
		return err
	}
	if err := f.unchanged(now); err != nil {
		return err
	}
	if _, err := now.writableMode(); err != nil {
		return err
	}
	if unix.Renameat(dirfd, stage, dirfd, base) != nil {
		return f.problem("could not install the config atomically; check directory permissions and retry")
	}
	modeErr := tmp.Chmod(mode)
	fileSyncErr := tmp.Sync()
	dirSyncErr := parent.Sync()
	if modeErr != nil || fileSyncErr != nil || dirSyncErr != nil {
		return f.problem("the config was replaced, but its permissions or durability could not be confirmed; inspect the file before retrying")
	}
	return nil
}

func (f connectFile) writableMode() (os.FileMode, error) {
	if f.info == nil {
		return 0600, nil
	}
	stat, ok := f.info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != uint32(os.Geteuid()) {
		return 0, f.problem("config is not owned by the current user; ask its owner to edit it or correct its ownership")
	}
	mode := f.info.Mode().Perm()
	if mode&0200 == 0 {
		return 0, f.problem("config is read-only for its owner; make it owner-writable or edit it by hand")
	}
	if f.info.Mode() != mode {
		return 0, f.problem("config uses special permission bits; inspect it and edit it by hand")
	}
	return mode, nil
}

// Called under the lock, with fd-relative lookups. Only remove this target's
// reserved stage names, never opening their contents or following symlinks.
func cleanConnectStages(parent *os.File, prefix string) error {
	for {
		names, err := parent.Readdirnames(64)
		if err != nil && err != io.EOF {
			return err
		}
		for _, name := range names {
			suffix, ok := strings.CutPrefix(name, prefix)
			if !ok || len(suffix) != 32 {
				continue
			}
			if _, decodeErr := hex.DecodeString(suffix); decodeErr != nil {
				continue
			}
			fd := int(parent.Fd())
			var info unix.Stat_t
			if unix.Fstatat(fd, name, &info, unix.AT_SYMLINK_NOFOLLOW) == nil &&
				info.Uid == uint32(os.Geteuid()) && info.Nlink == 1 &&
				info.Mode&(unix.S_IFMT|07777)&^0600 == unix.S_IFREG {
				if unlinkErr := unix.Unlinkat(fd, name, 0); unlinkErr != nil && unlinkErr != unix.ENOENT {
					return unlinkErr
				}
			}
		}
		if err == io.EOF {
			return nil
		}
	}
}
