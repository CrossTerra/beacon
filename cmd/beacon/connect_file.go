package main

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"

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
	f := connectFile{path: path}
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NONBLOCK|unix.O_NOFOLLOW, 0)
	if os.IsNotExist(err) {
		return f, nil
	}
	if err != nil {
		return f, f.problem("could not read a regular config file; check its permissions and remove any file symlink")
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

func (f connectFile) problem(message string) error {
	return fmt.Errorf("%q: %s", f.path, message)
}

func (f connectFile) unchanged(now connectFile) error {
	if f.path == now.path && (f.info == nil && now.info == nil ||
		f.info != nil && now.info != nil && os.SameFile(f.info, now.info) &&
			f.info.Mode() == now.info.Mode() && f.info.ModTime() == now.info.ModTime() && bytes.Equal(f.data, now.data)) {
		return nil
	}
	return f.problem("configuration changed while Beacon was checking it; close any config editors and retry")
}

// Only for validated direct edits. Stage privately, preserve permissions, then
// re-read immediately before the atomic rename. No backup or in-place writes.
func (f connectFile) save(data []byte) error {
	dir := filepath.Dir(f.path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return f.problem("could not create the config directory; check its permissions and retry")
	}
	tmp, err := os.CreateTemp(dir, ".beacon-connect-*")
	if err != nil {
		return f.problem("could not stage the config; check directory permissions and retry")
	}
	defer os.Remove(tmp.Name())
	defer tmp.Close()
	mode := os.FileMode(0600)
	if f.info != nil {
		mode = f.info.Mode().Perm()
		if f.info.Mode() != mode {
			return f.problem("config uses special permission bits; inspect it and edit it in the app")
		}
	}
	if _, err := tmp.Write(data); err != nil || tmp.Chmod(mode) != nil || tmp.Sync() != nil || tmp.Close() != nil {
		return f.problem("could not stage the config; check disk space and permissions and retry")
	}
	now, err := readConnectFile(f.path)
	if err != nil {
		return err
	}
	if err := f.unchanged(now); err != nil {
		return err
	}
	if os.Rename(tmp.Name(), f.path) != nil {
		return f.problem("could not install the config atomically; check directory permissions and retry")
	}
	return nil
}
