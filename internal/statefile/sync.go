package statefile

import (
	"errors"
	"os"
)

const (
	flushFull = "F_FULLFSYNC"
	flushSync = "fsync"
)

// flushDir reports the call that reached the disk. full is nil where F_FULLFSYNC does not exist.
// Any F_FULLFSYNC failure falls back to plain, which must be the fsync syscall, not os.File.Sync.
func flushDir(f *os.File, full, plain func(int) error) (string, error) {
	fd := int(f.Fd())
	if full != nil {
		if err := full(fd); err == nil {
			return flushFull, nil
		}
	}
	if plain == nil {
		return "", errors.New("directory fsync is unavailable")
	}
	if err := plain(fd); err != nil {
		return "", err
	}
	return flushSync, nil
}

// SyncDirectory flushes an open directory and reports the call that reached the disk.
func SyncDirectory(f *os.File) (string, error) { return syncParent(f) }
