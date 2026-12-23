package approval

import (
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"

	"github.com/CrossTerra/beacon/internal/statefile"
)

// MaxRunOutputBytes bounds combined stdout and stderr during execution and recovery.
// A reader of stdout alone must reject a file that exceeds this bound on its own.
const MaxRunOutputBytes = 64 << 20

// OpenRunOutput opens only stdout for a journal-selected runner. As with run
// recovery, directories must be private and output must be an owner-only, single-link
// regular file. Walk relative to pinned directories so a rename cannot redirect the read.
func OpenRunOutput(stateDir, runner string) (*os.File, error) {
	if stateDir == "" || !ValidID(runner, "run") {
		return nil, ErrPrivate
	}
	uid := os.Getuid()
	const dirFlags = unix.O_RDONLY | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC
	parent := unix.AT_FDCWD
	for _, name := range []string{filepath.Clean(stateDir), "runs", runner} {
		fd, err := unix.Openat(parent, name, dirFlags, 0)
		if err != nil {
			return nil, err
		}
		defer unix.Close(fd)
		var st unix.Stat_t
		if err := unix.Fstat(fd, &st); err != nil {
			return nil, err
		}
		if int(st.Uid) != uid || st.Mode != unix.S_IFDIR|0o700 {
			return nil, ErrPrivate
		}
		parent = fd
	}
	fd, err := unix.Openat(parent, "output", unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	if err := statefile.CheckPrivateRegular(fd, uid); err != nil {
		unix.Close(fd)
		return nil, err
	}
	return os.NewFile(uintptr(fd), "output"), nil
}
