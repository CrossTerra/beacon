package localstate

import (
	"context"
	"errors"
	"os"
	"time"

	"golang.org/x/sys/unix"

	"github.com/CrossTerra/beacon/internal/statefile"
)

var errCollectorSetupBusy = errors.New("another command is setting up the collector for this instance")

// ErrCollectorSetupLock means the lock could not be opened or validated, not that it was busy.
var ErrCollectorSetupLock = errors.New("could not lock the private state directory for collector setup")

// LockCollectorSetup serializes legacy init with paired Signal setup in this state directory.
// It is independent of instance.lock: a running legacy approval service does not own it.
// Lock the directory itself so a refused operation does not leave a new file behind.
func LockCollectorSetup(dir string) (*os.File, error) {
	fd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, ErrCollectorSetupLock
	}
	f := os.NewFile(uintptr(fd), dir)
	if err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		f.Close()
		if errors.Is(err, unix.EWOULDBLOCK) {
			return nil, errCollectorSetupBusy
		}
		return nil, ErrCollectorSetupLock
	}
	info, err := f.Stat()
	current, pathErr := statefile.CheckPrivate(dir, os.ModeDir|0o700)
	if err != nil || pathErr != nil || !os.SameFile(info, current) {
		f.Close()
		return nil, ErrCollectorSetupLock
	}
	return f, nil
}

// WaitCollectorSetup retries only contention. The caller sets the deadline.
func WaitCollectorSetup(ctx context.Context, dir string) (*os.File, error) {
	for delay := 100 * time.Millisecond; ; delay = min(2*delay, time.Second) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		f, err := LockCollectorSetup(dir)
		if !errors.Is(err, errCollectorSetupBusy) {
			return f, err
		}
		t := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			t.Stop()
			return nil, ctx.Err()
		case <-t.C:
		}
	}
}
