package statefile

import (
	"errors"
	"os"
	"path/filepath"
	"sync"
	"syscall"

	"golang.org/x/sys/unix"
)

var (
	ErrPrivate = errors.New("approval state must be owner-only and not a symlink")
	ErrLocked  = errors.New("another process holds the approval instance lock")
)

// CheckPrivate checks the path itself, not its symlink target. System ancestors can include aliases
// such as macOS /var; the state directory and files managed in it may not be aliases.
func CheckPrivate(path string, mode os.FileMode) (os.FileInfo, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	st := info.Sys().(*syscall.Stat_t)
	if int(st.Uid) != os.Getuid() || info.Mode() != mode || (mode.IsRegular() && st.Nlink != 1) {
		return nil, ErrPrivate
	}
	return info, nil
}

func PrivateDir(path string) error {
	if err := os.Mkdir(path, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	_, err := CheckPrivate(path, os.ModeDir|0o700)
	return err
}

// OpenPrivate opens only a regular 0600 file owned by this user. O_NONBLOCK avoids blocking on a FIFO
// before fstat; O_NOFOLLOW protects the final path component.
func OpenPrivate(path string, flags int) (*os.File, error) {
	return openPrivateForUID(path, flags, os.Getuid())
}

func openPrivateForUID(path string, flags, uid int) (*os.File, error) {
	f, err := os.OpenFile(path, flags|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0o600)
	if err != nil {
		return nil, err
	}
	if err := CheckPrivateRegular(int(f.Fd()), uid); err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

// CheckPrivateRegular checks that an open descriptor is a private regular file owned by uid, with one link.
func CheckPrivateRegular(fd, uid int) error {
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return err
	}
	if int(st.Uid) != uid || st.Mode != unix.S_IFREG|0o600 || st.Nlink != 1 {
		return ErrPrivate
	}
	return nil
}

// WritePrivate replaces an owner-only data file by rename and flushes the containing directory.
// Callers serialize writers. It doesn't accept an existing symlink, special file or wider permissions.
func WritePrivate(path string, body []byte) error {
	if _, err := CheckPrivate(path, 0o600); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, ".write-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err := f.Write(body); err != nil {
		f.Close()
		return err
	}
	if err := errors.Join(syncJournal(f), f.Close()); err != nil {
		return err
	}
	if err := os.Rename(f.Name(), path); err != nil {
		return err
	}
	return FlushDirectory(dir)
}

func FlushDirectory(dir string) error {
	parent, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer parent.Close()
	_, err = syncParent(parent)
	return err
}

// SyncPrivateFile flushes a candidate's bytes before its durable name is published.
func SyncPrivateFile(f *os.File) error { return syncJournal(f) }

// heldLocks records instance locks this process already owns. A second flock in this process fails, so
// in-process registration must notice the journal's lock instead of taking another.
var heldLocks sync.Map

// InstanceLockName is the instance lock's file in the state directory.
const InstanceLockName = "instance.lock"

// LockInstance holds the same lock future offline setup and migration commands must take. Do not remove the
// lock file: doing so would allow different processes to lock different inodes at the same path.
func LockInstance(dir string) (*InstanceLock, error) {
	return LockInstanceWaiting(dir, nil)
}

// InstanceWait runs only on lock contention. A nil callback refuses immediately; a nil
// result retries the same lock, and an error aborts acquisition.
type InstanceWait func() error

// LockInstanceWaiting is LockInstance with an optional contention callback.
func LockInstanceWaiting(dir string, wait InstanceWait) (*InstanceLock, error) {
	l, err := lockInstance(dir, os.O_RDWR|os.O_CREATE, wait)
	if err != nil {
		return nil, err
	}
	lock := &InstanceLock{local: l}
	heldLocks.Store(filepath.Clean(dir), lock)
	return lock, nil
}

func lockInstance(dir string, flags int, wait InstanceWait) (*OfflineLock, error) {
	base, err := CheckPrivate(dir, os.ModeDir|0o700)
	if err != nil {
		return nil, err
	}
	f, err := OpenPrivate(filepath.Join(dir, InstanceLockName), flags)
	if err != nil {
		return nil, err
	}
	l := &OfflineLock{dir: dir, file: f, base: base}
	// Retry flock on this descriptor, never on a new inode if the path changes while waiting.
	for retried := false; ; retried = true {
		err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB)
		if err == nil {
			l.acquired = true
			if !retried {
				return l, nil
			}
			if err = l.Check(); err == nil {
				return l, nil
			}
		} else if errors.Is(err, unix.EWOULDBLOCK) {
			err = ErrLocked
			if wait != nil {
				if err = l.Check(); err == nil {
					err = wait()
				}
				if err == nil {
					continue
				}
			}
		}
		l.Close()
		return nil, err
	}
}

// OfflineLock is a freshly acquired instance lock, never one borrowed from a live journal.
type OfflineLock struct {
	dir      string
	file     *os.File
	base     os.FileInfo
	acquired bool
}

// LockOffline requires an initialized instance; it does not create a missing lock file.
func LockOffline(dir string) (*OfflineLock, error) {
	return LockOfflineWaiting(dir, nil)
}

// LockOfflineWaiting is LockOffline with an optional contention callback.
func LockOfflineWaiting(dir string, wait InstanceWait) (*OfflineLock, error) {
	l, err := lockInstance(dir, os.O_RDWR, wait)
	if err != nil {
		return nil, err
	}
	if err := l.Check(); err != nil {
		l.Close()
		return nil, err
	}
	return l, nil
}

func (l *OfflineLock) Dir() string { return l.dir }

// Check also detects replacement of the state directory or lock inode while we were working.
func (l *OfflineLock) Check() error {
	if l == nil || l.file == nil {
		return ErrLocked
	}
	base, err := CheckPrivate(l.dir, os.ModeDir|0o700)
	if err != nil || !os.SameFile(base, l.base) {
		return ErrLocked
	}
	f, err := l.file.Stat()
	current, pathErr := CheckPrivate(filepath.Join(l.dir, InstanceLockName), 0o600)
	if err != nil || pathErr != nil || !os.SameFile(f, current) {
		return ErrLocked
	}
	return nil
}

func (l *OfflineLock) Close() error {
	return l.close(true)
}

func (l *OfflineLock) close(unlock bool) error {
	if l.file == nil {
		return nil
	}
	f := l.file
	l.file = nil
	if !unlock || !l.acquired {
		return f.Close()
	}
	for {
		err := unix.Flock(int(f.Fd()), unix.LOCK_UN)
		if !errors.Is(err, unix.EINTR) {
			return errors.Join(err, f.Close())
		}
	}
}

// HoldsInstance reports whether this process already owns the instance lock.
func HoldsInstance(dir string) bool {
	_, ok := HeldInstance(dir)
	return ok
}

// HeldInstance returns the instance lock this process owns for dir.
func HeldInstance(dir string) (*InstanceLock, bool) {
	l, ok := heldLocks.Load(filepath.Clean(dir))
	if !ok {
		return nil, false
	}
	return l.(*InstanceLock), true
}

type InstanceLock struct {
	mu         sync.Mutex
	local      *OfflineLock
	reaperDone <-chan struct{}
}

// StartReaper hands the locked descriptor to start, which must return nil only after a child
// successfully inherited it. done must close only after that child has been waited for.
func (l *InstanceLock) StartReaper(done <-chan struct{}, start func(*os.File) error) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.local.file == nil || l.reaperDone != nil || done == nil {
		return ErrLocked
	}
	if err := start(l.local.file); err != nil {
		return err
	}
	l.reaperDone = done
	return nil
}

// DuplicateDescriptor duplicates the locked descriptor. The copy keeps the flock, as a forked child's copy does,
// until it is closed; tests use it to hold the lock past CloseInstance.
func (l *InstanceLock) DuplicateDescriptor() (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.local.file == nil {
		return -1, ErrLocked
	}
	return unix.FcntlInt(l.local.file.Fd(), unix.F_DUPFD_CLOEXEC, 0)
}

// CloseInstance explicitly unlocks unless a reaper still owns the lock. Closing alone in all
// other cases would let an incidental Darwin fork retain the lock until exec.
func CloseInstance(dir string, l *InstanceLock) error {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	heldLocks.CompareAndDelete(filepath.Clean(dir), l)
	if l.reaperDone != nil {
		select {
		case <-l.reaperDone:
		default:
			return l.local.close(false)
		}
	}
	return l.local.Close()
}

// DropHeld forgets this process's record of the lock without unlocking.
// A test uses it to simulate another process holding instance.lock.
func DropHeld(dir string) { heldLocks.Delete(filepath.Clean(dir)) }
