package keychain

import (
	"errors"
	"fmt"
	"log/slog"
	"os"

	"golang.org/x/sys/unix"
)

// LockedSecret owns one credential in a dedicated locked page.
// The single owner must call Clear before dropping it.
type LockedSecret struct {
	page   []byte
	length int
}

func (LockedSecret) Format(f fmt.State, v rune) { Secret{}.Format(f, v) }
func (LockedSecret) LogValue() slog.Value       { return Secret{}.LogValue() }

// LockedCopy puts a credential in its own anonymous, locked page, not in the Go heap.
// No copy is made if locking fails.
func (s Secret) LockedCopy() (*LockedSecret, error) {
	size := os.Getpagesize()
	if s.Empty() || len(s.value) > size {
		return nil, errors.New("credential cannot be page-locked")
	}
	page, err := unix.Mmap(-1, 0, size, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_PRIVATE|unix.MAP_ANON)
	if err != nil {
		return nil, err
	}
	if err := unix.Mlock(page); err != nil {
		_ = unix.Munmap(page)
		return nil, err
	}
	copy(page, s.value)
	return &LockedSecret{page: page, length: len(s.value)}, nil
}

// DispatchCopy is for the window dispatcher's durable-start transaction only. The window owner
// serializes it with Clear. The returned independent Secret must be cleared after that one dispatch.
func (s *LockedSecret) DispatchCopy() Secret {
	if s == nil || s.page == nil {
		return Secret{}
	}
	return Secret{value: append([]byte(nil), s.page[:s.length]...)}
}

func (s *LockedSecret) Clear() {
	if s.page != nil {
		clear(s.page)
		// Unmapping also releases the lock; do not unlock before erasing the bytes.
		_ = unix.Munmap(s.page)
		s.page = nil
	}
}
