package statefile

import (
	"errors"
	"os"
	"runtime"
	"syscall"
	"testing"
)

func TestDirectoryFlushReportsTheCallThatReachedDisk(t *testing.T) {
	dir := t.TempDir()
	f, err := os.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	how, err := syncParent(f)
	if err != nil {
		t.Fatal(err)
	}
	switch runtime.GOOS {
	case "darwin":
		if how != flushFull && how != flushSync {
			t.Fatalf("directory flush reported %q", how)
		}
	default:
		if how != flushSync {
			t.Fatalf("directory flush reported %q", how)
		}
	}
	t.Logf("directory flush: %s", how)

	var full, plain int
	how, err = flushDir(f, func(int) error { full++; return nil }, func(int) error { plain++; return os.ErrInvalid })
	if err != nil || how != flushFull || full != 1 || plain != 0 {
		t.Fatalf("supported full flush: %s calls=%d/%d err=%v", how, full, plain, err)
	}
	how, err = flushDir(f, func(int) error { full++; return syscall.EINVAL }, func(int) error { plain++; return nil })
	if err != nil || how != flushSync || plain != 1 {
		t.Fatalf("F_FULLFSYNC failure: %s fsyncs=%d err=%v", how, plain, err)
	}
	if _, err := flushDir(f, func(int) error { return os.ErrClosed }, func(int) error {
		plain++
		return os.ErrInvalid
	}); !errors.Is(err, os.ErrInvalid) || plain != 2 {
		t.Fatalf("failed fsync syscall: %v, fsyncs=%d", err, plain)
	}
}
