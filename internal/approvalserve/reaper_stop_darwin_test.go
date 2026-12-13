package approvalserve

import (
	"errors"
	"testing"

	"golang.org/x/sys/unix"
)

// waitStopped blocks until the kernel reports the child stopped. Darwin has no
// WNOWAIT for wait4; WUNTRACED takes only the stop report, which the service's
// own wait never asks for, and a child that exited instead fails the test.
func waitStopped(t *testing.T, pid int) {
	t.Helper()
	for {
		var status unix.WaitStatus
		_, err := unix.Wait4(pid, &status, unix.WUNTRACED, nil)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			t.Fatalf("waiting for the reaper to stop: %v", err)
		}
		// WaitStatus.Stopped excludes SIGSTOP on Darwin, so decode the status.
		if s := uint32(status); s&0xff != 0x7f || unix.Signal(s>>8&0xff) != unix.SIGSTOP {
			t.Fatalf("reaper did not stop (status %#x)", uint32(status))
		}
		return
	}
}
