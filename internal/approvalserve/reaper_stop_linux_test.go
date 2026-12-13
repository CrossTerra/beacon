package approvalserve

import (
	"errors"
	"testing"

	"golang.org/x/sys/unix"
)

const cldStopped = 5 // CLD_STOPPED in <signal.h>

// waitStopped blocks until the kernel reports the child stopped, which on
// Linux means every thread has finished the group stop. WNOWAIT leaves the
// event, and any exit status, for the service's own wait.
func waitStopped(t *testing.T, pid int) {
	t.Helper()
	for {
		var info unix.Siginfo
		err := unix.Waitid(unix.P_PID, pid, &info, unix.WSTOPPED|unix.WEXITED|unix.WNOWAIT, nil)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			t.Fatalf("waiting for the reaper to stop: %v", err)
		}
		if info.Code != cldStopped {
			t.Fatalf("reaper did not stop (code %d)", info.Code)
		}
		return
	}
}
