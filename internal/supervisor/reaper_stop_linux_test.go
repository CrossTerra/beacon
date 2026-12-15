package supervisor

import (
	"errors"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

const cldStopped = 5 // CLD_STOPPED in <signal.h>

// waitStopped polls until the kernel reports the child stopped, which on Linux
// means every thread has finished the group stop. WNOWAIT leaves the event,
// and any exit status, for the supervisor's own wait. A stop not reported within
// reaperStopWait fails the test, so its deferred cleanup still runs.
func waitStopped(t *testing.T, pid int) {
	t.Helper()
	deadline := time.Now().Add(reaperStopWait)
	for {
		// The kernel clears info when no child has an event to report.
		var info unix.Siginfo
		err := unix.Waitid(unix.P_PID, pid, &info, unix.WSTOPPED|unix.WEXITED|unix.WNOWAIT|unix.WNOHANG, nil)
		if errors.Is(err, unix.EINTR) {
			// An interrupted poll reports nothing: wait as for an empty one.
			err, info = nil, unix.Siginfo{}
		}
		switch {
		case err != nil:
			t.Fatalf("waiting for the reaper to stop: %v", err)
		case info.Signo == int32(unix.SIGCHLD) && info.Code == cldStopped:
			return
		case info.Signo != 0:
			t.Fatalf("reaper did not stop (code %d)", info.Code)
		case !time.Now().Before(deadline):
			t.Fatalf("the kernel did not report the reaper stopped within %v", reaperStopWait)
		default:
			time.Sleep(reaperStopPoll)
		}
	}
}
