package approvalserve

import (
	"errors"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// waitStopped polls until the kernel reports the child stopped. Darwin has no
// WNOWAIT for wait4; WUNTRACED takes only the stop report, which the service's
// own wait never asks for, and a child that exited instead fails the test. A
// stop not reported within reaperStopWait fails the test, so its deferred
// cleanup still runs.
func waitStopped(t *testing.T, pid int) {
	t.Helper()
	deadline := time.Now().Add(reaperStopWait)
	for {
		var status unix.WaitStatus
		wpid, err := unix.Wait4(pid, &status, unix.WUNTRACED|unix.WNOHANG, nil)
		if errors.Is(err, unix.EINTR) {
			// An interrupted poll reports nothing: wait as for an empty one.
			wpid, err = 0, nil
		}
		switch {
		case err != nil:
			t.Fatalf("waiting for the reaper to stop: %v", err)
		case wpid == pid:
			// WaitStatus.Stopped excludes SIGSTOP on Darwin, so decode the status.
			if s := uint32(status); s&0xff != 0x7f || unix.Signal(s>>8&0xff) != unix.SIGSTOP {
				t.Fatalf("reaper did not stop (status %#x)", uint32(status))
			}
			return
		case !time.Now().Before(deadline):
			t.Fatalf("the kernel did not report the reaper stopped within %v", reaperStopWait)
		default:
			time.Sleep(reaperStopPoll)
		}
	}
}
