package actionexec

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"testing"
	"time"

	"github.com/CrossTerra/beacon/internal/supervisor"
	"golang.org/x/sys/unix"
)

// TestMain lets the test binary act as the reaper, the gated job bootstrap and a fixture OpenCode
// for the model check tests, which run through the real supervisor.
func TestMain(m *testing.M) {
	if code, helper := supervisor.HelperExit(os.Args[1:]); helper {
		os.Exit(code)
	}
	if len(os.Args) == 2 && os.Args[1] == "--preflight-descendant" {
		signal.Ignore(unix.SIGTERM)
		time.Sleep(20 * time.Second) // watchdog; the reaper kills it
		os.Exit(0)
	}
	if len(os.Args) == 3 && os.Args[1] == "models" && os.Args[2] == "--standalone" {
		os.Exit(fixtureModels())
	}
	os.Exit(m.Run())
}

// fixtureModels is a fixture `opencode models`. Its behavior is chosen by a mode file beside the
// executable. It refuses to list when it was given input or a non-empty working directory.
func fixtureModels() int {
	mode, err := os.ReadFile(filepath.Join(filepath.Dir(os.Args[0]), "mode"))
	if err != nil {
		return 10
	}
	if in, err := io.ReadAll(os.Stdin); err != nil || len(in) != 0 {
		return 11
	}
	if entries, err := os.ReadDir("."); err != nil || len(entries) != 0 {
		return 12
	}
	listing := "test/one\ntest/two\n"
	switch string(mode) {
	case "list":
		fmt.Print(listing)
		return 0
	case "fail":
		fmt.Print(listing)
		return 3
	case "linger":
		// A descendant that ignores TERM keeps the job alive after a clean leader exit.
		if err := exec.Command(os.Args[0], "--preflight-descendant").Start(); err != nil {
			return 13
		}
		fmt.Print(listing)
		return 0
	case "hang":
		time.Sleep(20 * time.Second)
		return 0
	}
	return 14
}
