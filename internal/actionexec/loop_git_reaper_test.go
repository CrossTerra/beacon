package actionexec

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/supervisor"
)

func TestMain(m *testing.M) {
	if code, helper := supervisor.HelperExit(os.Args[1:]); helper {
		os.Exit(code)
	}
	if len(os.Args) > 1 && os.Args[1] == "serve" {
		os.Exit(fakeOpenCodeServe(os.Args[2:])) // the work loop test's stand-in for opencode serve
	}
	os.Exit(m.Run())
}

// The production runner: each command is a supervised job with a fixed environment, the
// bootstrap rechecks HEAD before exec, and nothing is left in the scratch directory.
func TestReaperGitRunsFixedCommands(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("the supervisor refuses root")
	}
	f := newLoopFixture(t)
	state := filepath.Join(t.TempDir(), "state")
	checkWorktreeFixture(t, approval.PrivateDir(state))
	lock, err := approval.LockInstance(state)
	checkWorktreeFixture(t, err)
	t.Cleanup(func() { approval.CloseInstance(state, lock) })
	sup, err := supervisor.Open(t.Context(), state, lock, supervisor.Options{})
	checkWorktreeFixture(t, err)
	t.Cleanup(func() { sup.Close() })
	g := newReaperGit(sup, f.gitPath, f.home, "fixture", state, f.clock)
	for _, entry := range g.env {
		name, _, _ := strings.Cut(entry, "=")
		switch name {
		case "HOME", "USER", "LOGNAME", "LANG", "TERM", "PATH", "GIT_TERMINAL_PROMPT", "GIT_NO_LAZY_FETCH", "GIT_OPTIONAL_LOCKS", "GCM_INTERACTIVE", "GIT_CEILING_DIRECTORIES":
		default:
			t.Fatalf("environment variable %s is not on the fixed list", name)
		}
	}
	pin, err := supervisor.PinDirectory(f.checkout)
	checkWorktreeFixture(t, err)
	defer pin.Close()
	head, err := pin.Branch()
	checkWorktreeFixture(t, err)
	res, err := g.run(t.Context(), pin, head, gitPartialClone())
	if err != nil || res.code != 1 || len(res.stdout) != 0 {
		t.Fatalf("partial clone check: %+v %v", res, err)
	}
	f.gitOut(f.checkout, "config", "remote.origin.promisor", "true")
	res, err = g.run(t.Context(), pin, head, gitPartialClone())
	if err != nil || partialCloneStop(res).reason != "partial_clone_unsupported" {
		t.Fatalf("promisor remote: %+v %v", res, err)
	}
	res, err = g.run(t.Context(), pin, head, gitHasCommit(f.headSHA()))
	if err != nil || res.code != 0 {
		t.Fatalf("present commit: %+v %v", res, err)
	}
	if _, err := g.run(t.Context(), pin, "detached:"+strings.Repeat("0", 40), gitClean()); !errors.Is(err, errGitHeadChanged) {
		t.Fatalf("a HEAD other than the one read: %v", err)
	}
	entries, err := os.ReadDir(g.scratch)
	if err != nil || len(entries) != 0 {
		t.Fatalf("scratch left %d entries: %v", len(entries), err)
	}
	g.path = filepath.Join(f.home, "no-such-git")
	if _, err := g.run(t.Context(), pin, head, gitClean()); !errors.Is(err, errGitUnavailable) {
		t.Fatalf("an unvetted Git ran: %v", err)
	}
}
