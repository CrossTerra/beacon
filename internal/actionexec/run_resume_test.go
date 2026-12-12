package actionexec

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/supervisor"
)

const resumeSession = "ses_dcb1a19a1ffeabcdefghijklmn"

// stoppedByRestart records a confirmed launch that shutdown cleanup stopped after OpenCode
// reported its session, as the monitor does at quit.
func stoppedByRestart(t *testing.T, j *approval.Journal, checkout, worktree, model string, pin *supervisor.Directory, at time.Time) string {
	t.Helper()
	params := approval.Object{"checkout": checkout, "prompt": "original brief", "model": model}
	if worktree != "" {
		params["worktree"] = worktree
	}
	p, err := j.Add(approval.Request{Type: approval.Run, Agent: "fixture", Reason: "fixture", Params: params}, approval.PeerLabel{}, at)
	checkWorktreeFixture(t, err)
	f, err := approval.Freeze(p, approval.Binding{Account: "linux:user:fixture",
		Destination: approval.Object{"checkout_id": checkoutID(pin), "branch": "main"}}, "")
	checkWorktreeFixture(t, err)
	checkWorktreeFixture(t, pin.Close())
	checkWorktreeFixture(t, j.ApproveAll([]approval.Frozen{f}, []byte("fixture-assertion"), nil, at))
	_, err = j.StartAsserted(p.ID, at)
	checkWorktreeFixture(t, err)
	_, err = j.ClaimRunDispatch(p.ID, 42, at)
	checkWorktreeFixture(t, err)
	checkWorktreeFixture(t, j.SetResult(p.ID, approval.Result{ConfirmedBy: "reply"}, at))
	checkWorktreeFixture(t, j.RecordRunner(p.ID, approval.RunnerEvent{Kind: approval.RunnerWorking}, at))
	checkWorktreeFixture(t, j.RecordRunner(p.ID, approval.RunnerEvent{Kind: approval.RunnerFailed, Error: approval.RunStoppedAtQuit,
		Restart: true, SessionID: resumeSession}, at))
	checkWorktreeFixture(t, j.RecordRunner(p.ID, approval.RunnerEvent{Kind: approval.RunnerClosed}, at))
	return p.RunnerID
}

func fixtureCheckout(t *testing.T, path string) {
	t.Helper()
	checkWorktreeFixture(t, os.MkdirAll(filepath.Join(path, ".git"), 0o700))
	checkWorktreeFixture(t, os.WriteFile(filepath.Join(path, ".git", "HEAD"), []byte("ref: refs/heads/main\n"), 0o600))
}

func pinned(t *testing.T, pin func() (*supervisor.Directory, error)) *supervisor.Directory {
	t.Helper()
	d, err := pin()
	checkWorktreeFixture(t, err)
	return d
}

func pinDir(path string) func() (*supervisor.Directory, error) {
	return func() (*supervisor.Directory, error) { return supervisor.PinDirectory(path) }
}

func pinTree(checkout, root, name string) func() (*supervisor.Directory, error) {
	return func() (*supervisor.Directory, error) { return supervisor.PinWorktree(checkout, root, name) }
}

func resumeProposals(t *testing.T, j *approval.Journal, at time.Time) map[string]approval.Proposal {
	t.Helper()
	pending, err := j.Pending(at)
	checkWorktreeFixture(t, err)
	out := map[string]approval.Proposal{}
	for _, p := range pending {
		if p.BeaconResume {
			out[str(p.Params, "continue")] = p
		}
	}
	return out
}

func TestProposeResumesChecksSettingsAndDirectories(t *testing.T) {
	git, err := exec.LookPath("git")
	if err != nil {
		t.Skip("git is needed for the worktree fixtures")
	}
	base, err := filepath.EvalSymlinks(t.TempDir())
	checkWorktreeFixture(t, err)
	a, b, w, root := filepath.Join(base, "a"), filepath.Join(base, "b"), filepath.Join(base, "w"), filepath.Join(base, "worktrees")
	fixtureCheckout(t, a)
	fixtureCheckout(t, b)
	checkWorktreeFixture(t, os.Mkdir(root, 0o700))
	runGit := func(cwd string, args ...string) {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), git, args...)
		cmd.Dir = cwd
		cmd.Env = []string{"HOME=" + base, "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=" + os.DevNull}
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	runGit(base, "init", w)
	runGit(w, "-c", "user.name=Fixture", "-c", "user.email=fixture@example.test", "commit", "--allow-empty", "-m", "initial")
	runGit(w, "worktree", "add", "-b", "resume-branch", filepath.Join(root, "good"))
	runGit(w, "worktree", "add", "--detach", filepath.Join(root, "removed"))
	settings := RunSettings{Models: []string{"test/one"}, Continue: true, Checkouts: []Checkout{
		{Name: "a", Path: a}, {Name: "b", Path: b}, {Name: "w", Path: w, Worktrees: root}, {Name: "gone", Path: filepath.Join(base, "gone")}}}
	fixtureCheckout(t, settings.Checkouts[3].Path)

	dir := filepath.Join(base, "state")
	at := time.Now().UTC().Truncate(time.Millisecond)
	j, err := approval.OpenJournal(dir, at, "")
	checkWorktreeFixture(t, err)
	defer func() { _ = j.Close() }()
	plain := stoppedByRestart(t, j, "a", "", "test/one", pinned(t, pinDir(a)), at)
	worktree := stoppedByRestart(t, j, "w", "good", "test/one", pinned(t, pinTree(w, root, "good")), at)
	stoppedByRestart(t, j, "a", "", "test/removed", pinned(t, pinDir(a)), at)
	stoppedByRestart(t, j, "b", "", "test/one", pinned(t, pinDir(b)), at)
	stoppedByRestart(t, j, "w", "removed", "test/one", pinned(t, pinTree(w, root, "removed")), at)
	stoppedByRestart(t, j, "gone", "", "test/one", pinned(t, pinDir(settings.Checkouts[3].Path)), at)
	// The directories change while Beacon is stopped.
	checkWorktreeFixture(t, os.Rename(b, b+"-old"))
	fixtureCheckout(t, b)
	checkWorktreeFixture(t, os.RemoveAll(filepath.Join(root, "removed")))
	settings.Checkouts = settings.Checkouts[:3]

	h := &RunHandler{settings: settings, journal: j}
	checkWorktreeFixture(t, h.ProposeResumes(at))
	got := resumeProposals(t, j, at)
	if len(got) != 2 {
		t.Fatalf("want resume proposals for the two runs that still verify, got %d", len(got))
	}
	for runner, want := range map[string]approval.Object{
		plain:    {"checkout": "a", "model": "test/one", "prompt": approval.ResumePrompt, "continue": plain},
		worktree: {"checkout": "w", "worktree": "good", "model": "test/one", "prompt": approval.ResumePrompt, "continue": worktree},
	} {
		p, ok := got[runner]
		if !ok || len(p.Params) != len(want) {
			t.Fatalf("missing or wrong resume proposal for %s: %+v", runner, p.Params)
		}
		for k, v := range want {
			if p.Params[k] != v {
				t.Fatalf("resume proposal for %s has %s = %v, want %v", runner, k, p.Params[k], v)
			}
		}
	}
	// The next startup offers nothing again, even with every directory restored.
	settings.Models = append(settings.Models, "test/removed")
	h = &RunHandler{settings: settings, journal: j}
	checkWorktreeFixture(t, h.ProposeResumes(at))
	if again := resumeProposals(t, j, at); len(again) != 2 {
		t.Fatalf("a later startup proposed again: %d", len(again))
	}
}

func TestProposeResumesNeedsContinueEnabled(t *testing.T) {
	base, err := filepath.EvalSymlinks(t.TempDir())
	checkWorktreeFixture(t, err)
	a := filepath.Join(base, "a")
	fixtureCheckout(t, a)
	at := time.Now().UTC().Truncate(time.Millisecond)
	j, err := approval.OpenJournal(filepath.Join(base, "state"), at, "")
	checkWorktreeFixture(t, err)
	defer func() { _ = j.Close() }()
	stoppedByRestart(t, j, "a", "", "test/one", pinned(t, pinDir(a)), at)
	settings := RunSettings{Models: []string{"test/one"}, Checkouts: []Checkout{{Name: "a", Path: a}}}
	checkWorktreeFixture(t, (&RunHandler{settings: settings, journal: j}).ProposeResumes(at))
	if got := resumeProposals(t, j, at); len(got) != 0 {
		t.Fatal("proposed a continuation with continue disabled")
	}
	// Turning continue on later does not offer a run an earlier startup already checked.
	settings.Continue = true
	checkWorktreeFixture(t, (&RunHandler{settings: settings, journal: j}).ProposeResumes(at))
	if got := resumeProposals(t, j, at); len(got) != 0 {
		t.Fatal("a later startup offered an already checked run")
	}
}

func TestOnlyAShutdownStopIsMarkedForResume(t *testing.T) {
	f := fixtureOutputs(t)
	if _, err := f.Stdout.WriteString(`{"type":"step_start","sessionID":"` + resumeSession + `"}` + "\n"); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name     string
		exit     supervisor.LeaderExit
		graceful bool
		want     bool
	}{
		{"stopped by the service's graceful shutdown", supervisor.LeaderExit{Reason: approval.RunStoppedAtQuit}, true, true},
		{"stopped by a drain after a control-channel failure", supervisor.LeaderExit{Reason: approval.RunStoppedAtQuit}, false, false},
		{"finished on its own", supervisor.LeaderExit{}, true, false},
		{"failed on its own", supervisor.LeaderExit{Code: 1}, true, false},
		{"OpenCode exited 130", supervisor.LeaderExit{Code: 130}, true, false},
		{"stopped by the person", supervisor.LeaderExit{Reason: "stopped"}, true, false},
		{"over the output bound", supervisor.LeaderExit{Reason: "output_too_large"}, true, false},
	} {
		if got := runOutcome(f, tc.exit, tc.graceful); got.Restart != tc.want || got.Error != tc.exit.Reason && tc.exit.Reason != "" {
			t.Errorf("%s: restart mark %t, want %t (%+v)", tc.name, got.Restart, tc.want, got)
		}
	}
}
