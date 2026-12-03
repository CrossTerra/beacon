package supervisor

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestSilentBootstrapDeathAfterPermitIsNotExec(t *testing.T) {
	for _, exit := range []string{"kill -KILL $$", "exit 4", "exit 5", "exit 0"} {
		t.Run(exit, func(t *testing.T) { testSilentBootstrapDeath(t, exit) })
	}
}

func testSilentBootstrapDeath(t *testing.T, exit string) {
	t.Helper()
	gateR, gateW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer gateR.Close()
	defer gateW.Close()
	statusR, statusW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer statusR.Close()
	defer statusW.Close()
	readyR, readyW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer readyR.Close()
	defer readyW.Close()
	// This stand-in models an interrupted bootstrap: read the entire permit, then
	// die without exec or an error write. The kernel still closes its status fd.
	p, err := os.StartProcess("/bin/sh", []string{"sh", "-c", `printf '\001' >&6; exec 6>&-; while IFS= read -r line <&3; do :; done; ` + exit}, &os.ProcAttr{
		Env: []string{}, Files: []*os.File{nil, nil, nil, gateR, statusW, nil, readyW},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = p.Kill(); _, _ = p.Wait() }()
	gateR.Close()
	statusW.Close()
	readyW.Close()
	j := job{pid: p.Pid, gate: gateW, payload: []byte(`{"permit":true}`), execStatus: statusR, ready: readyR, argv: []string{"/bin/cat"}}
	err = j.release(context.Background(), time.Time{})
	if j.events != nil {
		j.events.close()
	}
	if !errors.Is(err, ErrUnconfirmed) {
		t.Fatalf("silent bootstrap death reported as %v, want unconfirmed", err)
	}
}

func TestStagePromptReturnsCompleteReadOnlyInput(t *testing.T) {
	want := bytes.Repeat([]byte("approved bytes 👍\n"), 6400)
	f, err := stagePrompt(want)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var st unix.Stat_t
	if err := unix.Fstat(int(f.Fd()), &st); err != nil || st.Nlink != 0 || st.Size != int64(len(want)) {
		t.Fatalf("prompt was not fully staged in an anonymous file: %v", err)
	}
	if _, err := f.WriteAt([]byte("x"), 0); err == nil {
		t.Fatal("the handed-off prompt can be rewritten")
	}
	got, err := io.ReadAll(f)
	if err != nil || !bytes.Equal(got, want) {
		t.Fatal("did not read the complete prompt from byte zero")
	}
}

func TestMain(m *testing.M) {
	if code, helper := HelperExit(os.Args[1:]); helper {
		os.Exit(code)
	}
	if len(os.Args) == 4 && os.Args[1] == "--fixture-exec-fds" {
		fd, err := strconv.Atoi(os.Args[2])
		if err != nil {
			os.Exit(1)
		}
		_, fdErr := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0)
		// Keep the image observable until the reaper has seen it.
		for end := time.Now().Add(5 * time.Second); time.Now().Before(end); {
			if _, err := os.Stat(os.Args[3]); err == nil {
				if errors.Is(fdErr, unix.EBADF) {
					os.Exit(0)
				}
				os.Exit(2)
			}
			time.Sleep(5 * time.Millisecond)
		}
		os.Exit(1)
	}
	os.Exit(m.Run())
}

func TestExecMarksUnrelatedInheritedDescriptorsCLOEXEC(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("the bootstrap refuses root")
	}
	f, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	fd, err := unix.FcntlInt(f.Fd(), unix.F_DUPFD, 100)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	finish := filepath.Join(t.TempDir(), "finish")
	j, err := spawn(self, Command{Path: self, Args: []string{"--fixture-exec-fds", strconv.Itoa(fd), finish}}, sessionPrefix("fixture")+"1", false)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if j.pid != 0 {
			_ = unix.Kill(j.pid, unix.SIGKILL)
			_, _ = unix.Wait4(j.pid, nil, 0, nil)
		}
		if j.events != nil {
			j.events.close()
		}
	}()
	if err := j.release(t.Context(), time.Time{}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(finish, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	var status syscall.WaitStatus
	if _, err := syscall.Wait4(j.pid, &status, 0, nil); err != nil {
		t.Fatal(err)
	}
	j.pid = 0
	if !status.Exited() || status.ExitStatus() != 0 {
		t.Fatalf("target did not have a clean descriptor table (status %d)", status)
	}
}

func TestBootstrapRefusesWorktreeChangedAfterStartCheck(t *testing.T) {
	dir := t.TempDir()
	root := filepath.Join(dir, "worktrees")
	worktree := filepath.Join(root, "feature")
	checkout := filepath.Join(dir, "checkout")
	gitdir := filepath.Join(checkout, ".git", "worktrees", "feature")
	for _, path := range []string{worktree, gitdir} {
		if err := os.MkdirAll(path, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	backlink := filepath.Join(gitdir, "gitdir")
	for path, content := range map[string]string{
		filepath.Join(worktree, ".git"):    "gitdir: " + gitdir + "\n",
		filepath.Join(gitdir, "commondir"): "../..\n",
		filepath.Join(gitdir, "HEAD"):      "ref: refs/heads/feature\n",
		backlink:                           filepath.Join(worktree, ".git") + "\n",
	} {
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	pin, err := PinWorktree(checkout, root, "feature")
	if err != nil {
		t.Fatal(err)
	}
	defer pin.Close()
	branch, err := pin.Branch()
	if err != nil || branch != "feature" || !pin.MatchesPath() {
		t.Fatalf("worktree did not pass the start checks: branch %q, error %v", branch, err)
	}
	// The branch and worktree directory do not change. Bootstrap must check
	// Git membership after the job has already been prepared.
	assertGatedLaunchRefused(t, Command{Dir: pin, Branch: branch}, func() error { return os.Remove(backlink) }, ErrCheckoutChanged)
}

func TestSafeRunPathPermissions(t *testing.T) {
	const user = 501
	for _, tc := range []struct {
		name, goos         string
		owner, group, mode uint32
		want               bool
	}{
		{"macOS admin writable", "darwin", user, 80, 0o775, true},
		{"macOS other group writable", "darwin", user, 20, 0o775, false},
		{"macOS admin and world writable", "darwin", user, 80, 0o777, false},
		{"Linux group 80 writable", "linux", user, 80, 0o775, false},
		{"macOS root owned without group write", "darwin", 0, 80, 0o755, true},
		{"macOS root owned with group write", "darwin", 0, 80, 0o775, false},
		{"macOS other owner", "darwin", user + 1, 80, 0o755, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := safeRunPathPermissions(tc.goos, user, tc.owner, tc.group, tc.mode); got != tc.want {
				t.Fatalf("allowed = %t, want %t", got, tc.want)
			}
		})
	}
}

func TestBootstrapRefusesPathMadeWorldWritableAfterPrepare(t *testing.T) {
	tools := t.TempDir()
	if !SafeRunPathDirectory(tools) {
		t.Fatal("the owner-only fixture should be safe at settings load")
	}
	cmd := Command{Env: []string{"PATH=" + tools + ":/usr/bin:/bin"}, ExtraPath: []string{tools}}
	assertGatedLaunchRefused(t, cmd, func() error { return os.Chmod(tools, 0o702) }, ErrLaunch)
}

func assertGatedLaunchRefused(t *testing.T, cmd Command, change func() error, want error) {
	t.Helper()
	if os.Geteuid() == 0 {
		t.Skip("the bootstrap refuses root")
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(t.TempDir(), "exec-ran")
	if cmd.Path == "" {
		cmd.Path = "/bin/sh"
	}
	cmd.Args = []string{"-c", `: > "$1"`, "fixture", marker}
	j, err := spawn(self, cmd, sessionPrefix("fixture")+"1", false)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		j.closeGate()
		_ = unix.Kill(j.pid, unix.SIGKILL)
		_, _ = unix.Wait4(j.pid, nil, 0, nil)
		if j.events != nil {
			j.events.close()
		}
	}()
	if err := change(); err != nil {
		t.Fatal(err)
	}
	if err := j.release(t.Context(), time.Time{}); !errors.Is(err, want) {
		t.Fatalf("release = %v, want %v", err, want)
	}
	if _, err := os.Stat(marker); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("refused command was executed: %v", err)
	}
}
