package actionexec

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/supervisor"
)

// Git for review loops (DEC-104). Beacon runs only the commands built in this file, with fixed
// arguments, through the reaper, and only inside an approved loop. The one exception is the
// read-only partial-clone check at intake.

var (
	ErrGitMissing = errors.New("git executable missing")
	ErrGitUnsafe  = fmt.Errorf("git: %w", supervisor.ErrUnsafeExecutable)

	errGitUnavailable = errors.New("git unavailable")
	errGitLaunch      = errors.New("git command did not run")
	errGitHeadChanged = errors.New("HEAD changed before the git command")
	errGitTimeout     = errors.New("git command timed out")
)

// DiscoverGit searches absolute PATH entries, then the standard install locations. As for
// OpenCode (DEC-77), an unsafe candidate is never used.
func DiscoverGit(pathEnv string) (string, error) {
	var unsafe error
	for _, dir := range append(filepath.SplitList(pathEnv), "/opt/homebrew/bin", "/usr/local/bin", "/usr/bin") {
		if !filepath.IsAbs(dir) {
			continue
		}
		path := filepath.Join(dir, "git")
		resolved, err := VetGit(path)
		if err == nil {
			return resolved, nil
		}
		if unsafe == nil && errors.Is(err, ErrGitUnsafe) {
			if _, statErr := os.Lstat(path); !errors.Is(statErr, os.ErrNotExist) {
				unsafe = fmt.Errorf("%q: %w", path, err)
			}
		}
	}
	if unsafe != nil {
		return "", unsafe
	}
	return "", ErrGitMissing
}

// VetGit resolves trusted links and applies DEC-77's ownership and write checks.
func VetGit(path string) (string, error) {
	if !ValidOpenCodePath(path) {
		return "", ErrGitUnsafe
	}
	resolved, err := supervisor.ResolveTrustedExecutable(path)
	if err == nil && !ValidOpenCodePath(resolved) {
		return "", ErrGitUnsafe
	}
	if errors.Is(err, os.ErrNotExist) {
		return "", ErrGitMissing
	}
	if err != nil {
		return "", ErrGitUnsafe
	}
	return resolved, nil
}

// CheckGit repeats the checks on a resolved path before each use.
func CheckGit(path string) error {
	if path == "" {
		return ErrGitMissing
	}
	if !ValidOpenCodePath(path) {
		return ErrGitUnsafe
	}
	err := supervisor.CheckTrustedExecutable(path)
	if errors.Is(err, os.ErrNotExist) {
		return ErrGitMissing
	}
	if err != nil {
		return ErrGitUnsafe
	}
	return nil
}

// gitPrefix comes before every command: hooks and fsmonitor off, and no submodule recursion
// whatever the person's configuration says.
var gitPrefix = []string{"-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false", "-c", "submodule.recurse=false"}

// partialCloneKeys matches the canonical (lowercased) names of every key that makes a partial
// clone: extensions.partialClone, and remote.<name>.promisor or .partialclonefilter.
const partialCloneKeys = `^(extensions\.partialclone|remote\..+\.(promisor|partialclonefilter))$`

// The fixed command list. Arguments other than the fixed words come only from the approved
// statement (SHAs, the branch, the worktree path) and are checked before they get here.
func gitPartialClone() []string { return []string{"config", "--get-regexp", partialCloneKeys} }
func gitOriginURL() []string    { return []string{"config", "--get", "remote.origin.url"} }
func gitHasCommit(sha string) []string {
	return []string{"cat-file", "-e", sha + "^{commit}"}
}
func gitFetch(url, sha string) []string {
	return []string{"fetch", "--no-tags", "--no-recurse-submodules", url, sha}
}
func gitAddBuilder(path, branch, sha string) []string {
	return []string{"worktree", "add", "--no-checkout", "-b", branch, path, sha}
}
func gitAddReviewer(path, sha string) []string {
	return []string{"worktree", "add", "--no-checkout", "--detach", path, sha}
}
func gitPopulateBuilder(branch string) []string {
	return []string{"checkout", "--no-recurse-submodules", branch}
}
func gitPopulateReviewer(sha string) []string {
	return []string{"checkout", "--no-recurse-submodules", "--detach", sha}
}
func gitDetachReviewer(sha string) []string {
	return []string{"checkout", "--no-recurse-submodules", "--detach", "--overwrite-ignore", sha}
}
func gitClean() []string {
	return []string{"status", "--porcelain=v1", "--untracked-files=all", "--ignore-submodules=none"}
}

// gitFetchURL builds the fetch URL from the approved repository, never a remote name. The origin
// URL chooses only the transport: SSH for an ssh:// URL or the scp-like user@host:path form (no
// scheme, and a ':' before any '/'); HTTPS otherwise. Host, owner and repository always come
// from the statement.
func gitFetchURL(repo, origin string) string {
	origin = strings.TrimSpace(origin)
	ssh := strings.HasPrefix(strings.ToLower(origin), "ssh://")
	if !strings.Contains(origin, "://") {
		colon, slash := strings.IndexByte(origin, ':'), strings.IndexByte(origin, '/')
		ssh = colon > 0 && (slash < 0 || colon < slash)
	}
	if ssh {
		return "ssh://git@github.com/" + repo + ".git"
	}
	return "https://github.com/" + repo + ".git"
}

// validGitBranch accepts only branch names Git itself would accept and that cannot be read as
// an option, so the name is always an argument.
func validGitBranch(name string) bool {
	if name == "" || name == "HEAD" || name == "@" || strings.HasPrefix(name, "-") || strings.HasSuffix(name, "/") ||
		strings.HasSuffix(name, ".") || strings.HasSuffix(name, ".lock") || strings.Contains(name, "..") ||
		strings.Contains(name, "@{") || strings.Contains(name, "//") || strings.ContainsAny(name, " ~^:?*[\\\x7f") {
		return false
	}
	for _, part := range strings.Split(name, "/") {
		if part == "" || strings.HasPrefix(part, ".") || strings.HasSuffix(part, ".lock") {
			return false
		}
	}
	for _, r := range name {
		if r < 0x21 || r > 0x7e {
			return false
		}
	}
	return true
}

// gitResult is a finished command: its exit code and a bounded standard output.
type gitResult struct {
	code   int
	stdout []byte
}

const gitOutputLimit = 64 << 10

// gitRunner runs one command of the fixed list in a pinned directory. head is the directory's
// HEAD as Beacon read it just before; the reaper's bootstrap checks it again before exec.
type gitRunner interface {
	run(ctx context.Context, dir *supervisor.Directory, head string, args []string) (gitResult, error)
}

// reaperGit runs Git as a supervised job: its own process group, a fixed environment with no
// Beacon credentials and no inherited service variables, and a bounded time.
type reaperGit struct {
	sup     *supervisor.Supervisor
	path    string
	env     []string
	scratch string // private directory for each command's output files
	now     func() time.Time
}

func newReaperGit(sup *supervisor.Supervisor, path, home, user, state string, now func() time.Time) *reaperGit {
	env := []string{"HOME=" + home, "USER=" + user, "LOGNAME=" + user, "LANG=C", "TERM=dumb",
		"PATH=" + strings.Join([]string{filepath.Dir(path), "/usr/bin", "/bin", "/usr/sbin", "/sbin"}, ":"),
		// No prompts, no lazy fetch from a promisor remote, no optional lock writes.
		"GIT_TERMINAL_PROMPT=0", "GIT_NO_LAZY_FETCH=1", "GIT_OPTIONAL_LOCKS=0", "GCM_INTERACTIVE=never"}
	return &reaperGit{sup: sup, path: path, env: env, scratch: filepath.Join(state, "loop-git"), now: now}
}

// gitEnv adds GIT_CEILING_DIRECTORIES so Git never looks for a repository above the directory a
// command runs in: a checkout that lost its .git cannot borrow an ancestor's repository.
func gitEnv(env []string, dir string) []string {
	return append(append([]string{}, env...), "GIT_CEILING_DIRECTORIES="+filepath.Dir(dir))
}

func gitTimeout(args []string) time.Duration {
	if len(args) != 0 && args[0] == "fetch" {
		return 5 * time.Minute
	}
	return time.Minute
}

func (g *reaperGit) run(ctx context.Context, dir *supervisor.Directory, head string, args []string) (gitResult, error) {
	if CheckGit(g.path) != nil {
		return gitResult{}, errGitUnavailable
	}
	if g.sup == nil || !g.sup.Ready() || dir == nil {
		return gitResult{}, errGitLaunch
	}
	if err := approval.PrivateDir(g.scratch); err != nil {
		return gitResult{}, errGitLaunch
	}
	id, err := approval.NewJobID(g.now())
	if err != nil {
		return gitResult{}, errGitLaunch
	}
	const flags = os.O_RDWR | os.O_CREATE | os.O_EXCL
	var files [2]*os.File
	for i, name := range []string{id + ".out", id + ".err"} {
		path := filepath.Join(g.scratch, name)
		if files[i], err = approval.OpenPrivate(path, flags); err != nil {
			for _, f := range files[:i] {
				f.Close()
			}
			return gitResult{}, errGitLaunch
		}
		_ = os.Remove(path) // the descriptors are enough; nothing is left behind
	}
	output := &supervisor.OutputFiles{Stdout: files[0], Stderr: files[1]}
	defer output.Close()
	pin, err := dir.Dup()
	if err != nil {
		return gitResult{}, errGitLaunch
	}
	r, err := g.sup.PrepareRun(id, supervisor.Command{Path: g.path, Args: append(append([]string{}, gitPrefix...), args...),
		Env: gitEnv(g.env, dir.Path), CheckExecutable: true, Dir: pin, Branch: head, Output: output})
	_ = pin.Close()
	if err != nil {
		if errors.Is(err, supervisor.ErrCheckoutChanged) {
			return gitResult{}, errGitHeadChanged
		}
		return gitResult{}, errGitLaunch
	}
	if err := r.Release(); err != nil {
		_ = r.Stop()
		switch {
		case errors.Is(err, supervisor.ErrCheckoutChanged):
			return gitResult{}, errGitHeadChanged
		case errors.Is(err, supervisor.ErrUnsafeExecutable):
			return gitResult{}, errGitUnavailable
		}
		return gitResult{}, errGitLaunch
	}
	timer := time.NewTimer(gitTimeout(args))
	defer timer.Stop()
	select {
	case <-r.LeaderDone():
	case <-ctx.Done():
		_ = r.Stop()
		return gitResult{}, ctx.Err()
	case <-timer.C:
		_ = r.StopWithReason("timeout")
		return gitResult{}, errGitTimeout
	}
	exit, _ := r.LeaderExit()
	cleanup := time.NewTimer(30 * time.Second)
	defer cleanup.Stop()
	select {
	case <-r.Done():
	case <-cleanup.C:
		return gitResult{}, errGitLaunch // the tree did not end; do not trust the outcome
	}
	if exit.Reason != "" || !r.CleanupConfirmed() {
		return gitResult{}, errGitLaunch
	}
	out, err := io.ReadAll(io.NewSectionReader(files[0], 0, gitOutputLimit+1))
	if err != nil || len(out) > gitOutputLimit {
		return gitResult{}, errGitLaunch
	}
	return gitResult{code: exit.Code, stdout: out}, nil
}
