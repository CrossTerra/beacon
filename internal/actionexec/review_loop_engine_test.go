package actionexec

import (
	"bytes"
	"context"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/keychain"
	"github.com/CrossTerra/beacon/internal/supervisor"
)

// execGit runs the fixed commands with the real Git, in a hermetic environment, instead of through
// the reaper, and records every call. before can answer a call instead of Git.
type execGit struct {
	t      *testing.T
	path   string
	home   string
	mu     sync.Mutex
	calls  []gitCall
	before func(gitCall) (gitResult, bool)
}

type gitCall struct {
	dir  string
	args []string
}

func (c gitCall) String() string { return strings.Join(c.args, " ") }

func (g *execGit) run(ctx context.Context, dir *supervisor.Directory, head string, args []string) (gitResult, error) {
	call := gitCall{dir: dir.Path, args: slices.Clone(args)}
	g.mu.Lock()
	g.calls = append(g.calls, call)
	hook := g.before
	g.mu.Unlock()
	if hook != nil {
		if res, ok := hook(call); ok {
			return res, nil
		}
	}
	// The reaper's bootstrap refuses to exec when HEAD no longer matches what Beacon read.
	if now, err := dir.Branch(); err != nil || now != head {
		return gitResult{}, errGitHeadChanged
	}
	cmd := exec.CommandContext(ctx, g.path, append(slices.Clone(gitPrefix), args...)...)
	cmd.Dir = dir.Path
	cmd.Env = gitEnv([]string{"HOME=" + g.home, "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=" + os.DevNull, "GIT_TERMINAL_PROMPT=0",
		"GIT_NO_LAZY_FETCH=1", "GIT_OPTIONAL_LOCKS=0", "LANG=C", "PATH=/usr/bin:/bin"}, dir.Path)
	var out bytes.Buffer
	cmd.Stdout = &out
	err := cmd.Run()
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		return gitResult{code: exit.ExitCode(), stdout: out.Bytes()}, nil
	}
	if err != nil {
		return gitResult{}, errGitLaunch
	}
	return gitResult{stdout: out.Bytes()}, nil
}

func (g *execGit) recorded() []gitCall {
	g.mu.Lock()
	defer g.mu.Unlock()
	return slices.Clone(g.calls)
}

func (g *execGit) reset() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.calls = nil
}

func (g *execGit) answer(hook func(gitCall) (gitResult, bool)) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.before = hook
}

func (f *loopFixture) gitOut(cwd string, args ...string) string {
	f.t.Helper()
	cmd := exec.CommandContext(f.t.Context(), f.gitPath, append([]string{"-c", "user.name=Fixture", "-c", "user.email=fixture@example.test"}, args...)...)
	cmd.Dir = cwd
	cmd.Env = []string{"HOME=" + f.home, "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=" + os.DevNull}
	out, err := cmd.CombinedOutput()
	if err != nil {
		f.t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

func (f *loopFixture) headSHA() string { return f.gitOut(f.checkout, "rev-parse", "HEAD") }

// enable opens a journal and turns the engine on, with fake time for waits and fake OpenCode.
func (f *loopFixture) enable() *approval.Journal {
	f.t.Helper()
	j, err := approval.OpenJournal(filepath.Join(f.t.TempDir(), "state"), f.clock(), "")
	checkWorktreeFixture(f.t, err)
	f.t.Cleanup(func() { j.Close() })
	f.engine(j)
	return j
}

// engine turns the engine on over j, as a restarted service does.
func (f *loopFixture) engine(j *approval.Journal) {
	f.runs.journal = j
	f.h.engine(j, f.git)
	f.h.loop.wait = func(ctx context.Context, d time.Duration) bool {
		f.mu.Lock()
		f.now = f.now.Add(d)
		f.mu.Unlock()
		return ctx.Err() == nil
	}
	f.h.loop.launch = func(_ context.Context, v approval.View) error { return f.launch(j, v) }
}

// fakeRun is what fake OpenCode does with one launch: its final message, or a failure code, and
// whether OpenCode named a provider refusal.
type fakeRun struct {
	message string
	fail    string
	refused bool
}

// launch is fake OpenCode behind the run handler: it claims the permit, confirms the launch, runs
// the fixture's answer, hands the outcome to the loop's read as the monitor does, records it and
// frees the directory.
func (f *loopFixture) launch(j *approval.Journal, v approval.View) error {
	if _, err := j.ClaimRunDispatch(v.ID, 4242, f.clock()); err != nil {
		return err
	}
	checkWorktreeFixture(f.t, j.SetResult(v.ID, approval.Result{ConfirmedBy: "reply"}, f.clock()))
	checkWorktreeFixture(f.t, j.RecordRunner(v.ID, approval.RunnerEvent{Kind: approval.RunnerWorking}, f.clock()))
	f.mu.Lock()
	f.launched = append(f.launched, v)
	answer := f.opencode
	f.mu.Unlock()
	if answer == nil {
		answer = f.defaultRun
	}
	run := answer(v)
	event := approval.RunnerEvent{Kind: approval.RunnerFinished, Text: capReport(run.message)}
	if run.fail != "" {
		event = approval.RunnerEvent{Kind: approval.RunnerFailed, Error: run.fail}
	}
	if event.Text == "" && run.fail == "" {
		event.Text = "The run ended without a final message."
	}
	event = f.runs.finish(v.ID, event, run.message, run.refused)
	checkWorktreeFixture(f.t, j.RecordRunner(v.ID, event, f.clock()))
	f.runs.mu.Lock()
	for id, c := range f.runs.claims {
		if c.id == v.ID {
			delete(f.runs.claims, id) // the monitor frees the directory before the run is closed
		}
	}
	f.runs.mu.Unlock()
	checkWorktreeFixture(f.t, j.RecordRunner(v.ID, approval.RunnerEvent{Kind: approval.RunnerClosed}, f.clock()))
	return nil
}

// defaultRun builds by committing in the builder worktree and pushing, and reviews by approving
// the head the reviewer worktree is at.
func (f *loopFixture) defaultRun(v approval.View) fakeRun {
	if v.Params["model"] == loopReviewerModel {
		name, _ := v.Params["worktree"].(string)
		return fakeRun{message: "APPROVE " + f.gitOut(filepath.Join(f.root, name), "rev-parse", "HEAD") + "\nLooks right."}
	}
	return fakeRun{message: "Pushed " + f.push()}
}

// push commits in the builder worktree and moves the fake GitHub branch to it.
func (f *loopFixture) push() string {
	f.t.Helper()
	builder := filepath.Join(f.root, "loop-builder")
	f.mu.Lock()
	n := len(f.launched)
	f.mu.Unlock()
	name := "change-" + strconv.Itoa(n)
	checkWorktreeFixture(f.t, os.WriteFile(filepath.Join(builder, name), []byte(name+"\n"), 0o600))
	f.gitOut(builder, "add", name)
	f.gitOut(builder, "commit", "-q", "-m", name)
	head := f.gitOut(builder, "rev-parse", "HEAD")
	f.mu.Lock()
	f.remote = head
	f.mu.Unlock()
	return head
}

// approve records and approves a loop with builder.create_at at the checkout's HEAD, and hands the
// engine the write token the assertion unlocked.
func (f *loopFixture) approve(j *approval.Journal, change func(approval.Object)) (approval.Proposal, int64) {
	f.t.Helper()
	params := loopStatement()
	params["builder"].(approval.Object)["create_at"] = f.headSHA()
	if change != nil {
		change(params)
	}
	p, err := j.Add(approval.Request{Type: approval.ReviewLoop, Params: params, Reason: "r", Agent: "fixture"}, approval.PeerLabel{}, f.clock())
	checkWorktreeFixture(f.t, err)
	resolved, err := f.h.Resolve(f.t.Context(), p)
	checkWorktreeFixture(f.t, err)
	fr, err := resolved.FreezeLoop(p, "", "")
	checkWorktreeFixture(f.t, err)
	write, err := f.h.Unlock(&fr, make([]byte, 32))
	checkWorktreeFixture(f.t, err)
	defer write.Clear()
	checkWorktreeFixture(f.t, j.ApproveAll([]approval.Frozen{fr}, []byte("fixture-assertion"), nil, f.clock()))
	f.h.loop.holdToken(f.t.Context(), p.ID, write, f.view(j, p.ID).ExpiresAt.Sub(f.clock()))
	return f.view(j, p.ID).Proposal, f.view(j, p.ID).Frozen.Version
}

func (f *loopFixture) view(j *approval.Journal, id string) approval.View {
	f.t.Helper()
	v, _, err := j.Get(id, f.clock())
	checkWorktreeFixture(f.t, err)
	return v
}

func (f *loopFixture) advance(id string) {
	f.t.Helper()
	checkWorktreeFixture(f.t, f.h.Advance(f.t.Context(), id))
}

func commands(calls []gitCall) []string {
	out := make([]string, 0, len(calls))
	for _, c := range calls {
		out = append(out, c.args[0])
	}
	return out
}

func hasCommand(calls []gitCall, name string) bool {
	return slices.ContainsFunc(calls, func(c gitCall) bool { return c.args[0] == name })
}

func TestReviewLoopWorktreeCreate(t *testing.T) {
	f := newLoopFixture(t)
	j := f.enable()
	sha := f.commit("README")
	loop, _ := f.approve(j, func(o approval.Object) {
		o["reviewer"].(approval.Object)["worktree"] = "loop-reviewer-2"
		o["reviewer"].(approval.Object)["create_at"] = sha
	})
	// At the first build launch, prepare has created and recorded both worktrees.
	checked := false
	f.opencode = func(run approval.View) fakeRun {
		if checked {
			return f.defaultRun(run)
		}
		checked = true
		v := f.view(j, loop.ID)
		if v.LoopState.Phase != "build" || v.LoopState.Head != sha {
			t.Fatalf("at the build: %+v", v.LoopState)
		}
		for role, want := range map[string]string{"builder": "feature/loop", "reviewer": "detached:" + sha} {
			name, _ := approval.ReviewLoopWorktree(v.Frozen.Params, role)
			pin, err := supervisor.PinWorktree(f.checkout, f.root, name)
			checkWorktreeFixture(t, err)
			head, err := pin.Branch()
			if err != nil || head != want || v.LoopState.Worktrees[role] != (approval.LoopWorktree{State: "created", Identity: checkoutID(pin)}) {
				t.Fatalf("%s: HEAD %q, recorded %+v", role, head, v.LoopState.Worktrees[role])
			}
			if role == "builder" {
				if tip, ok, err := pin.BranchCommit("feature/loop"); err != nil || !ok || tip != sha {
					t.Fatalf("builder branch tip %q %v %v", tip, ok, err)
				}
			}
			pin.Close()
			if _, err := os.Stat(filepath.Join(f.root, name, "README")); err != nil {
				t.Fatalf("%s worktree not populated: %v", role, err)
			}
		}
		return f.defaultRun(run)
	}
	f.advance(loop.ID)
	if v := f.view(j, loop.ID); !checked || v.Status != approval.LoopRunning || v.LoopState.Waiting != approval.LoopWaitingMerge {
		t.Fatalf("after the rounds: %s %+v", v.Status, v.LoopState)
	}
	calls := f.git.recorded()
	if hasCommand(calls, "fetch") {
		t.Fatal("fetched a commit the checkout already had")
	}
	if n := len(f.writes); n != 0 {
		t.Fatalf("GitHub writes: %v", f.writes)
	}
	// Advancing again finds the waiting state and runs no Git.
	f.git.reset()
	f.advance(loop.ID)
	if calls := f.git.recorded(); len(calls) != 0 {
		t.Fatalf("a held loop ran %v", commands(calls))
	}
}

// Every Git command is one of the fixed list with fixed arguments, behind Beacon's prefix, and
// no submodule is entered even when the person's configuration asks for recursion.
func TestReviewLoopGitAllowlist(t *testing.T) {
	f := newLoopFixture(t)
	j := f.enable()
	f.gitOut(f.checkout, "config", "submodule.recurse", "true")
	hooks := filepath.Join(f.checkout, ".git", "hooks")
	marker := filepath.Join(f.home, "hook-ran")
	checkWorktreeFixture(t, os.MkdirAll(hooks, 0o700))
	for _, hook := range []string{"post-checkout"} {
		checkWorktreeFixture(t, os.WriteFile(filepath.Join(hooks, hook), []byte("#!/bin/sh\ntouch "+marker+"\n"), 0o700))
	}
	loop, _ := f.approve(j, nil)
	f.advance(loop.ID)
	r := f.run(j, loop.ID)
	second := f.commit("second")
	hold, stop, err := r.detachReviewer(t.Context(), second)
	if err != nil || stop.stopped() {
		t.Fatalf("detach: %v %v", stop, err)
	}
	hold.release()
	sha := `[0-9a-f]{40}`
	path := regexp.QuoteMeta(f.root) + `/loop-(builder|reviewer)`
	allowed := []*regexp.Regexp{}
	for _, p := range []string{
		`config --get-regexp ` + regexp.QuoteMeta(partialCloneKeys),
		`config --get remote\.origin\.url`,
		`cat-file -e ` + sha + `\^\{commit\}`,
		`fetch --no-tags --no-recurse-submodules (https|ssh)://(git@)?github\.com/Acme/Project\.git ` + sha,
		`worktree add --no-checkout -b feature/loop ` + path + ` ` + sha,
		`worktree add --no-checkout --detach ` + path + ` ` + sha,
		`checkout --no-recurse-submodules feature/loop`,
		`checkout --no-recurse-submodules --detach ` + sha,
		`checkout --no-recurse-submodules --detach --overwrite-ignore ` + sha,
		`status --porcelain=v1 --untracked-files=all --ignore-submodules=none`,
	} {
		allowed = append(allowed, regexp.MustCompile(`^`+p+`$`))
	}
	calls := f.git.recorded()
	if len(calls) == 0 {
		t.Fatal("no Git ran")
	}
	for _, c := range calls {
		if !slices.ContainsFunc(allowed, func(re *regexp.Regexp) bool { return re.MatchString(c.String()) }) {
			t.Errorf("not on the fixed list: git %s", c)
		}
		if c.args[0] == "checkout" && !slices.Contains(c.args, "--no-recurse-submodules") || c.args[0] == "submodule" {
			t.Errorf("a checkout may recurse: git %s", c)
		}
	}
	if !slices.Equal(gitPrefix, []string{"-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false", "-c", "submodule.recurse=false"}) {
		t.Fatalf("prefix: %v", gitPrefix)
	}
	if _, err := os.Stat(marker); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("a Git hook ran")
	}
}

// run builds the engine's view of a running loop, for the Git steps before a review.
func (f *loopFixture) run(j *approval.Journal, id string) *loopRun {
	f.t.Helper()
	v := f.view(j, id)
	target, err := f.runs.target(approval.Object{"checkout": v.Frozen.Params["checkout"]})
	checkWorktreeFixture(f.t, err)
	return &loopRun{h: f.h, e: f.h.loop, id: id, grant: v.Frozen.Version, f: v.Frozen, state: v.LoopState, checkout: target.checkout}
}

// commit adds a commit on the checkout's current branch and returns it; the reviewer has not seen it.
func (f *loopFixture) commit(name string) string {
	f.t.Helper()
	checkWorktreeFixture(f.t, os.WriteFile(filepath.Join(f.checkout, name), []byte(name+"\n"), 0o600))
	f.gitOut(f.checkout, "add", name)
	f.gitOut(f.checkout, "commit", "-m", name)
	return f.headSHA()
}

// A remote with a commit the checkout lacks, reached only through the person's URL rewrite.
func (f *loopFixture) remoteCommit() (remote, sha string) {
	f.t.Helper()
	remote = filepath.Join(f.home, "remote")
	f.gitOut(f.home, "clone", "-q", f.checkout, remote)
	checkWorktreeFixture(f.t, os.WriteFile(filepath.Join(remote, "remote-only"), []byte("x\n"), 0o600))
	f.gitOut(remote, "add", "remote-only")
	f.gitOut(remote, "commit", "-m", "remote only")
	return remote, f.gitOut(remote, "rev-parse", "HEAD")
}

func TestReviewLoopFetchUsesApprovedURL(t *testing.T) {
	for _, tc := range []struct{ name, origin, want string }{
		{"https origin", "https://github.com/acme/project.git", "https://github.com/Acme/Project.git"},
		{"ssh URL origin", "ssh://git@github.com/acme/project.git", "ssh://git@github.com/Acme/Project.git"},
		{"scp-like origin", "git@github.com:acme/project.git", "ssh://git@github.com/Acme/Project.git"},
		{"rewritten origin host", "https://mirror.example/someone/else.git", "https://github.com/Acme/Project.git"},
		{"no origin", "", "https://github.com/Acme/Project.git"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newLoopFixture(t)
			j := f.enable()
			remote, sha := f.remoteCommit()
			if tc.origin != "" {
				f.gitOut(f.checkout, "remote", "add", "origin", tc.origin)
			}
			// The person's own rewrite applies to the approved URL, as it would to their fetch.
			f.gitOut(f.checkout, "config", "url."+remote+".insteadOf", tc.want)
			loop, _ := f.approve(j, func(o approval.Object) { o["builder"].(approval.Object)["create_at"] = sha })
			f.advance(loop.ID)
			var fetches []string
			for _, c := range f.git.recorded() {
				if c.args[0] == "fetch" {
					fetches = append(fetches, c.String())
				}
			}
			if !slices.Equal(fetches, []string{"fetch --no-tags --no-recurse-submodules " + tc.want + " " + sha}) {
				t.Fatalf("fetches: %v", fetches)
			}
			if s := f.view(j, loop.ID).LoopState; s.Worktrees["builder"].State != "created" {
				t.Fatalf("worktree not created from the fetched commit: %+v", s)
			}
		})
	}
	t.Run("pure", func(t *testing.T) {
		for origin, want := range map[string]string{
			"git@github.com:acme/project.git":     "ssh://git@github.com/o/r.git",
			"ssh://git@github.com:22/acme/x.git":  "ssh://git@github.com/o/r.git",
			"SSH://github.com/acme/x":             "ssh://git@github.com/o/r.git",
			"https://github.com/acme/x.git":       "https://github.com/o/r.git",
			"/srv/git/acme.git":                   "https://github.com/o/r.git",
			"file:///srv/git/acme.git":            "https://github.com/o/r.git",
			"github.com/acme:x":                   "https://github.com/o/r.git",
			"host:path\n":                         "ssh://git@github.com/o/r.git",
			"https://evil.example:443/acme/x.git": "https://github.com/o/r.git",
		} {
			if got := gitFetchURL("o/r", origin); got != want {
				t.Errorf("%q: %s", origin, got)
			}
		}
	})
}

func TestReviewLoopPartialCloneRefused(t *testing.T) {
	for _, key := range [][2]string{
		{"extensions.partialClone", "origin"},
		{"remote.origin.promisor", "true"},
		{"remote.origin.partialclonefilter", "blob:none"},
		{"remote.Other.Name.promisor", "false"},
	} {
		t.Run(key[0], func(t *testing.T) {
			f := newLoopFixture(t)
			j := f.enable()
			r := approval.Request{Type: approval.ReviewLoop, Params: loopStatement(), Reason: "r", Agent: "fixture"}
			f.gitOut(f.checkout, "config", key[0], key[1])
			if err := f.h.CheckIntake(t.Context(), r); refusalCode(err) != "partial_clone_unsupported" {
				t.Fatalf("intake: %v", err)
			}
			f.gitOut(f.checkout, "config", "--unset", key[0])
			loop, _ := f.approve(j, nil)
			f.gitOut(f.checkout, "config", key[0], key[1])
			// On resume, the check before the next Git command stops the loop.
			f.git.reset()
			f.advance(loop.ID)
			v := f.view(j, loop.ID)
			if v.Status != approval.LoopEnded || v.LoopState.Reason != "partial_clone_unsupported" {
				t.Fatalf("resumed loop: %s %+v", v.Status, v.LoopState)
			}
			if calls := f.git.recorded(); len(calls) != 1 || calls[0].args[0] != "config" {
				t.Fatalf("Git after the check: %v", commands(calls))
			}
		})
	}
}

// A branch-specific includeIf that enables a promisor remote only in the new worktree stops the
// loop before the worktree is populated, with no fetch.
func TestReviewLoopNewWorktreeConfigChecked(t *testing.T) {
	f := newLoopFixture(t)
	j := f.enable()
	f.commit("README")
	include := filepath.Join(f.home, "promisor.gitconfig")
	checkWorktreeFixture(t, os.WriteFile(include, []byte("[remote \"origin\"]\n\tpromisor = true\n"), 0o600))
	f.gitOut(f.checkout, "config", "includeIf.onbranch:feature/loop.path", include)
	loop, _ := f.approve(j, nil)
	f.advance(loop.ID)
	v := f.view(j, loop.ID)
	if v.Status != approval.LoopEnded || v.LoopState.Reason != "partial_clone_unsupported" {
		t.Fatalf("loop: %s %+v", v.Status, v.LoopState)
	}
	calls := f.git.recorded()
	if hasCommand(calls, "fetch") || hasCommand(calls, "checkout") {
		t.Fatalf("Git ran past the check: %v", commands(calls))
	}
	if _, err := os.Stat(filepath.Join(f.root, "loop-builder", "README")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("the new worktree was populated")
	}
	if w := v.LoopState.Worktrees["builder"]; w.State != "creating" {
		t.Fatalf("recorded %+v", w)
	}
}

// Only the intake config read runs before approval: freeze and approval run no Git.
func TestNoGitOutsideLoop(t *testing.T) {
	f := newLoopFixture(t)
	j := f.enable()
	r := approval.Request{Type: approval.ReviewLoop, Params: loopStatement(), Reason: "r", Agent: "fixture"}
	r.Params["builder"].(approval.Object)["create_at"] = f.headSHA()
	checkWorktreeFixture(t, f.h.CheckIntake(t.Context(), r))
	if calls := f.git.recorded(); len(calls) != 1 || calls[0].String() != "config --get-regexp "+partialCloneKeys || calls[0].dir != f.checkout {
		t.Fatalf("intake ran %v", calls)
	}
	f.git.reset()
	loop, _ := f.approve(j, nil)
	if calls := f.git.recorded(); len(calls) != 0 {
		t.Fatalf("freeze or approval ran %v", commands(calls))
	}
	f.advance(loop.ID)
	if len(f.git.recorded()) == 0 {
		t.Fatal("the approved loop ran no Git")
	}
	// No other production code builds a Git command or runs git.
	scanned := 0
	for _, root := range []string{"../../internal", "../../cmd"} {
		err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return err
			}
			scanned++
			file, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
			if err != nil {
				return err
			}
			ast.Inspect(file, func(n ast.Node) bool {
				if call, ok := n.(*ast.CallExpr); ok {
					// No exec of git anywhere: the loop's Git goes through the reaper.
					if sel, ok := call.Fun.(*ast.SelectorExpr); ok && (sel.Sel.Name == "Command" || sel.Sel.Name == "CommandContext") {
						for _, arg := range call.Args {
							if lit, ok := arg.(*ast.BasicLit); ok {
								value, _ := strconv.Unquote(lit.Value)
								if value == "git" || strings.HasSuffix(value, "/git") {
									t.Errorf("%s execs git", path)
								}
							}
						}
					}
				}
				lit, ok := n.(*ast.BasicLit)
				if !ok || lit.Kind != token.STRING || filepath.Base(path) == "loop_git.go" {
					return true
				}
				value, _ := strconv.Unquote(lit.Value)
				for _, word := range []string{"cat-file", "--get-regexp", "--no-checkout", "--porcelain=v1", "core.hooksPath=/dev/null", "--overwrite-ignore", "--no-recurse-submodules"} {
					if value == word {
						t.Errorf("%s builds a Git command (%s)", path, word)
					}
				}
				return true
			})
			return nil
		})
		checkWorktreeFixture(t, err)
	}
	if scanned < 100 {
		t.Fatalf("scanned only %d files", scanned)
	}
}

func TestGitVetting(t *testing.T) {
	// Like the OpenCode fixture, stay under the package directory: a shared temporary root
	// such as Linux's /tmp is world-writable and would never pass the checks.
	cwd, err := os.Getwd()
	checkWorktreeFixture(t, err)
	cwd, err = filepath.EvalSymlinks(cwd)
	checkWorktreeFixture(t, err)
	dir, err := os.MkdirTemp(cwd, ".git-vetting-fixture-")
	checkWorktreeFixture(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	bin := filepath.Join(dir, "bin")
	checkWorktreeFixture(t, os.Mkdir(bin, 0o700))
	git := filepath.Join(bin, "git")
	if _, err := VetGit(git); !errors.Is(err, ErrGitMissing) {
		t.Fatalf("missing: %v", err)
	}
	checkWorktreeFixture(t, os.WriteFile(git, []byte("#!/bin/sh\n"), 0o700))
	if got, err := VetGit(git); err != nil || got != git {
		t.Fatalf("vetted: %q %v", got, err)
	}
	if got, err := DiscoverGit(bin); err != nil || got != git {
		t.Fatalf("discovered: %q %v", got, err)
	}
	link := filepath.Join(dir, "git-link")
	checkWorktreeFixture(t, os.Symlink(git, link))
	if got, err := VetGit(link); err != nil || got != git {
		t.Fatalf("a trusted link resolves: %q %v", got, err)
	}
	checkWorktreeFixture(t, os.Chmod(git, 0o722))
	if _, err := VetGit(git); !errors.Is(err, ErrGitUnsafe) {
		t.Fatalf("group- and world-writable: %v", err)
	}
	if err := CheckGit(git); !errors.Is(err, ErrGitUnsafe) {
		t.Fatalf("before use: %v", err)
	}
	checkWorktreeFixture(t, os.Chmod(git, 0o700))
	checkWorktreeFixture(t, os.Chmod(bin, 0o777))
	if err := CheckGit(git); !errors.Is(err, ErrGitUnsafe) {
		t.Fatalf("world-writable directory: %v", err)
	}
	checkWorktreeFixture(t, os.Chmod(bin, 0o700))
	if _, err := VetGit("relative/git"); !errors.Is(err, ErrGitUnsafe) {
		t.Fatal("a relative path was vetted")
	}
	if err := CheckGit(""); !errors.Is(err, ErrGitMissing) {
		t.Fatal("no Git passed")
	}
	// Intake and freeze refuse a loop when Git is missing or unsafe.
	f := newLoopFixture(t)
	for _, path := range []string{"", git + "-missing"} {
		f.runs.settings.Git = path
		r := approval.Request{Type: approval.ReviewLoop, Params: loopStatement(), Reason: "r", Agent: "fixture"}
		if err := f.h.CheckIntake(t.Context(), r); refusalCode(err) != "git_unavailable" {
			t.Fatalf("intake with git %q: %v", path, err)
		}
		if _, err := f.h.Resolve(t.Context(), f.proposal(nil)); refusalCode(err) != "git_unavailable" {
			t.Fatalf("freeze with git %q: %v", path, err)
		}
	}
	f.runs.settings.Git = f.gitPath
	f.h.intakeGit = nil
	r := approval.Request{Type: approval.ReviewLoop, Params: loopStatement(), Reason: "r", Agent: "fixture"}
	if err := f.h.CheckIntake(t.Context(), r); refusalCode(err) != "git_unavailable" {
		t.Fatalf("intake without a Git runner: %v", err)
	}
	// The builder branch must be new, and a name Git cannot read as an option.
	f.h.intakeGit = f.git
	f.gitOut(f.checkout, "branch", "feature/loop")
	if err := f.h.CheckIntake(t.Context(), r); refusalCode(err) != "worktree_branch_exists" {
		t.Fatalf("existing branch: %v", err)
	}
	for _, name := range []string{"-x", "a..b", "a/.b", "x.lock", "a b", "a@{1}", "HEAD", "a//b", "a/"} {
		if validGitBranch(name) {
			t.Errorf("accepted branch %q", name)
		}
	}
}

func TestReviewLoopReviewerWorktreeDirty(t *testing.T) {
	f := newLoopFixture(t)
	j := f.enable()
	loop, _ := f.approve(j, nil)
	f.advance(loop.ID)
	reviewer := filepath.Join(f.root, "loop-reviewer")
	checkWorktreeFixture(t, os.MkdirAll(filepath.Join(f.checkout, ".git", "info"), 0o700))
	checkWorktreeFixture(t, os.WriteFile(filepath.Join(f.checkout, ".git", "info", "exclude"), []byte("ignored.txt\n"), 0o600))
	checkWorktreeFixture(t, os.WriteFile(filepath.Join(reviewer, "ignored.txt"), []byte("ignored\n"), 0o600))
	second := f.commit("second")
	r := f.run(j, loop.ID)
	// Ignored files do not count: the clean reviewer detaches.
	hold, stop, err := r.detachReviewer(t.Context(), second)
	if err != nil || stop.stopped() {
		t.Fatalf("ignored file: %v %v", stop, err)
	}
	hold.release()
	third := f.commit("third")
	checkWorktreeFixture(t, os.WriteFile(filepath.Join(reviewer, "untracked.txt"), []byte("left\n"), 0o600))
	f.git.reset()
	_, stop, err = r.detachReviewer(t.Context(), third)
	if err != nil || stop.reason != "reviewer_worktree_dirty" {
		t.Fatalf("dirty: %v %v", stop, err)
	}
	if hasCommand(f.git.recorded(), "checkout") {
		t.Fatal("a dirty reviewer worktree was checked out")
	}
	if b, err := os.ReadFile(filepath.Join(reviewer, "untracked.txt")); err != nil || string(b) != "left\n" {
		t.Fatal("the dirty worktree was changed")
	}
	if head := f.gitOut(reviewer, "rev-parse", "HEAD"); head != second {
		t.Fatalf("reviewer moved to %s", head)
	}
	pin, err := r.pinWorktree("loop-reviewer")
	checkWorktreeFixture(t, err)
	defer pin.Close()
	release, err := f.runs.claimDirectory(pin, "apr_other")
	if err != nil {
		t.Fatalf("a stopped detach kept the claim: %v", err)
	}
	release()
}

// The reviewer's directory claim is taken before the first clean check and held through the
// detach at H; no other run can start in that directory in between, and HEAD other than
// detached H after the checkout stops.
func TestReviewLoopReviewerReservationHeld(t *testing.T) {
	f := newLoopFixture(t)
	j := f.enable()
	loop, _ := f.approve(j, nil)
	f.advance(loop.ID)
	r := f.run(j, loop.ID)
	reviewer := filepath.Join(f.root, "loop-reviewer")
	previous := f.gitOut(reviewer, "rev-parse", "HEAD")
	head := f.commit("second")
	pin, err := r.pinWorktree("loop-reviewer")
	checkWorktreeFixture(t, err)
	defer pin.Close()
	var refusedDuring []string
	f.git.answer(func(c gitCall) (gitResult, bool) {
		if c.dir == reviewer {
			if _, err := f.runs.claimDirectory(pin, "apr_other"); refusalCode(err) != "checkout_busy" {
				t.Errorf("another run could claim the reviewer during %s: %v", c, err)
			}
			refusedDuring = append(refusedDuring, c.args[0])
		}
		return gitResult{}, false
	})
	hold, stop, err := r.detachReviewer(t.Context(), head)
	f.git.answer(nil)
	if err != nil || stop.stopped() || hold == nil {
		t.Fatalf("detach: %v %v", stop, err)
	}
	// The reviewer's own partial-clone check comes first, already under the claim.
	if !slices.Equal(refusedDuring, []string{"config", "status", "config", "checkout", "config", "status"}) {
		t.Fatalf("claim checked during %v", refusedDuring)
	}
	if got := f.gitOut(reviewer, "rev-parse", "HEAD"); got != head || got == previous {
		t.Fatalf("reviewer at %s, want %s", got, head)
	}
	if b, err := pin.Branch(); err != nil || b != "detached:"+head {
		t.Fatalf("HEAD %q %v", b, err)
	}
	if _, err := f.runs.claimDirectory(pin, "apr_other"); refusalCode(err) != "checkout_busy" {
		t.Fatalf("the claim was released after the detach: %v", err)
	}
	checkWorktreeFixture(t, f.h.Cancel(loop.ID))
	release, err := f.runs.claimDirectory(pin, "apr_other")
	if err != nil {
		t.Fatalf("Cancel loop kept the reviewer claim: %v", err)
	}
	release()

	// A checkout that leaves HEAD elsewhere stops the loop's review steps with worktree_failed.
	g := newLoopFixture(t)
	j = g.enable()
	loop, _ = g.approve(j, nil)
	g.advance(loop.ID)
	r = g.run(j, loop.ID)
	head = g.commit("second")
	g.git.answer(func(c gitCall) (gitResult, bool) {
		return gitResult{}, c.args[0] == "checkout" && slices.Contains(c.args, "--overwrite-ignore")
	})
	if _, stop, err := r.detachReviewer(t.Context(), head); err != nil || stop.reason != "worktree_failed" {
		t.Fatalf("HEAD not at H: %v %v", stop, err)
	}
}

func TestReviewLoopIdentitySubstitutionStops(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*loopFixture)
		reason string
	}{
		{"repository", func(f *loopFixture) { f.repoNode = "R_kgDOReplaced" }, "identity_changed"},
		{"pull request", func(f *loopFixture) { f.prNode = "PR_kwDOReplaced" }, "identity_changed"},
		{"account", func(f *loopFixture) { f.userID = 124 }, "identity_changed"},
		{"origin", func(f *loopFixture) { f.h.github.h.binding.Origin = "https://ghe.example.test/api/v3" }, "identity_changed"},
		{"write account", func(f *loopFixture) { f.h.github.h.user = 125; f.userID = 125 }, "identity_changed"},
		{"closed pull request", func(f *loopFixture) { f.prState = "closed" }, "pr_closed"},
		{"draft conversion", func(f *loopFixture) { f.draft = true }, "pr_draft"},
		{"checkout", func(f *loopFixture) {
			checkWorktreeFixture(f.t, os.Rename(f.checkout, f.checkout+"-moved"))
			f.gitOut(f.home, "init", "-q", f.checkout)
		}, "identity_changed"},
		{"worktree", func(f *loopFixture) {
			checkWorktreeFixture(f.t, os.Rename(filepath.Join(f.root, "loop-reviewer"), filepath.Join(f.home, "old-reviewer")))
			f.gitOut(f.checkout, "worktree", "prune")
			f.gitOut(f.checkout, "worktree", "add", "-q", "--detach", filepath.Join(f.root, "loop-reviewer"))
		}, "identity_changed"},
	} {
		t.Run(tc.name+" at dispatch", func(t *testing.T) {
			f := newLoopFixture(t)
			j := f.enable()
			loop, _ := f.approve(j, nil)
			f.git.reset()
			tc.change(f)
			f.advance(loop.ID)
			v := f.view(j, loop.ID)
			if v.Status != approval.LoopEnded || v.LoopState.Reason != tc.reason {
				t.Fatalf("loop: %s %+v", v.Status, v.LoopState)
			}
			if calls := f.git.recorded(); len(calls) != 0 {
				t.Fatalf("Git ran before the check: %v", commands(calls))
			}
		})
	}
	t.Run("created worktree at dispatch", func(t *testing.T) {
		f := newLoopFixture(t)
		j := f.enable()
		loop, _ := f.approve(j, nil)
		f.advance(loop.ID)
		checkWorktreeFixture(t, os.Rename(filepath.Join(f.root, "loop-builder"), filepath.Join(f.home, "old-builder")))
		f.gitOut(f.checkout, "worktree", "prune")
		f.gitOut(f.checkout, "worktree", "add", "-q", "--detach", filepath.Join(f.root, "loop-builder"))
		r := f.run(j, loop.ID)
		f.git.reset()
		if _, stop, err := r.detachReviewer(t.Context(), f.headSHA()); err != nil || stop.reason != "identity_changed" {
			t.Fatalf("repointed builder: %v %v", stop, err)
		}
		if calls := f.git.recorded(); len(calls) != 0 {
			t.Fatalf("Git ran: %v", commands(calls))
		}
	})
	t.Run("at reapproval", func(t *testing.T) {
		f := newLoopFixture(t)
		dir := filepath.Join(t.TempDir(), "state")
		j, err := approval.OpenJournal(dir, f.clock(), "")
		checkWorktreeFixture(t, err)
		f.engine(j)
		loop, _ := f.approve(j, nil)
		f.advance(loop.ID)
		checkWorktreeFixture(t, j.Close())
		j, err = approval.OpenJournal(dir, f.clock(), "")
		checkWorktreeFixture(t, err)
		t.Cleanup(func() { j.Close() })
		f.engine(j)
		if _, err := f.h.CheckReapproval(t.Context(), loop.ID); err != nil {
			t.Fatalf("unchanged identities: %v", err)
		}
		f.repoNode = "R_kgDOReplaced"
		if _, err := f.h.Resolve(t.Context(), f.view(j, loop.ID).Proposal); refusalCode(err) != "identity_changed" {
			t.Fatalf("reapproval review: %v", err)
		}
		if v := f.view(j, loop.ID); v.Status != approval.LoopEnded || v.LoopState.Reason != "identity_changed" || v.Approvable() {
			t.Fatalf("loop: %s %+v", v.Status, v.LoopState)
		}
	})
}

// A restart gives needs_reapproval; the fresh assertion resumes the loop where it stopped,
// relaunching nothing and adopting no worktree it did not record.
func TestReviewLoopRestartResumes(t *testing.T) {
	f := newLoopFixture(t)
	dir := filepath.Join(t.TempDir(), "state")
	j, err := approval.OpenJournal(dir, f.clock(), "")
	checkWorktreeFixture(t, err)
	f.engine(j)
	loop, _ := f.approve(j, nil)
	f.advance(loop.ID)
	reopen := func() {
		checkWorktreeFixture(t, j.Close())
		j, err = approval.OpenJournal(dir, f.clock(), "")
		checkWorktreeFixture(t, err)
		f.engine(j)
	}
	reopen()
	t.Cleanup(func() { j.Close() })
	v := f.view(j, loop.ID)
	if v.Status != "needs_reapproval" {
		t.Fatalf("after restart: %s %+v", v.Status, v.LoopState)
	}
	f.git.reset()
	f.advance(loop.ID) // no authority until the fresh assertion
	if calls := f.git.recorded(); len(calls) != 0 {
		t.Fatalf("Git ran before reapproval: %v", commands(calls))
	}
	resolved, err := f.h.Resolve(t.Context(), v.Proposal)
	checkWorktreeFixture(t, err)
	next, err := resolved.FreezeLoop(v.Proposal, "", "")
	checkWorktreeFixture(t, err)
	if next.Hash != v.Frozen.Hash || next.Params["deadline"] != v.Frozen.Params["deadline"] {
		t.Fatal("the reapproval is not the persisted statement")
	}
	if _, err := resolved.FreezeLoop(v.Proposal, loopOtherModel, ""); err == nil {
		t.Fatal("a reapproval edited a model")
	}
	checkWorktreeFixture(t, j.ApproveAll([]approval.Frozen{next}, []byte("fixture-assertion"), nil, f.clock()))
	f.advance(loop.ID)
	if v := f.view(j, loop.ID); v.Status != approval.LoopRunning || v.LoopState.Waiting != approval.LoopWaitingMerge {
		t.Fatalf("resumed: %s %+v", v.Status, v.LoopState)
	}
	if calls := f.git.recorded(); len(calls) != 0 {
		t.Fatalf("a resumed held loop ran %v", commands(calls))
	}

	// A worktree whose creation began but was never recorded as created is not adopted.
	g := newLoopFixture(t)
	j2 := g.enable()
	loop, grant := g.approve(j2, nil)
	checkWorktreeFixture(t, j2.RecordLoopStep(loop.ID, grant, approval.LoopStep{Phase: "prepare"}, g.clock()))
	checkWorktreeFixture(t, j2.RecordLoopWorktree(loop.ID, grant, "builder", approval.LoopWorktree{State: "creating"}, g.clock()))
	g.gitOut(g.checkout, "worktree", "add", "-q", "-b", "feature/loop", filepath.Join(g.root, "loop-builder"))
	g.advance(loop.ID)
	if v := g.view(j2, loop.ID); v.Status != approval.LoopEnded || v.LoopState.Reason != "worktree_failed" {
		t.Fatalf("unrecorded worktree: %s %+v", v.Status, v.LoopState)
	}
}

func TestReviewLoopCancel(t *testing.T) {
	f := newLoopFixture(t)
	j := f.enable()
	var stopped []string
	f.h.loop.stopRun = func(id string) error { stopped = append(stopped, id); return nil }
	loop, grant := f.approve(j, nil)
	run, err := j.AddLoopChild(loop.ID, grant, approval.Request{Type: approval.Run, Reason: "build", Params: approval.Object{
		"checkout": "beacon", "worktree": "loop-builder", "model": loopBuilderModel, "prompt": "Build."}}, f.clock())
	checkWorktreeFixture(t, err)
	fr, err := approval.Freeze(run, approval.Binding{Account: "linux:user:fixture", Destination: approval.Object{"checkout_id": "vol:1/inode:3", "branch": "feature/loop"}}, "")
	checkWorktreeFixture(t, err)
	checkWorktreeFixture(t, j.ApproveLoopChild(fr, grant, f.clock()))
	_, err = j.Start(run.ID, f.clock())
	checkWorktreeFixture(t, err)
	_, err = j.ClaimRunDispatch(run.ID, 42, f.clock())
	checkWorktreeFixture(t, err)
	checkWorktreeFixture(t, j.SetResult(run.ID, approval.Result{ConfirmedBy: "reply"}, f.clock()))
	// Cancel loop while prepare is about to create the builder worktree.
	f.git.answer(func(c gitCall) (gitResult, bool) {
		if c.args[0] == "cat-file" {
			checkWorktreeFixture(t, f.h.Cancel(loop.ID))
		}
		return gitResult{}, false
	})
	f.advance(loop.ID)
	v := f.view(j, loop.ID)
	if v.Status != approval.LoopEnded || v.LoopState.Outcome != "declined" || v.LoopState.Reason != "declined" {
		t.Fatalf("cancelled loop: %s %+v", v.Status, v.LoopState)
	}
	if !slices.Equal(stopped, []string{run.ID}) {
		t.Fatalf("stopped runs: %v", stopped)
	}
	if hasCommand(f.git.recorded(), "worktree") {
		t.Fatal("a worktree was created after Cancel loop")
	}
	if err := f.h.Cancel(loop.ID); !errors.Is(err, approval.ErrTransition) {
		t.Fatal("a loop was cancelled twice")
	}
}

func TestRunSettingsGitAndActiveLoops(t *testing.T) {
	dir := t.TempDir()
	load := func(extra string) (*RunSettings, error) {
		t.Helper()
		body := `{"opencode":"/usr/bin/true","models":["fixture/model"],"checkouts":[{"name":"test","path":"/nonexistent/checkout"}]` + extra + `}`
		checkWorktreeFixture(t, os.WriteFile(filepath.Join(dir, runSettingsName), []byte(body), 0o600))
		return LoadRunSettings(dir)
	}
	s, err := load("")
	if err != nil || s.ActiveLoopLimit() != approval.DefaultActiveLoops || s.GitExplicit {
		t.Fatalf("defaults: %+v %v", s, err)
	}
	s, err = load(`,"active_loops":2,"git":"/nonexistent/git"`)
	if err != nil || s.ActiveLoopLimit() != 2 || !s.GitExplicit || s.Git != "" || !errors.Is(s.GitProblem, ErrGitMissing) {
		t.Fatalf("explicit: %+v %v", s, err)
	}
	for _, bad := range []string{`,"active_loops":0`, `,"active_loops":6`, `,"ACTIVE_LOOPS":9`, `,"git":"relative/git"`, `,"git":""`} {
		if _, err := load(bad); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
}

// No GitHub token reaches disk: this build unseals no write token for a loop, and the read token
// its identity checks use is never written to the journal or the worktrees.
func TestReviewLoopTokenNeverOnDisk(t *testing.T) {
	f := newLoopFixture(t)
	dir := filepath.Join(t.TempDir(), "state")
	j, err := approval.OpenJournal(dir, f.clock(), "")
	checkWorktreeFixture(t, err)
	t.Cleanup(func() { j.Close() })
	f.engine(j)
	loop, _ := f.approve(j, createMode)
	f.h.loop.mu.Lock()
	held := f.h.loop.tokens[loop.ID]
	f.h.loop.mu.Unlock()
	if held == nil {
		t.Fatal("the loop holds no write token")
	}
	f.advance(loop.ID)
	if v := f.view(j, loop.ID); v.LoopState.Outcome != "approved" || !slices.Contains(f.writes, "POST /repos/acme/created/pulls") {
		t.Fatalf("loop: %+v, writes %v", v.LoopState, f.writes)
	}
	f.h.loop.mu.Lock()
	_, kept := f.h.loop.tokens[loop.ID]
	f.h.loop.mu.Unlock()
	if kept {
		t.Fatal("an ended loop kept its write token")
	}
	for _, root := range []string{dir, f.root} {
		checkWorktreeFixture(t, filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return err
			}
			b, err := os.ReadFile(path)
			if err == nil && (bytes.Contains(b, []byte("fixture-read")) || bytes.Contains(b, []byte("fixture-sealed"))) {
				t.Errorf("%s holds a GitHub token", path)
			}
			return nil
		}))
	}
}

// createMode makes a statement open its own pull request, in a repository the settings allow.
func createMode(o approval.Object) {
	delete(o, "pr")
	o["repo"] = "Acme/Created"
	o["create"] = approval.Object{"title": "Add it", "body": ""}
	o["merge"] = approval.Object{"mode": "off"}
}

// An unavailable GitHub read neither stops nor advances the loop: the engine reads again every 30
// seconds of fake time, and the loop ends at its deadline if the reads never come back.
func TestReviewLoopUnavailableReadWaits(t *testing.T) {
	f := newLoopFixture(t)
	j := f.enable()
	loop, _ := f.approve(j, nil)
	real := f.h.loop.identities
	failures := 3
	f.h.loop.identities = func(ctx context.Context, params approval.Object) (loopIdentity, error) {
		if failures > 0 {
			failures--
			return loopIdentity{}, approval.Refusal{Code: "unavailable"}
		}
		return real(ctx, params)
	}
	start := f.clock()
	f.advance(loop.ID)
	if v := f.view(j, loop.ID); v.Status != approval.LoopRunning || v.LoopState.Waiting != approval.LoopWaitingMerge || f.clock().Sub(start) != 90*time.Second {
		t.Fatalf("after three unavailable reads: %s %+v, waited %s", v.Status, v.LoopState, f.clock().Sub(start))
	}
	g := newLoopFixture(t)
	j = g.enable()
	loop, _ = g.approve(j, nil)
	g.h.loop.identities = func(context.Context, approval.Object) (loopIdentity, error) {
		return loopIdentity{}, approval.Refusal{Code: "unavailable"}
	}
	g.advance(loop.ID)
	if calls := g.git.recorded(); len(calls) != 0 {
		t.Fatalf("Git ran without the identity check: %v", commands(calls))
	}
	if v := g.view(j, loop.ID); v.Status != approval.LoopRunning {
		t.Fatalf("a paused loop stopped: %s", v.Status)
	}
	g.mu.Lock()
	g.now = g.now.Add(time.Minute) // the service's expiry sweep ends it at the deadline
	g.mu.Unlock()
	if v := g.view(j, loop.ID); v.Status != approval.LoopEnded || v.LoopState.Outcome != "expired" {
		t.Fatalf("at the deadline: %s %+v", v.Status, v.LoopState)
	}
}

// A loop refuses a symlinked worktree root or checkout instead of resolving it, at intake, at
// freeze and before any Git command.
func TestReviewLoopRefusesSymlinkedRoot(t *testing.T) {
	f := newLoopFixture(t)
	real := f.root + "-real"
	checkWorktreeFixture(t, os.Rename(f.root, real))
	checkWorktreeFixture(t, os.Symlink(real, f.root))
	r := approval.Request{Type: approval.ReviewLoop, Params: loopStatement(), Reason: "r", Agent: "fixture"}
	if err := f.h.CheckIntake(t.Context(), r); refusalCode(err) != "worktree_symlink" {
		t.Fatalf("intake: %v", err)
	}
	if _, err := f.h.Resolve(t.Context(), f.proposal(nil)); refusalCode(err) != "worktree_symlink" {
		t.Fatalf("freeze: %v", err)
	}

	// Approved before the root became a symlink: the engine stops before any Git command.
	g := newLoopFixture(t)
	j := g.enable()
	loop, _ := g.approve(j, nil)
	checkWorktreeFixture(t, os.Rename(g.root, g.root+"-real"))
	checkWorktreeFixture(t, os.Symlink(g.root+"-real", g.root))
	g.git.reset()
	g.advance(loop.ID)
	if v := g.view(j, loop.ID); v.Status != approval.LoopEnded || v.LoopState.Reason != "identity_changed" {
		t.Fatalf("symlinked root: %s %+v", v.Status, v.LoopState)
	}
	if calls := g.git.recorded(); len(calls) != 0 {
		t.Fatalf("Git ran: %v", commands(calls))
	}
	if _, err := os.Lstat(filepath.Join(g.root+"-real", "loop-builder")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("a worktree was created through the symlinked root")
	}
}

// A checkout that lost its .git stops the loop before Git runs, so Git can never discover a
// repository above it; Git itself is also given a ceiling at the command's directory.
func TestReviewLoopCheckoutWithoutGitStops(t *testing.T) {
	f := newLoopFixture(t)
	j := f.enable()
	loop, _ := f.approve(j, nil)
	checkWorktreeFixture(t, os.Rename(filepath.Join(f.checkout, ".git"), filepath.Join(f.home, "moved.git")))
	f.git.reset()
	f.advance(loop.ID)
	if v := f.view(j, loop.ID); v.Status != approval.LoopEnded || v.LoopState.Reason != "identity_changed" {
		t.Fatalf("checkout without .git: %s %+v", v.Status, v.LoopState)
	}
	if calls := f.git.recorded(); len(calls) != 0 {
		t.Fatalf("Git ran: %v", commands(calls))
	}
	if env := gitEnv(nil, "/a/checkout"); !slices.Equal(env, []string{"GIT_CEILING_DIRECTORIES=/a"}) {
		t.Fatalf("ceiling: %v", env)
	}
}

// The new worktree's path is reserved exclusively before `worktree add`: if something takes the
// path first, Git never runs there and the loop stops.
func TestReviewLoopReservesTheWorktreePath(t *testing.T) {
	f := newLoopFixture(t)
	j := f.enable()
	loop, _ := f.approve(j, nil)
	taken := filepath.Join(f.root, "loop-builder")
	f.git.answer(func(c gitCall) (gitResult, bool) {
		if c.args[0] == "cat-file" {
			checkWorktreeFixture(t, os.Mkdir(taken, 0o700)) // appears after the first check
		}
		return gitResult{}, false
	})
	f.advance(loop.ID)
	v := f.view(j, loop.ID)
	if v.Status != approval.LoopEnded || v.LoopState.Reason != "worktree_failed" {
		t.Fatalf("taken path: %s %+v", v.Status, v.LoopState)
	}
	if hasCommand(f.git.recorded(), "worktree") {
		t.Fatal("worktree add ran on a path the loop did not reserve")
	}
	if entries, err := os.ReadDir(taken); err != nil || len(entries) != 0 {
		t.Fatalf("the other directory was used: %v %v", entries, err)
	}
}

// The reviewer worktree's own effective configuration is checked before the clean check and the
// detach, not only the checkout's.
func TestReviewLoopReviewerConfigChecked(t *testing.T) {
	f := newLoopFixture(t)
	j := f.enable()
	loop, _ := f.approve(j, nil)
	f.advance(loop.ID)
	reviewer := filepath.Join(f.root, "loop-reviewer")
	f.gitOut(f.checkout, "config", "extensions.worktreeConfig", "true")
	f.gitOut(reviewer, "config", "--worktree", "remote.origin.promisor", "true")
	head := f.commit("second")
	r := f.run(j, loop.ID)
	f.git.reset()
	_, stop, err := r.detachReviewer(t.Context(), head)
	if err != nil || stop.reason != "partial_clone_unsupported" {
		t.Fatalf("reviewer promisor: %v %v", stop, err)
	}
	if hasCommand(f.git.recorded(), "status") || hasCommand(f.git.recorded(), "checkout") {
		t.Fatalf("Git ran in the reviewer past the check: %v", commands(f.git.recorded()))
	}
}

// Directories are checked after the GitHub reads, so a substitution during a slow read is seen;
// a swap with the other bound worktree trips the command's own directory; and a command that moves
// HEAD when it must not stops the loop.
func TestReviewLoopDirectoriesAfterRemoteReads(t *testing.T) {
	t.Run("substitution during a GitHub read", func(t *testing.T) {
		f := newLoopFixture(t)
		j := f.enable()
		loop, _ := f.approve(j, nil)
		read := f.h.loop.identities
		calls := 0
		f.h.loop.identities = func(ctx context.Context, params approval.Object) (loopIdentity, error) {
			calls++
			if calls == 3 { // during a later command's check
				checkWorktreeFixture(t, os.Rename(filepath.Join(f.root, "loop-reviewer"), filepath.Join(f.home, "old-reviewer")))
				f.gitOut(f.checkout, "worktree", "prune")
				f.gitOut(f.checkout, "worktree", "add", "-q", "--detach", filepath.Join(f.root, "loop-reviewer"))
			}
			return read(ctx, params)
		}
		f.git.reset()
		f.advance(loop.ID)
		if v := f.view(j, loop.ID); v.LoopState.Reason != "identity_changed" {
			t.Fatalf("loop: %s %+v", v.Status, v.LoopState)
		}
		if n := len(f.git.recorded()); n != 1 {
			t.Fatalf("%d Git commands ran, want only the one before the substitution", n)
		}
	})
	t.Run("swap with the other bound worktree", func(t *testing.T) {
		f := newLoopFixture(t)
		j := f.enable()
		loop, _ := f.approve(j, nil)
		f.advance(loop.ID)
		r := f.run(j, loop.ID)
		builder, reviewer := filepath.Join(f.root, "loop-builder"), filepath.Join(f.root, "loop-reviewer")
		f.git.answer(func(c gitCall) (gitResult, bool) {
			if c.dir == reviewer && c.args[0] == "config" {
				checkWorktreeFixture(t, os.Rename(reviewer, reviewer+"-tmp"))
				checkWorktreeFixture(t, os.Rename(builder, reviewer))
				checkWorktreeFixture(t, os.Rename(reviewer+"-tmp", builder))
			}
			return gitResult{}, false
		})
		f.git.reset()
		_, stop, err := r.detachReviewer(t.Context(), f.headSHA())
		if err != nil || stop.reason != "identity_changed" {
			t.Fatalf("swap: %v %v", stop, err)
		}
		if hasCommand(f.git.recorded(), "status") {
			t.Fatal("the clean check ran in the swapped directory")
		}
	})
	t.Run("HEAD moved by a command", func(t *testing.T) {
		f := newLoopFixture(t)
		j := f.enable()
		loop, _ := f.approve(j, nil)
		f.git.answer(func(c gitCall) (gitResult, bool) {
			if c.args[0] == "cat-file" {
				f.gitOut(f.checkout, "checkout", "-q", "-b", "elsewhere")
				return gitResult{}, true
			}
			return gitResult{}, false
		})
		f.advance(loop.ID)
		if v := f.view(j, loop.ID); v.LoopState.Reason != "worktree_failed" || hasCommand(f.git.recorded(), "worktree") {
			t.Fatalf("HEAD moved: %+v %v", v.LoopState, commands(f.git.recorded()))
		}
	})
}

// Cancel loop and the publication of the reviewer claim serialize: a claim published after the
// cancel is released at once, so the directory is never left busy.
func TestReviewLoopCancelReleasesLateReviewerClaim(t *testing.T) {
	f := newLoopFixture(t)
	j := f.enable()
	loop, _ := f.approve(j, nil)
	f.advance(loop.ID)
	r := f.run(j, loop.ID)
	statuses := 0
	f.git.answer(func(c gitCall) (gitResult, bool) {
		if c.args[0] == "status" {
			if statuses++; statuses == 2 {
				checkWorktreeFixture(t, f.h.Cancel(loop.ID)) // after the final clean check began
			}
		}
		return gitResult{}, false
	})
	hold, _, err := r.detachReviewer(t.Context(), f.headSHA())
	if hold != nil || !errors.Is(err, errLoopGone) {
		t.Fatalf("a claim was published after Cancel loop: %v", err)
	}
	pin, err := r.pinWorktree("loop-reviewer")
	checkWorktreeFixture(t, err)
	defer pin.Close()
	release, err := f.runs.claimDirectory(pin, "apr_other")
	if err != nil {
		t.Fatalf("the reviewer worktree stayed busy: %v", err)
	}
	release()
}

// A GitHub outage at reapproval refuses at once with one bounded read; it never waits for the
// deadline while the caller holds the dispatcher.
func TestReviewLoopReapprovalReadIsBounded(t *testing.T) {
	f := newLoopFixture(t)
	dir := filepath.Join(t.TempDir(), "state")
	j, err := approval.OpenJournal(dir, f.clock(), "")
	checkWorktreeFixture(t, err)
	f.engine(j)
	loop, _ := f.approve(j, nil)
	checkWorktreeFixture(t, j.Close())
	j, err = approval.OpenJournal(dir, f.clock(), "")
	checkWorktreeFixture(t, err)
	t.Cleanup(func() { j.Close() })
	f.engine(j)
	reads, waits := 0, 0
	f.h.loop.identities = func(context.Context, approval.Object) (loopIdentity, error) {
		reads++
		return loopIdentity{}, approval.Refusal{Code: "unavailable"}
	}
	f.h.loop.wait = func(context.Context, time.Duration) bool { waits++; return true }
	if _, err := f.h.CheckReapproval(t.Context(), loop.ID); refusalCode(err) != "unavailable" {
		t.Fatalf("outage at reapproval: %v", err)
	}
	if reads != 1 || waits != 0 {
		t.Fatalf("reads %d, waits %d", reads, waits)
	}
	if v := f.view(j, loop.ID); v.Status != "needs_reapproval" {
		t.Fatalf("loop: %s", v.Status)
	}
}

// A vault open that does not return cannot hold a reapproval past its caller's bound: the
// identity read waits for the credential only within the context, then refuses.
func TestReviewLoopReapprovalVaultOpenIsBounded(t *testing.T) {
	f := newLoopFixture(t)
	dir := filepath.Join(t.TempDir(), "state")
	j, err := approval.OpenJournal(dir, f.clock(), "")
	checkWorktreeFixture(t, err)
	f.engine(j)
	loop, _ := f.approve(j, nil)
	checkWorktreeFixture(t, j.Close())
	j, err = approval.OpenJournal(dir, f.clock(), "")
	checkWorktreeFixture(t, err)
	t.Cleanup(func() { j.Close() })
	f.engine(j)
	opened := make(chan struct{})
	t.Cleanup(func() { close(opened) })
	f.h.github.h.read = func() (keychain.Secret, error) {
		<-opened // a vault open that has not returned
		return secret("fixture-read"), nil
	}
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, err := f.h.CheckReapproval(ctx, loop.ID); err == nil {
		t.Fatal("a reapproval passed without its identity read")
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("the reapproval waited %s for the vault", elapsed)
	}
	if v := f.view(j, loop.ID); v.Status != "needs_reapproval" {
		t.Fatalf("loop: %s", v.Status)
	}
}

// A missing checkout or worktree root is reported as missing, not as a symlink.
func TestReviewLoopMissingPathsAreMissing(t *testing.T) {
	for _, tc := range []struct {
		name, code string
		remove     func(*loopFixture) string
	}{
		{"worktree root", "worktree_missing", func(f *loopFixture) string { return f.root }},
		{"checkout", "checkout_missing", func(f *loopFixture) string { return f.checkout }},
		{"dangling symlinked root", "worktree_symlink", func(f *loopFixture) string {
			checkWorktreeFixture(f.t, os.Rename(f.root, f.root+"-gone"))
			checkWorktreeFixture(f.t, os.Symlink(f.root+"-nowhere", f.root))
			return ""
		}},
		{"symlink in a parent component", "worktree_symlink", func(f *loopFixture) string {
			parent := filepath.Join(f.home, "parent")
			checkWorktreeFixture(f.t, os.Mkdir(parent, 0o700))
			checkWorktreeFixture(f.t, os.Rename(f.root, filepath.Join(parent, "root")))
			checkWorktreeFixture(f.t, os.Symlink(parent, filepath.Join(f.home, "link")))
			f.runs.settings.Checkouts[0].Worktrees = filepath.Join(f.home, "link", "root")
			return ""
		}},
		{"symlink loop in a parent component", "worktree_symlink", func(f *loopFixture) string {
			loop := filepath.Join(f.home, "loop")
			checkWorktreeFixture(f.t, os.Symlink(loop, loop))
			f.runs.settings.Checkouts[0].Worktrees = filepath.Join(loop, "root")
			return ""
		}},
		{"missing parent component", "worktree_missing", func(f *loopFixture) string {
			f.runs.settings.Checkouts[0].Worktrees = filepath.Join(f.home, "absent", "root")
			return ""
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newLoopFixture(t)
			if path := tc.remove(f); path != "" {
				checkWorktreeFixture(t, os.Rename(path, path+"-gone"))
			}
			r := approval.Request{Type: approval.ReviewLoop, Params: loopStatement(), Reason: "r", Agent: "fixture"}
			if err := f.h.CheckIntake(t.Context(), r); refusalCode(err) != tc.code {
				t.Fatalf("intake: %v", err)
			}
			if _, err := f.h.Resolve(t.Context(), f.proposal(nil)); refusalCode(err) != tc.code {
				t.Fatalf("freeze: %v", err)
			}
		})
	}
}

// Loop worktree names are lowercase, refused at intake otherwise, and a loop binds its worktree
// root's identity at freeze and checks it before every Git command.
func TestReviewLoopWorktreeNamesAndRoot(t *testing.T) {
	f := newLoopFixture(t)
	r := approval.Request{Type: approval.ReviewLoop, Params: loopStatement(), Reason: "r", Agent: "fixture"}
	r.Params["builder"].(approval.Object)["worktree"] = "Loop-Builder"
	if err := f.h.CheckIntake(t.Context(), r); refusalCode(err) != "invalid:/params/builder/worktree" {
		t.Fatalf("an uppercase worktree name: %v", err)
	}
	j := f.enable()
	loop, _ := f.approve(j, nil)
	root, err := supervisor.PinDirectory(f.root)
	checkWorktreeFixture(t, err)
	if v := f.view(j, loop.ID); v.Frozen.Directories.Root != checkoutID(root) {
		t.Fatalf("root identity %q", v.Frozen.Directories.Root)
	}
	root.Close()
	// Another directory in the root's place, even with the same worktrees moved in, is not the root.
	checkWorktreeFixture(t, os.Rename(f.root, f.root+"-old"))
	checkWorktreeFixture(t, os.Mkdir(f.root, 0o700))
	checkWorktreeFixture(t, os.Rename(filepath.Join(f.root+"-old", "loop-reviewer"), filepath.Join(f.root, "loop-reviewer")))
	f.git.reset()
	f.advance(loop.ID)
	if v := f.view(j, loop.ID); v.LoopState.Reason != "identity_changed" || len(f.git.recorded()) != 0 {
		t.Fatalf("a replaced root: %+v %v", v.LoopState, commands(f.git.recorded()))
	}
}

// A worktree root that is a regular file is unavailable, not missing.
func TestReviewLoopRootThatIsAFile(t *testing.T) {
	f := newLoopFixture(t)
	file := filepath.Join(f.home, "root-file")
	checkWorktreeFixture(t, os.WriteFile(file, nil, 0o600))
	f.runs.settings.Checkouts[0].Worktrees = file
	r := approval.Request{Type: approval.ReviewLoop, Params: loopStatement(), Reason: "r", Agent: "fixture"}
	if err := f.h.CheckIntake(t.Context(), r); refusalCode(err) != "unavailable" {
		t.Fatalf("intake: %v", err)
	}
	if _, err := f.h.Resolve(t.Context(), f.proposal(nil)); refusalCode(err) != "unavailable" {
		t.Fatalf("freeze: %v", err)
	}
}

// A checkout configured as its own worktree root freezes and approves: the root's identity and the
// child's name still identify each worktree.
func TestReviewLoopCheckoutAsItsOwnRoot(t *testing.T) {
	f := newLoopFixture(t)
	f.runs.settings.Checkouts[0].Worktrees = f.checkout
	f.gitOut(f.checkout, "worktree", "add", "-q", "--detach", filepath.Join(f.checkout, "loop-reviewer"))
	j := f.enable()
	loop, _ := f.approve(j, nil)
	v := f.view(j, loop.ID)
	if v.Status != approval.LoopRunning || v.Frozen.Directories.Root != v.Frozen.Directories.Checkout {
		t.Fatalf("loop %s, directories %+v", v.Status, v.Frozen.Directories)
	}
}
