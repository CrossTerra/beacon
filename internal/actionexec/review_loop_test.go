package actionexec

import (
	"context"
	"errors"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/keychain"
	"github.com/CrossTerra/beacon/internal/supervisor"
)

const (
	loopBuilderModel  = "anthropic/claude-sonnet#high"
	loopReviewerModel = "openai/gpt-5#high"
	loopOtherModel    = "google/gemini-2.5-pro"
)

var loopT0 = time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)

type loopFixture struct {
	t        *testing.T
	h        *ReviewLoopHandler
	runs     *RunHandler
	root     string // worktree root
	checkout string
	now      time.Time
	mu       sync.Mutex
	draft    bool
	reads    []string
	routines map[string]string
	checks   atomic.Int32
	pass     map[string]bool
}

func newLoopFixture(t *testing.T) *loopFixture {
	t.Helper()
	git, err := exec.LookPath("git")
	if err != nil {
		t.Skip("git is needed for the worktree fixtures")
	}
	dir, err := filepath.EvalSymlinks(t.TempDir())
	checkWorktreeFixture(t, err)
	f := &loopFixture{t: t, root: filepath.Join(dir, "root"), checkout: filepath.Join(dir, "checkout"), now: loopT0,
		routines: map[string]string{
			BuilderLimitsRoutine: "# Builder limits\n\n```markdown\nStay within the brief.\n```\n",
			ReviewLimitsRoutine:  "# Review limits\n\n```markdown\nReview only the named head.\n```\n",
		}, pass: map[string]bool{loopBuilderModel: true, loopReviewerModel: true, loopOtherModel: true}}
	checkWorktreeFixture(t, os.Mkdir(f.root, 0o700))
	runGit := func(cwd string, args ...string) {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), git, args...)
		cmd.Dir = cwd
		cmd.Env = []string{"HOME=" + dir, "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=" + os.DevNull}
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	runGit(dir, "init", f.checkout)
	runGit(f.checkout, "-c", "user.name=Fixture", "-c", "user.email=fixture@example.test", "commit", "--allow-empty", "-m", "initial")
	runGit(f.checkout, "worktree", "add", "--detach", filepath.Join(f.root, "loop-reviewer"))
	f.runs = &RunHandler{settings: RunSettings{Opencode: fixtureOpenCode(t), Models: []string{loopBuilderModel, loopReviewerModel, loopOtherModel, "anthropic/claude-opus"},
		Checkouts: []Checkout{{Name: "beacon", Path: f.checkout, Worktrees: f.root}, {Name: "no-root", Path: f.checkout}}}}
	settings := Settings{GitHub: &GitHubSettings{Origin: "https://api.github.com", UserID: 123, PRCreateRepositories: []string{"Acme/Created"}}}
	p, err := New(settings, t.TempDir(), f.clock, func([]string) http.RoundTripper { return tripFunc(f.github) })
	checkWorktreeFixture(t, err)
	p.github.read = func() (keychain.Secret, error) { return secret("fixture-read"), nil }
	preflight := NewModelPreflight(t.Context(), f.clock, func(_ context.Context, model string) bool {
		f.checks.Add(1)
		f.mu.Lock()
		defer f.mu.Unlock()
		return f.pass[model]
	})
	f.h, err = NewReviewLoopHandler(f.runs, p, f.routine, preflight, f.clock)
	checkWorktreeFixture(t, err)
	return f
}

func fixtureOpenCode(t *testing.T) string {
	t.Helper()
	cwd, err := os.Getwd()
	checkWorktreeFixture(t, err)
	cwd, err = filepath.EvalSymlinks(cwd)
	checkWorktreeFixture(t, err)
	root, err := os.MkdirTemp(cwd, ".opencode-fixture-")
	checkWorktreeFixture(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(root) })
	path := filepath.Join(root, "opencode")
	checkWorktreeFixture(t, os.WriteFile(path, []byte("#!/bin/sh\nexit 99\n"), 0o700))
	return path
}

func (f *loopFixture) clock() time.Time {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.now
}

func (f *loopFixture) advance(d time.Duration) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.now = f.now.Add(d)
}

func (f *loopFixture) routine(_ context.Context, name string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	text, ok := f.routines[name]
	if !ok {
		return "", errors.New("no such routine")
	}
	return text, nil
}

func (f *loopFixture) github(r *http.Request) (*http.Response, error) {
	if r.Method != http.MethodGet || r.Header.Get("Authorization") != "Bearer fixture-read" {
		f.t.Errorf("unexpected %s with %q", r.Method, r.Header.Get("Authorization"))
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reads = append(f.reads, r.URL.EscapedPath())
	repo := approval.Object{"id": int64(456), "node_id": "R_kgDOFixture01", "full_name": "Acme/Project"}
	switch r.URL.EscapedPath() {
	case "/user":
		return jsonReply(200, githubUser{ID: 123, Type: "User", Login: "fixture-writer"}), nil
	case "/repos/acme/project":
		return jsonReply(200, repo), nil
	case "/repos/acme/created":
		return jsonReply(200, approval.Object{"id": int64(789), "node_id": "R_kgDOCreated", "full_name": "Acme/Created"}), nil
	case "/repos/acme/project/pulls/42":
		return jsonReply(200, approval.Object{"number": int64(42), "node_id": "PR_kwDOFixture42", "state": "open", "draft": f.draft,
			"title": "Fixture title", "base": approval.Object{"ref": "main", "repo": repo}, "head": approval.Object{"ref": "feature/loop", "repo": repo}}), nil
	}
	f.t.Errorf("unexpected read %s", r.URL.EscapedPath())
	return jsonReply(404, nil), nil
}

func loopStatement() approval.Object {
	return approval.Object{
		"repo": "Acme/Project", "base": "main", "branch": "feature/loop", "pr": int64(42), "checkout": "beacon",
		"builder": approval.Object{"worktree": "loop-builder", "create_at": strings.Repeat("a", 40), "model": loopBuilderModel,
			"prompt": "Build the brief on {{branch}} in {{repo}}, starting at {{head}}."},
		"reviewer": approval.Object{"worktree": "loop-reviewer", "model": loopReviewerModel},
		"templates": approval.Object{"review": "Review {{head}} of {{repo}}#{{pr}}.\n{{findings}}\n{{threads}}",
			"fix": "Address these findings at {{head}}:\n{{findings}}", "gate_fix": "Fix these checks at {{head}}:\n{{checks}}\n{{threads}}",
			"update": "Bring {{branch}} up to date with {{base}} from {{head}}."},
		"merge": approval.Object{"mode": "include", "method": "squash"},
	}
}

func (f *loopFixture) proposal(change func(approval.Object)) approval.Proposal {
	params := loopStatement()
	if change != nil {
		change(params)
	}
	params = approval.NormalizeReviewLoopParams(params, f.clock())
	return approval.Proposal{Request: approval.Request{Type: approval.ReviewLoop, Params: params, Reason: "r", Agent: "fixture"},
		ID: "apr_01m7wyd4m0f858m2ga1850m2ga", Salt: strings.Repeat("1", 32), Status: "pending", Version: 1, ProposedAt: f.clock()}
}

func (f *loopFixture) checked(models ...string) {
	f.t.Helper()
	f.h.preflight.Start(models...)
	f.h.preflight.Wait()
}

func refusalCode(err error) string {
	var r approval.Refusal
	if errors.As(err, &r) {
		return r.Code
	}
	var invalid approval.Invalid
	if errors.As(err, &invalid) {
		return "invalid:" + string(invalid)
	}
	if err != nil {
		return err.Error()
	}
	return ""
}

func TestReviewLoopResolveBindsIdentities(t *testing.T) {
	f := newLoopFixture(t)
	f.checked(loopBuilderModel, loopReviewerModel)
	p := f.proposal(nil)
	resolved, err := f.h.Resolve(t.Context(), p)
	checkWorktreeFixture(t, err)
	d := resolved.Destination
	if resolved.Origin != "https://api.github.com" || resolved.Account != "fixture-writer" || d["repository_node"] != "R_kgDOFixture01" ||
		d["pr_node"] != "PR_kwDOFixture42" || d["read_account"] != int64(123) || d["write_account"] != int64(123) || d["checkout_id"] != "beacon" ||
		d["base"] != "main" || d["branch"] != "feature/loop" {
		t.Fatalf("binding: %+v", resolved.Binding)
	}
	if resolved.Limits == nil || resolved.Limits.Builder != "Stay within the brief." || resolved.Limits.Review != "Review only the named head." {
		t.Fatalf("limits: %+v", resolved.Limits)
	}
	dirs := resolved.Directories
	if dirs == nil || dirs.Builder != "" || !strings.HasPrefix(dirs.Checkout, "vol:") || !strings.HasPrefix(dirs.Reviewer, "vol:") || dirs.Reviewer == dirs.Checkout {
		t.Fatalf("directories: %+v", dirs)
	}
	frozen, err := resolved.FreezeLoop(p, "", "")
	checkWorktreeFixture(t, err)
	for _, local := range []string{dirs.Checkout, dirs.Reviewer, f.checkout, f.root} {
		raw, _ := approval.Canonical(approval.Object{"params": frozen.Params, "destination": frozen.Destination})
		if strings.Contains(string(raw), local) {
			t.Fatalf("a local identity or path entered the hashed statement: %s", local)
		}
	}
	created := f.proposal(func(o approval.Object) {
		delete(o, "pr")
		o["repo"] = "acme/created"
		o["create"] = approval.Object{"title": "Add it", "body": ""}
		o["merge"] = approval.Object{"mode": "off"}
	})
	resolved, err = f.h.Resolve(t.Context(), created)
	checkWorktreeFixture(t, err)
	if resolved.Destination["pr_node"] != nil || resolved.Destination["repository_node"] != "R_kgDOCreated" {
		t.Fatalf("create binding: %+v", resolved.Destination)
	}
	if slices.Contains(f.reads, "/repos/acme/created/pulls") {
		t.Fatal("freeze looked for a PR to adopt")
	}
}

func TestReviewLoopFreezeRefusalCodes(t *testing.T) {
	for _, tc := range []struct {
		name, code string
		setup      func(*loopFixture)
		change     func(approval.Object)
	}{
		{"template placeholder", approval.ReviewLoopTemplatePlaceholder, nil, func(o approval.Object) {
			o["templates"].(approval.Object)["update"] = "{{findings}}"
		}},
		{"shared provider", approval.ReviewNotIndependent, nil, func(o approval.Object) {
			o["reviewer"].(approval.Object)["model"] = "anthropic/claude-opus"
		}},
		{"model not configured", approval.ReviewLoopModelUnavailable, nil, func(o approval.Object) {
			o["reviewer"].(approval.Object)["model"] = "xai/grok-4"
		}},
		{"no recorded preflight", approval.ReviewLoopModelUnavailable, func(f *loopFixture) { f.advance(PreflightFresh + time.Second) }, nil},
		{"missing builder limits", approval.ReviewLoopLimitsUnavailable, func(f *loopFixture) { delete(f.routines, BuilderLimitsRoutine) }, nil},
		{"missing review limits routine", approval.ReviewLoopLimitsUnavailable, func(f *loopFixture) { delete(f.routines, ReviewLimitsRoutine) }, nil},
		{"routine without a markdown block", approval.ReviewLoopLimitsUnavailable, func(f *loopFixture) {
			f.routines[ReviewLimitsRoutine] = "```text\nnot markdown\n```\n"
		}, nil},
		{"oversized limits", approval.ReviewLoopLimitsUnavailable, func(f *loopFixture) {
			f.routines[BuilderLimitsRoutine] = "```markdown\n" + strings.Repeat("x", approval.ReviewLoopTemplateMax+1) + "\n```\n"
		}, nil},
		{"worktree root unconfigured", "worktree_root_unconfigured", nil, func(o approval.Object) { o["checkout"] = "no-root" }},
		{"worktree exists", "worktree_exists", nil, func(o approval.Object) {
			o["reviewer"].(approval.Object)["create_at"] = strings.Repeat("a", 40)
		}},
		{"worktree missing", "worktree_missing", nil, func(o approval.Object) { delete(o["builder"].(approval.Object), "create_at") }},
		{"draft PR", approval.ReviewLoopPRDraft, func(f *loopFixture) { f.draft = true }, nil},
		{"repository not configured", "repository_not_configured", nil, func(o approval.Object) {
			delete(o, "pr")
			o["create"] = approval.Object{"title": "Add it", "body": ""}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newLoopFixture(t)
			f.checked(loopBuilderModel, loopReviewerModel, "anthropic/claude-opus")
			if tc.setup != nil {
				tc.setup(f)
			}
			p := f.proposal(tc.change)
			if _, err := f.h.Resolve(t.Context(), p); refusalCode(err) != tc.code {
				t.Fatalf("freeze: got %v, want %s", err, tc.code)
			}
			if tc.code == approval.ReviewLoopLimitsUnavailable || tc.name == "no recorded preflight" {
				return // intake neither reads routines nor needs a model check
			}
			r := approval.Request{Type: approval.ReviewLoop, Params: loopStatement(), Reason: "r", Agent: "fixture"}
			if tc.change != nil {
				tc.change(r.Params)
			}
			if err := f.h.CheckIntake(t.Context(), r); refusalCode(err) != tc.code {
				t.Fatalf("intake: got %v, want %s", err, tc.code)
			}
		})
	}
}

func TestReviewLoopDraftRefused(t *testing.T) {
	f := newLoopFixture(t)
	f.checked(loopBuilderModel, loopReviewerModel)
	r := approval.Request{Type: approval.ReviewLoop, Params: loopStatement(), Reason: "r", Agent: "fixture"}
	checkWorktreeFixture(t, f.h.CheckIntake(t.Context(), r))
	f.draft = true
	if err := f.h.CheckIntake(t.Context(), r); refusalCode(err) != approval.ReviewLoopPRDraft {
		t.Fatalf("intake accepted a draft PR: %v", err)
	}
	if _, err := f.h.Resolve(t.Context(), f.proposal(nil)); refusalCode(err) != approval.ReviewLoopPRDraft {
		t.Fatalf("freeze accepted a draft PR: %v", err)
	}
}

func TestReviewLoopLimitsUnavailable(t *testing.T) {
	f := newLoopFixture(t)
	f.checked(loopBuilderModel, loopReviewerModel)
	_, err := f.h.Resolve(t.Context(), f.proposal(nil))
	checkWorktreeFixture(t, err)
	delete(f.routines, ReviewLimitsRoutine) // not yet released by the deployment
	reads := len(f.reads)
	if _, err := f.h.Resolve(t.Context(), f.proposal(nil)); refusalCode(err) != approval.ReviewLoopLimitsUnavailable {
		t.Fatalf("got %v", err)
	}
	if len(f.reads) != reads {
		t.Fatal("GitHub was read after the limits were unavailable")
	}
}

func TestReviewLoopPreflightRefusal(t *testing.T) {
	f := newLoopFixture(t)
	f.pass[loopReviewerModel] = false
	p := f.proposal(nil)
	if _, err := f.h.Resolve(t.Context(), p); refusalCode(err) != approval.ReviewLoopModelUnavailable {
		t.Fatalf("unchecked models: %v", err)
	}
	f.h.Proposed(approval.Proposal{Request: approval.Request{Type: approval.ReviewLoop, Params: p.Params}})
	f.h.preflight.Wait()
	if got := f.h.preflight.State(loopReviewerModel, f.clock()); got.State != ModelFailed {
		t.Fatalf("state %+v", got)
	}
	if _, err := f.h.Resolve(t.Context(), p); refusalCode(err) != approval.ReviewLoopModelUnavailable {
		t.Fatalf("failed preflight: %v", err)
	}
	if len(f.reads) != 0 {
		t.Fatal("a refused preflight still read GitHub")
	}
}

func TestReviewLoopFreezeUsesRecordedPreflight(t *testing.T) {
	t.Run("model edit", func(t *testing.T) {
		f := newLoopFixture(t)
		f.h.Proposed(f.proposal(nil))
		f.h.preflight.Wait()
		if f.checks.Load() != 2 {
			t.Fatalf("intake started %d checks", f.checks.Load())
		}
		edited := f.proposal(func(o approval.Object) { o["builder"].(approval.Object)["model"] = loopOtherModel })
		if _, err := f.h.Resolve(t.Context(), edited); refusalCode(err) != approval.ReviewLoopModelUnavailable {
			t.Fatalf("edited model without a check: %v", err)
		}
		if f.checks.Load() != 2 {
			t.Fatal("freeze ran a check itself")
		}
		f.checked(loopOtherModel)
		_, err := f.h.Resolve(t.Context(), edited)
		checkWorktreeFixture(t, err)
	})
	t.Run("stale pass", func(t *testing.T) {
		f := newLoopFixture(t)
		f.checked(loopBuilderModel, loopReviewerModel)
		f.advance(PreflightFresh)
		_, err := f.h.Resolve(t.Context(), f.proposal(nil))
		checkWorktreeFixture(t, err)
		f.advance(time.Millisecond)
		if _, err := f.h.Resolve(t.Context(), f.proposal(nil)); refusalCode(err) != approval.ReviewLoopModelUnavailable {
			t.Fatalf("stale pass: %v", err)
		}
		if got := f.h.preflight.State(loopBuilderModel, f.clock()); got.State != ModelStale {
			t.Fatalf("state %+v", got)
		}
		f.checked(loopBuilderModel, loopReviewerModel) // a new check after the edit page asks for one
		_, err = f.h.Resolve(t.Context(), f.proposal(nil))
		checkWorktreeFixture(t, err)
	})
	t.Run("freeze within the selection ceiling", func(t *testing.T) {
		f := newLoopFixture(t)
		release := make(chan struct{})
		f.h.preflight = NewModelPreflight(t.Context(), f.clock, func(context.Context, string) bool { <-release; return true })
		defer f.h.preflight.Wait()
		defer close(release)
		f.h.preflight.Start(loopBuilderModel, loopReviewerModel)
		if got := f.h.preflight.State(loopBuilderModel, f.clock()); got.State != ModelChecking {
			t.Fatalf("state %+v", got)
		}
		done := make(chan error, 1)
		go func() { _, err := f.h.Resolve(t.Context(), f.proposal(nil)); done <- err }()
		select {
		case err := <-done:
			if refusalCode(err) != approval.ReviewLoopModelUnavailable {
				t.Fatalf("got %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("freeze waited for a running preflight")
		}
	})
}

func TestModelPreflightSendsNoCheckoutContent(t *testing.T) {
	state := t.TempDir()
	checkout := t.TempDir()
	type call struct {
		id      string
		cmd     supervisor.Command
		entries int
	}
	var calls []call
	reply := "openai/gpt-5\n" + loopBuilderModel[:strings.Index(loopBuilderModel, "#")] + "\n"
	exit, cleaned := 0, true
	h := &RunHandler{settings: RunSettings{Opencode: fixtureOpenCode(t), Models: []string{loopBuilderModel},
		Checkouts: []Checkout{{Name: "beacon", Path: checkout}}}, dir: filepath.Join(state, "runs"), now: time.Now,
		env: []string{"HOME=/home/fixture", "PATH=/usr/bin:/bin", "LANG=C"}}
	h.launchPreflight = func(_ context.Context, id string, cmd supervisor.Command) (int, bool) {
		entries, err := os.ReadDir(cmd.Dir.Path)
		checkWorktreeFixture(t, err)
		calls = append(calls, call{id, cmd, len(entries)})
		if _, err := cmd.Output.Stdout.WriteString(reply); err != nil {
			t.Fatal(err)
		}
		return exit, cleaned
	}
	if !h.PreflightModel(t.Context(), loopBuilderModel) {
		t.Fatal("a listed model did not pass")
	}
	c := calls[0]
	info, err := os.Stat(c.cmd.Dir.Path)
	if err == nil || !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the check directory outlived the check: %v %v", info, err)
	}
	want := []string{"models", "--standalone"}
	if !slices.Equal(c.cmd.Args, want) || len(c.cmd.Input) != 0 || c.entries != 0 || c.cmd.Branch != "none" ||
		!approval.ValidID(c.id, "run") || filepath.Dir(filepath.Dir(c.cmd.Dir.Path)) != filepath.Join(state, "preflight") {
		t.Fatalf("command %+v in %s with %d entries", c.cmd.Args, c.cmd.Dir.Path, c.entries)
	}
	for _, value := range append(append([]string{}, c.cmd.Env...), c.cmd.Args...) {
		if strings.Contains(value, checkout) || strings.HasPrefix(value, "PWD=") {
			t.Fatalf("the check carried checkout context: %q", value)
		}
	}
	if _, err := os.Stat(filepath.Join(state, "runs")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("a preflight created run files")
	}
	for name, tc := range map[string]struct {
		reply   string
		exit    int
		cleaned bool
		model   string
	}{
		"non-zero exit":           {reply, 1, true, loopBuilderModel},
		"cleanup not confirmed":   {reply, 0, false, loopBuilderModel},
		"not listed":              {"openai/gpt-5\n", 0, true, loopBuilderModel},
		"only a prefix is listed": {"anthropic/claude-sonnet-4\n", 0, true, loopBuilderModel},
		"unconfigured model":      {reply, 0, true, "fixture/other"},
	} {
		reply, exit, cleaned = tc.reply, tc.exit, tc.cleaned
		before := len(calls)
		if h.PreflightModel(t.Context(), tc.model) {
			t.Errorf("%s passed", name)
		}
		if tc.model != loopBuilderModel && len(calls) != before {
			t.Errorf("%s launched OpenCode", name)
		}
	}
	entries, err := os.ReadDir(filepath.Join(state, "preflight"))
	checkWorktreeFixture(t, err)
	if len(entries) != 0 {
		t.Fatalf("%d check directories were left behind", len(entries))
	}
}

func TestModelPreflightRecordsOnlyPassOrFail(t *testing.T) {
	now := loopT0
	var mu sync.Mutex
	clock := func() time.Time { mu.Lock(); defer mu.Unlock(); return now }
	var runs atomic.Int32
	m := NewModelPreflight(t.Context(), clock, func(_ context.Context, model string) bool { runs.Add(1); return model == "a/pass" })
	m.Start("a/pass", "b/fail", "a/pass")
	m.Wait()
	if runs.Load() != 2 || !m.Passed("a/pass", clock()) || m.Passed("b/fail", clock()) {
		t.Fatalf("runs %d", runs.Load())
	}
	m.Start("a/pass") // a current pass is not checked again
	m.Wait()
	if runs.Load() != 2 {
		t.Fatal("a fresh pass was checked again")
	}
	mu.Lock()
	now = now.Add(PreflightFresh + time.Millisecond)
	mu.Unlock()
	if m.Passed("a/pass", clock()) || m.State("a/pass", clock()).State != ModelStale || m.State("c/none", clock()).State != ModelUnchecked {
		t.Fatal("a stale pass still counts")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	stopped := NewModelPreflight(ctx, clock, func(context.Context, string) bool { t.Error("checked after shutdown"); return true })
	stopped.Start("a/pass")
	stopped.Wait()
}

func TestReviewLoopNeverStarts(t *testing.T) {
	f := newLoopFixture(t)
	if err := f.h.Run(t.Context(), nil, approval.View{}, keychain.Secret{}); !errors.Is(err, approval.ErrTransition) {
		t.Fatal("a loop handler ran")
	}
	if _, err := f.h.Unlock(&approval.Frozen{}, make([]byte, 32)); err == nil {
		t.Fatal("an incomplete statement unlocked")
	}
}

// The model check through the real reaper: a pass needs the listing, the leader's exit 0 and the
// reaper's confirmed cleanup before the limit.
func TestModelPreflightNeedsConfirmedCleanup(t *testing.T) {
	dir, err := os.MkdirTemp("", "bpf-")
	checkWorktreeFixture(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	checkWorktreeFixture(t, os.Chmod(dir, 0o700))
	dir, err = filepath.EvalSymlinks(dir)
	checkWorktreeFixture(t, err)
	lock, err := approval.LockInstance(dir)
	checkWorktreeFixture(t, err)
	t.Cleanup(func() { checkWorktreeFixture(t, approval.CloseInstance(dir, lock)) })
	sup, err := supervisor.Open(t.Context(), dir, lock, supervisor.Options{Grace: 5 * time.Second, KillWait: 2 * time.Second})
	checkWorktreeFixture(t, err)
	t.Cleanup(func() { checkWorktreeFixture(t, sup.Close()) })
	self, err := os.Executable()
	checkWorktreeFixture(t, err)
	cwd, err := os.Getwd()
	checkWorktreeFixture(t, err)
	cwd, err = filepath.EvalSymlinks(cwd)
	checkWorktreeFixture(t, err)
	fixture, err := os.MkdirTemp(cwd, ".opencode-fixture-")
	checkWorktreeFixture(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(fixture) })
	program := filepath.Join(fixture, "opencode")
	if os.Link(self, program) != nil {
		binary, err := os.ReadFile(self)
		checkWorktreeFixture(t, err)
		checkWorktreeFixture(t, os.WriteFile(program, binary, 0o700))
	}
	h := &RunHandler{settings: RunSettings{Opencode: program, Models: []string{"test/one", "test/two#high", "test/absent"}},
		dir: filepath.Join(dir, "runs"), sup: sup, parent: t.Context(), now: time.Now,
		env: []string{"HOME=" + dir, "PATH=/usr/bin:/bin", "LANG=C"}, preflightLimit: 3 * time.Second}
	mode := func(m string) {
		checkWorktreeFixture(t, os.WriteFile(filepath.Join(fixture, "mode"), []byte(m), 0o600))
	}
	for _, tc := range []struct {
		mode, model string
		pass        bool
	}{
		{"list", "test/one", true},
		{"list", "test/two#high", true}, // the listing names the model; variants are not listed
		{"list", "test/absent", false},
		{"fail", "test/one", false},
		{"linger", "test/one", false}, // exit 0 and listed, but cleanup is not confirmed by the limit
		{"hang", "test/one", false},   // the limit is a failure
	} {
		mode(tc.mode)
		start := time.Now()
		if got := h.PreflightModel(t.Context(), tc.model); got != tc.pass {
			t.Errorf("%s %s: pass = %v", tc.mode, tc.model, got)
		}
		if took := time.Since(start); took > 20*time.Second {
			t.Errorf("%s took %s", tc.mode, took)
		}
	}
	entries, err := os.ReadDir(filepath.Join(dir, "preflight"))
	checkWorktreeFixture(t, err)
	if len(entries) != 0 {
		t.Fatalf("%d check directories were left behind", len(entries))
	}
	// Given time for the reaper to kill the descendant and confirm cleanup, the same job passes.
	mode("linger")
	h.preflightLimit = 15 * time.Second
	if !h.PreflightModel(t.Context(), "test/one") {
		t.Error("a listed model did not pass once cleanup was confirmed")
	}
	if !sup.Ready() {
		t.Fatal("supervision ended")
	}
}
