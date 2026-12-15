package actionexec

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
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
	home     string
	gitPath  string
	git      *execGit
	now      time.Time
	mu       sync.Mutex
	draft    bool
	reads    []string
	writes   []string
	routines map[string]string
	repoNode string
	prNode   string
	prState  string
	merged   bool
	base     string // the pull request's base ref
	userID   int64
	// The fake GitHub's branch: its tip (empty when it does not exist), which the pull request's
	// head follows, and the pull request the loop created.
	remote  string
	created *loopCreatedPR
	// post answers the loop's PR creation POST instead of the default 201; nil keeps the default.
	post func(*http.Request) (*http.Response, error)
	// onRead sees each GitHub read before it is answered.
	onRead func(*http.Request)
	// opencode answers each launched run; nil is the default builder and reviewer.
	opencode func(approval.View) fakeRun
	launched []approval.View
	unsealed int // write token unseals
}

// loopCreatedPR is the pull request the fake GitHub opened for the loop's POST.
type loopCreatedPR struct {
	number int64
	node   string
}

func newLoopFixture(t *testing.T) *loopFixture {
	t.Helper()
	git, err := exec.LookPath("git")
	if err != nil {
		t.Skip("git is needed for the worktree fixtures")
	}
	dir, err := filepath.EvalSymlinks(t.TempDir())
	checkWorktreeFixture(t, err)
	if git, err = VetGit(git); err != nil {
		t.Skip("no vetted git for the worktree fixtures")
	}
	f := &loopFixture{t: t, root: filepath.Join(dir, "root"), checkout: filepath.Join(dir, "checkout"), now: loopT0, home: dir, gitPath: git,
		repoNode: "R_kgDOFixture01", prNode: "PR_kwDOFixture42", prState: "open", base: "main", userID: 123,
		routines: map[string]string{
			BuilderLimitsRoutine: "# Builder limits\n\n```markdown\nStay within the brief.\n```\n",
			ReviewLimitsRoutine:  "# Review limits\n\n```markdown\nReview only the named head.\n```\n",
		}}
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
	f.runs = &RunHandler{settings: RunSettings{Opencode: fixtureOpenCode(t), Git: git, Models: []string{loopBuilderModel, loopReviewerModel, loopOtherModel, "anthropic/claude-opus"},
		Checkouts: []Checkout{{Name: "beacon", Path: f.checkout, Worktrees: f.root}, {Name: "no-root", Path: f.checkout}}},
		claims: map[string]*runClaim{}, sup: &supervisor.Supervisor{}, parent: t.Context(), account: "linux:user:fixture", name: "fixture", now: f.clock}
	settings := Settings{GitHub: &GitHubSettings{Origin: "https://api.github.com", UserID: 123, PRCreateRepositories: []string{"Acme/Created"}}}
	p, err := New(settings, t.TempDir(), f.clock, func([]string) http.RoundTripper { return tripFunc(f.github) })
	checkWorktreeFixture(t, err)
	p.github.read = func() (keychain.Secret, error) { return secret("fixture-read"), nil }
	p.github.write = func([]byte) (keychain.Secret, error) {
		f.mu.Lock()
		f.unsealed++
		f.mu.Unlock()
		return secret("fixture-sealed"), nil
	}
	f.h, err = NewReviewLoopHandler(f.runs, p, f.routine, f.clock)
	checkWorktreeFixture(t, err)
	f.git = &execGit{t: t, path: git, home: dir}
	f.h.intakeGit = f.git
	f.remote = f.gitOut(f.checkout, "rev-parse", "HEAD")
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

func (f *loopFixture) routine(_ context.Context, name string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	text, ok := f.routines[name]
	if !ok {
		return "", errors.New("no such routine")
	}
	return text, nil
}

// github is the fake GitHub: GETs with the read or write token, and only the loop's PR creation
// POST with the write token. Any other write fails the test.
func (f *loopFixture) github(r *http.Request) (*http.Response, error) {
	f.mu.Lock()
	auth := r.Header.Get("Authorization")
	path := r.URL.EscapedPath()
	write := r.Method == http.MethodPost && path == "/repos/acme/created/pulls" && auth == "Bearer fixture-sealed"
	if r.Method != http.MethodGet && !write || auth != "Bearer fixture-read" && auth != "Bearer fixture-sealed" {
		f.writes = append(f.writes, r.Method+" "+path)
		f.mu.Unlock()
		f.t.Errorf("unexpected %s %s with %q", r.Method, path, auth)
		return jsonReply(403, nil), nil
	}
	if write {
		f.writes = append(f.writes, r.Method+" "+path)
		post := f.post
		f.mu.Unlock()
		if post != nil {
			return post(r)
		}
		return f.createPR(r)
	}
	f.reads = append(f.reads, path)
	onRead := f.onRead
	f.mu.Unlock()
	if onRead != nil {
		onRead(r)
	}
	f.mu.Lock()
	remote, created, base := f.remote, f.created, f.base
	f.mu.Unlock()
	project := approval.Object{"id": int64(456), "node_id": f.repoNode, "full_name": "Acme/Project"}
	repo := approval.Object{"id": int64(789), "node_id": "R_kgDOCreated", "full_name": "Acme/Created"}
	switch {
	case path == "/user":
		return jsonReply(200, githubUser{ID: f.userID, Type: "User", Login: "fixture-writer"}), nil
	case path == "/repos/acme/project":
		return jsonReply(200, project), nil
	case path == "/repos/acme/created":
		return jsonReply(200, repo), nil
	case path == "/repos/acme/project/pulls/42":
		return jsonReply(200, approval.Object{"number": int64(42), "node_id": f.prNode, "state": f.prState, "merged": f.merged, "draft": f.draft,
			"title": "Fixture title", "base": approval.Object{"ref": base, "repo": project},
			"head": approval.Object{"ref": "feature/loop", "sha": remote, "repo": project}}), nil
	case path == "/repos/acme/created/branches/main":
		return jsonReply(200, approval.Object{"name": "main", "commit": approval.Object{"sha": f.initial()}}), nil
	case path == "/repos/acme/created/branches/feature%2Floop":
		if remote == "" {
			return jsonReply(404, nil), nil
		}
		return jsonReply(200, approval.Object{"name": "feature/loop", "commit": approval.Object{"sha": remote}}), nil
	case path == "/repos/acme/created/pulls" && r.URL.Query().Get("state") == "open":
		pulls := []any{}
		if created != nil {
			pulls = append(pulls, f.createdPR(created, remote))
		}
		return jsonReply(200, pulls), nil
	case created != nil && path == "/repos/acme/created/pulls/"+strconv.FormatInt(created.number, 10):
		return jsonReply(200, f.createdPR(created, remote)), nil
	case strings.HasPrefix(path, "/repos/acme/project/compare/"), strings.HasPrefix(path, "/repos/acme/created/compare/"):
		base, head, _ := strings.Cut(path[strings.LastIndex(path, "/")+1:], "...")
		return f.compare(base, head), nil
	}
	f.t.Errorf("unexpected read %s", path)
	return jsonReply(404, nil), nil
}

func (f *loopFixture) initial() string {
	return f.gitOut(f.checkout, "rev-list", "--max-parents=0", "HEAD")
}

func (f *loopFixture) createdPR(c *loopCreatedPR, head string) approval.Object {
	repo := approval.Object{"id": int64(789), "node_id": "R_kgDOCreated", "full_name": "Acme/Created"}
	return approval.Object{"number": c.number, "node_id": c.node, "state": "open", "draft": false, "title": "Add it", "body": "",
		"user": approval.Object{"id": int64(123), "type": "User", "login": "fixture-writer"},
		"base": approval.Object{"ref": "main", "sha": f.initial(), "repo": repo}, "head": approval.Object{"ref": "feature/loop", "sha": head, "repo": repo}}
}

// createPR is GitHub's 201 for the loop's POST: a new pull request at the branch's tip.
func (f *loopFixture) createPR(r *http.Request) (*http.Response, error) {
	var draft prDraft
	if err := json.NewDecoder(r.Body).Decode(&draft); err != nil || draft.Draft || draft.Head != "feature/loop" || draft.Base != "main" {
		f.t.Errorf("PR creation body %+v %v", draft, err)
	}
	f.mu.Lock()
	f.created = &loopCreatedPR{number: 7, node: "PR_kwDOCreated07"}
	c, remote := f.created, f.remote
	f.mu.Unlock()
	return jsonReply(201, f.createdPR(c, remote)), nil
}

// compare answers GitHub's comparison from the fixture's own commits.
func (f *loopFixture) compare(base, head string) *http.Response {
	cmd := exec.CommandContext(f.t.Context(), f.gitPath, "rev-list", "--left-right", "--count", base+"..."+head)
	cmd.Dir = f.checkout
	cmd.Env = []string{"HOME=" + f.home, "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=" + os.DevNull}
	out, err := cmd.Output()
	if err != nil {
		return jsonReply(404, nil)
	}
	var behind, ahead int64
	if _, err := fmt.Sscan(string(out), &behind, &ahead); err != nil {
		return jsonReply(500, nil)
	}
	status := map[[2]bool]string{{false, false}: "identical", {true, false}: "ahead", {false, true}: "behind", {true, true}: "diverged"}[[2]bool{ahead > 0, behind > 0}]
	return jsonReply(200, approval.Object{"status": status, "ahead_by": ahead, "behind_by": behind, "total_commits": ahead, "files": []any{}})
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
			if tc.setup != nil {
				tc.setup(f)
			}
			p := f.proposal(tc.change)
			if _, err := f.h.Resolve(t.Context(), p); refusalCode(err) != tc.code {
				t.Fatalf("freeze: got %v, want %s", err, tc.code)
			}
			if tc.code == approval.ReviewLoopLimitsUnavailable {
				return // intake does not read routines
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

// Freeze checks only that both models are configured. It starts no OpenCode process: an edited
// model in the allowed list resolves at once, and one outside it is refused.
func TestReviewLoopFreezeChecksOnlyTheModelList(t *testing.T) {
	f := newLoopFixture(t)
	edited := f.proposal(func(o approval.Object) { o["builder"].(approval.Object)["model"] = loopOtherModel })
	if _, err := f.h.Resolve(t.Context(), edited); err != nil {
		t.Fatalf("a configured model edit was refused: %v", err)
	}
	unlisted := f.proposal(func(o approval.Object) { o["reviewer"].(approval.Object)["model"] = "openai/o3" })
	if _, err := f.h.Resolve(t.Context(), unlisted); refusalCode(err) != approval.ReviewLoopModelUnavailable {
		t.Fatalf("an unlisted model: %v", err)
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(f.runs.dir), "preflight")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("freeze prepared an OpenCode job")
	}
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
