package actionexec

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/CrossTerra/beacon/internal/approval"
)

func TestRunWorktreeTargets(t *testing.T) {
	git, err := exec.LookPath("git")
	if err != nil {
		t.Skip("git is needed for the worktree fixtures")
	}
	dir, err := filepath.EvalSymlinks(t.TempDir())
	checkWorktreeFixture(t, err)
	root, a, b := filepath.Join(dir, "root"), filepath.Join(dir, "a"), filepath.Join(dir, "b")
	checkWorktreeFixture(t, os.Mkdir(root, 0o700))
	runGit := func(cwd string, args ...string) {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), git, args...)
		cmd.Dir = cwd
		cmd.Env = []string{"HOME=" + dir, "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=" + os.DevNull}
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	for _, repo := range []string{a, b} {
		runGit(dir, "init", repo)
		runGit(repo, "-c", "user.name=Fixture", "-c", "user.email=fixture@example.test", "commit", "--allow-empty", "-m", "initial")
	}
	good, stale := filepath.Join(root, "good"), filepath.Join(root, "removed")
	runGit(a, "worktree", "add", "-b", "fixture-branch", good)
	runGit(a, "worktree", "add", "--detach", stale)
	runGit(b, "worktree", "add", "--detach", filepath.Join(root, "foreign"))
	runGit(a, "clone", "--local", a, filepath.Join(root, "clone"))
	checkWorktreeFixture(t, os.Symlink(good, filepath.Join(root, "symlink")))
	stalePointer, err := os.ReadFile(filepath.Join(stale, ".git"))
	checkWorktreeFixture(t, err)
	// A filesystem removal leaves the Git administrative directory in place.
	checkWorktreeFixture(t, os.Remove(filepath.Join(stale, ".git")))
	checkWorktreeFixture(t, os.Remove(stale))
	checkWorktreeFixture(t, os.Mkdir(filepath.Join(root, "stale"), 0o700))
	checkWorktreeFixture(t, os.WriteFile(filepath.Join(root, "stale", ".git"), stalePointer, 0o600))
	checkWorktreeFixture(t, os.Mkdir(filepath.Join(root, "sub"), 0o700))
	runGit(a, "worktree", "add", "--detach", filepath.Join(root, "sub", "nested"))
	alias := filepath.Join(dir, "alias")
	checkWorktreeFixture(t, os.Symlink(root, alias))
	h := &RunHandler{settings: RunSettings{Checkouts: []Checkout{{Name: "a", Path: a, Worktrees: root},
		{Name: "alias", Path: a, Worktrees: alias}, {Name: "no-root", Path: a}}}}
	for _, tc := range []struct{ checkout, name, code string }{
		{"a", "good", ""},
		{"a", "foreign", "not_checkout_worktree"},
		{"a", "clone", "not_checkout_worktree"},
		{"a", "symlink", "worktree_symlink"},
		{"a", "removed", "worktree_missing"},
		{"a", "stale", "worktree_backlink_invalid"},
		{"a", "sub/nested", "worktree_outside_root"},
		{"alias", "good", "worktree_symlink"},
		{"no-root", "good", "worktree_root_unconfigured"},
	} {
		t.Run(tc.checkout+"/"+tc.name, func(t *testing.T) {
			params := approval.Object{"checkout": tc.checkout, "worktree": tc.name, "model": "fixture/model", "prompt": "p"}
			if tc.name == "sub/nested" && approval.Run.CheckParams(params) != approval.Invalid("/params/worktree") {
				t.Fatal("intake accepted a nested name")
			}
			target, err := h.target(params)
			if err == nil {
				pin, pinErr := target.pin()
				err = pinErr
				if err == nil {
					defer pin.Close()
					branch, branchErr := pin.Branch()
					if branchErr != nil {
						err = worktreeRefusal(branchErr, "checkout_changed")
					} else if branch != "fixture-branch" || pin.Path != good || !pin.MatchesPath() {
						t.Fatalf("unexpected pin %s on %s", pin.Path, branch)
					}
				}
			}
			var refused approval.Refusal
			if tc.code == "" && err != nil || tc.code != "" && (!errors.As(err, &refused) || refused.Code != tc.code) {
				t.Fatalf("target error = %v, want %q", err, tc.code)
			}
		})
	}

	// Check a descriptor with relative pointers, then remove the back-link after pinning.
	pointer, err := os.ReadFile(filepath.Join(good, ".git"))
	checkWorktreeFixture(t, err)
	gitdir := strings.TrimSpace(strings.TrimPrefix(string(pointer), "gitdir: "))
	rel, err := filepath.Rel(good, gitdir)
	checkWorktreeFixture(t, err)
	checkWorktreeFixture(t, os.WriteFile(filepath.Join(good, ".git"), []byte("gitdir: "+rel+"\n"), 0o600))
	backlink := filepath.Join(gitdir, "gitdir")
	rel, err = filepath.Rel(gitdir, filepath.Join(good, ".git"))
	checkWorktreeFixture(t, err)
	checkWorktreeFixture(t, os.WriteFile(backlink, []byte(rel+"\n"), 0o600))
	pin, err := (runTarget{checkout: h.settings.Checkouts[0], worktree: "good"}).pin()
	checkWorktreeFixture(t, err)
	defer pin.Close()
	if branch, err := pin.Branch(); err != nil || branch != "fixture-branch" {
		t.Fatalf("relative worktree metadata: %q, %v", branch, err)
	}
	common := filepath.Join(a, ".git")
	commondir := filepath.Join(gitdir, "commondir")
	checkWorktreeFixture(t, os.WriteFile(commondir, []byte(common+"\n"), 0o600))
	if branch, err := pin.Branch(); err != nil || branch != "fixture-branch" {
		t.Fatalf("absolute commondir: %q, %v", branch, err)
	}
	checkWorktreeFixture(t, os.Rename(commondir, commondir+".original"))
	checkWorktreeFixture(t, os.Symlink(commondir+".original", commondir))
	if _, err := pin.Branch(); err == nil || worktreeRefusal(err, "checkout_changed").Error() != "not_checkout_worktree" {
		t.Fatalf("symlinked commondir file: %v", err)
	}
	checkWorktreeFixture(t, os.Remove(commondir))
	commonLink := filepath.Join(dir, "common-link")
	checkWorktreeFixture(t, os.Symlink(common, commonLink))
	checkWorktreeFixture(t, os.WriteFile(commondir, []byte(commonLink+"\n"), 0o600))
	if _, err := pin.Branch(); err == nil || worktreeRefusal(err, "checkout_changed").Error() != "not_checkout_worktree" {
		t.Fatalf("symlinked common directory: %v", err)
	}
	checkWorktreeFixture(t, os.WriteFile(commondir, []byte(common+"\n"), 0o600))
	checkWorktreeFixture(t, os.Remove(backlink))
	if _, err := pin.Branch(); err == nil || worktreeRefusal(err, "checkout_changed").Error() != "worktree_backlink_invalid" {
		t.Fatalf("missing back-link: %v", err)
	}
}

func TestRunSettingsWorktreesAndPath(t *testing.T) {
	dir := t.TempDir()
	bin, tools := filepath.Join(dir, "bin"), filepath.Join(dir, "tools")
	world := filepath.Join(dir, "world")
	for _, path := range []string{bin, tools, world, filepath.Join(dir, "colon:dir")} {
		checkWorktreeFixture(t, os.Mkdir(path, 0o700))
	}
	checkWorktreeFixture(t, os.Chmod(world, 0o702))
	link := filepath.Join(dir, "symlink")
	checkWorktreeFixture(t, os.Symlink(bin, link))
	file := filepath.Join(dir, "file")
	checkWorktreeFixture(t, os.WriteFile(file, nil, 0o600))
	checkout := Checkout{Name: "test", Path: filepath.Join(dir, "checkout"), Worktrees: filepath.Join(dir, "worktrees")}
	executable, err := VetOpenCode("/usr/bin/true")
	checkWorktreeFixture(t, err)
	s := RunSettings{Opencode: executable, OpenCodeExplicit: true, Models: []string{"fixture/model"}, Checkouts: []Checkout{checkout}, Path: []string{bin, tools}}
	load := func(s RunSettings) (*RunSettings, error) {
		t.Helper()
		data, err := json.Marshal(s)
		checkWorktreeFixture(t, err)
		checkWorktreeFixture(t, os.WriteFile(filepath.Join(dir, runSettingsName), data, 0o600))
		return LoadRunSettings(dir)
	}
	got, err := load(s)
	if err == nil {
		s.Git, s.GitProblem = got.Git, got.GitProblem // discovered from this machine; review loops vet it
	}
	if err != nil || !reflect.DeepEqual(got, &s) {
		t.Fatalf("settings = %+v, %v", got, err)
	}
	t.Setenv("FIXTURE_SERVICE_ONLY", "never in the run")
	h, err := NewRunHandler(context.Background(), *got, dir, nil, nil, nil)
	checkWorktreeFixture(t, err)
	if !strings.Contains(strings.Join(h.env, "\n"), "\nPATH="+bin+":"+tools+":"+filepath.Dir(executable)+":") || strings.Contains(strings.Join(h.env, "\n"), "FIXTURE_SERVICE_ONLY") {
		t.Fatalf("unexpected run environment: %v", h.env)
	}
	for _, path := range []string{"relative", filepath.Join(dir, "missing"), file, world, link, filepath.Join(dir, "colon:dir"), ""} {
		s.Path = []string{path}
		if got, err := load(s); got != nil || !errors.Is(err, errRunSettings) {
			t.Errorf("accepted PATH entry %q: %v, %v", path, got, err)
		}
	}
	s.Path = nil
	s.Checkouts[0].Worktrees = "relative"
	if got, err := load(s); got != nil || !errors.Is(err, errRunSettings) {
		t.Errorf("accepted relative worktree root: %v, %v", got, err)
	}
}

func checkWorktreeFixture(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
