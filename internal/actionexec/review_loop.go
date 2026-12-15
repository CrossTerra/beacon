package actionexec

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/keychain"
	"github.com/CrossTerra/beacon/internal/supervisor"
)

// The released routines whose first fenced markdown block a loop statement binds (DEC-101).
const (
	BuilderLimitsRoutine = "builder-limits"
	ReviewLimitsRoutine  = "review-limits"
)

const (
	ghLoopRepository githubReadStep = "repository"
	ghLoopPull       githubReadStep = "pull request"
)

// ReviewLoopHandler checks and freezes agent.review_loop statements and, once EnableEngine is
// called, advances approved loops. A loop never starts through Run: the dispatcher starts it
// after its approval commits.
type ReviewLoopHandler struct {
	runs    *RunHandler
	github  *reviewLoopGitHub
	routine func(context.Context, string) (string, error) // released routine text, read with the approval-app key
	now     func() time.Time
	loop    *loopEngine
	// intakeGit runs the one Git command allowed before approval: the read-only partial-clone
	// check. Nil until EnableEngine; intake then refuses with git_unavailable.
	intakeGit gitRunner
}

// NewReviewLoopHandler needs agent runs, the GitHub action provider and the released-routine read.
func NewReviewLoopHandler(runs *RunHandler, p *Providers, routine func(context.Context, string) (string, error), now func() time.Time) (*ReviewLoopHandler, error) {
	g := p.reviewLoopGitHub()
	if runs == nil || g == nil || routine == nil || now == nil {
		return nil, errors.New("review loops need agent runs, GitHub actions and the playbook")
	}
	return &ReviewLoopHandler{runs: runs, github: g, routine: routine, now: now}, nil
}

// CheckIntake applies intake's checks to a proposer's request before it is journaled: the
// statement rules, configured models and checkout, the worktree root and worktrees, the
// repository allowlist for create and, for an existing PR, that it is open and not a draft.
func (h *ReviewLoopHandler) CheckIntake(ctx context.Context, r approval.Request) error {
	if r.Type != approval.ReviewLoop {
		return approval.Invalid("/type")
	}
	params := approval.NormalizeReviewLoopParams(r.Params, h.now())
	if err := approval.CheckReviewLoopIntake(params, h.now()); err != nil {
		return err
	}
	if err := h.checkModels(params); err != nil {
		return err
	}
	dirs, err := h.directories(params)
	if err != nil {
		return err
	}
	if err := h.checkBranch(params); err != nil {
		return err
	}
	if h.loop != nil {
		if err := h.loop.journal.LoopCapacity(params, &dirs); err != nil {
			return err
		}
	}
	if err := h.github.intake(ctx, params); err != nil {
		return err
	}
	return h.intakePartialClone(ctx, params)
}

func gitUnavailable() error {
	return approval.Refusal{Code: "git_unavailable", Detail: "Git is missing or unsafe; review loops need a vetted Git."}
}

// checkBranch refuses a builder branch Git would not accept, or one the checkout already has when
// the loop is to create it. It reads refs with Beacon's own reader and runs no Git.
func (h *ReviewLoopHandler) checkBranch(params approval.Object) error {
	if CheckGit(h.runs.settings.Git) != nil {
		return gitUnavailable()
	}
	branch, _ := params["branch"].(string)
	if !validGitBranch(branch) {
		return approval.Invalid("/params/branch")
	}
	if _, createAt := approval.ReviewLoopWorktree(params, "builder"); createAt == "" {
		return nil
	}
	target, err := h.runs.target(approval.Object{"checkout": params["checkout"]})
	if err != nil {
		return err
	}
	pin, err := target.pin()
	if err != nil {
		return err
	}
	defer pin.Close()
	_, exists, err := pin.BranchCommit(branch)
	if err != nil {
		return refusal("checkout_changed")
	}
	if exists {
		return approval.Refusal{Code: "worktree_branch_exists", Detail: "The checkout already has a local branch with this name."}
	}
	return nil
}

// intakePartialClone is the only Git that runs before approval: `config --get-regexp` in the
// checkout, which reads configuration, writes nothing and contacts no remote.
func (h *ReviewLoopHandler) intakePartialClone(ctx context.Context, params approval.Object) error {
	if h.intakeGit == nil {
		return gitUnavailable()
	}
	target, err := h.runs.target(approval.Object{"checkout": params["checkout"]})
	if err != nil {
		return err
	}
	pin, err := target.pin()
	if err != nil {
		return err
	}
	defer pin.Close()
	head, err := pin.Branch()
	if err != nil {
		return refusal("checkout_changed")
	}
	res, err := h.intakeGit.run(ctx, pin, head, gitPartialClone())
	if err != nil {
		return gitUnavailable()
	}
	switch partialCloneStop(res).reason {
	case "":
		return nil
	case "partial_clone_unsupported":
		return approval.Refusal{Code: "partial_clone_unsupported", Detail: "Review loops do not support partial clones."}
	}
	return gitUnavailable()
}

func (h *ReviewLoopHandler) checkModels(params approval.Object) error {
	for _, role := range []string{"builder", "reviewer"} {
		if !slices.Contains(h.runs.settings.Models, approval.ReviewLoopModel(params, role)) {
			return approval.Refusal{Code: approval.ReviewLoopModelUnavailable, Detail: "The " + role + " model is not configured."}
		}
	}
	return nil
}

// symlinkFreePath checks each component of an absolute path without following symlinks. A
// symlink anywhere, or a symlink loop (ELOOP), is worktree_symlink; only genuine absence on a
// symlink-free path is the missing code; any other failure is unavailable.
func symlinkFreePath(path, missing string) error {
	symlink := approval.Refusal{Code: "worktree_symlink", Detail: "The checkout and its worktree root must be their own real paths, not reached through a symlink."}
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return refusal(missing)
	}
	current := "/"
	for _, part := range strings.Split(strings.TrimPrefix(path, "/"), "/") {
		if part == "" {
			continue
		}
		current = filepath.Join(current, part)
		info, err := os.Lstat(current)
		switch {
		case err == nil && info.Mode()&os.ModeSymlink != 0, errors.Is(err, syscall.ELOOP):
			return symlink
		case errors.Is(err, os.ErrNotExist):
			return refusal(missing)
		case err != nil:
			return refusal("unavailable")
		}
	}
	return nil
}

// directories checks the checkout and both worktrees by DEC-59/DEC-60's directory checks and
// returns their identities. A worktree with create_at must not exist yet; one without must.
func (h *ReviewLoopHandler) directories(params approval.Object) (approval.ReviewLoopDirectories, error) {
	var d approval.ReviewLoopDirectories
	checkout := approval.Object{"checkout": params["checkout"]}
	target, err := h.runs.target(checkout)
	if err != nil {
		return d, err
	}
	if target.checkout.Worktrees == "" {
		return d, approval.Refusal{Code: "worktree_root_unconfigured", Detail: "This checkout has no configured worktree root."}
	}
	// A loop refuses, rather than resolves, a checkout or worktree root reached through a symlink.
	for _, p := range []struct{ path, missing string }{{target.checkout.Path, "checkout_missing"}, {target.checkout.Worktrees, "worktree_missing"}} {
		if err := symlinkFreePath(p.path, p.missing); err != nil {
			return d, err
		}
	}
	root, err := supervisor.PinDirectory(target.checkout.Worktrees)
	switch {
	case errors.Is(err, syscall.ENOENT):
		return d, refusal("worktree_missing")
	case errors.Is(err, syscall.ELOOP):
		return d, approval.Refusal{Code: "worktree_symlink", Detail: "The checkout and its worktree root must be their own real paths, not reached through a symlink."}
	case err != nil:
		return d, refusal("unavailable") // for example a regular file where the root should be
	}
	d.Root = checkoutID(root)
	_ = root.Close()
	pin, err := target.pin()
	if err != nil {
		return d, err
	}
	branch, err := pin.Branch()
	ok := err == nil && branch != "none" && pin.MatchesPath()
	d.Checkout = checkoutID(pin)
	_ = pin.Close()
	if !ok {
		return d, refusal("checkout_missing")
	}
	for _, role := range []string{"builder", "reviewer"} {
		name, createAt := approval.ReviewLoopWorktree(params, role)
		if createAt != "" {
			if _, err := os.Lstat(filepath.Join(target.checkout.Worktrees, name)); !errors.Is(err, os.ErrNotExist) {
				return d, approval.Refusal{Code: "worktree_exists", Detail: "The " + role + " worktree already exists; omit create_at to use it."}
			}
			continue
		}
		wt := runTarget{checkout: target.checkout, worktree: name}
		pin, err := wt.pin()
		if err != nil {
			return d, err
		}
		_, err = pin.Branch()
		ok := err == nil && pin.MatchesPath()
		id := checkoutID(pin)
		_ = pin.Close()
		if !ok {
			return d, worktreeRefusal(err, "worktree_missing")
		}
		if role == "builder" {
			d.Builder = id
		} else {
			d.Reviewer = id
		}
	}
	return d, nil
}

// Resolve checks a pending loop for review with the models the page selected already in its
// parameters, and binds what freeze needs: the released limits texts, the GitHub identities and
// the local directory identities. Models are checked only against the configured list, as for
// agent.run: no OpenCode process starts before approval, and a model the provider refuses is found
// at the loop's first launch (DEC-105).
func (h *ReviewLoopHandler) Resolve(ctx context.Context, p approval.Proposal) (approval.Resolved, error) {
	if p.Type != approval.ReviewLoop {
		return approval.Resolved{}, approval.Invalid("/type")
	}
	if p.Status == "needs_reapproval" {
		return h.resolveReapproval(ctx, p)
	}
	if err := approval.CheckReviewLoopStatement(p.Params); err != nil {
		return approval.Resolved{}, err
	}
	builder, reviewer := approval.ReviewLoopModel(p.Params, "builder"), approval.ReviewLoopModel(p.Params, "reviewer")
	if !approval.ReviewModelsIndependent(builder, reviewer) {
		return approval.Resolved{}, approval.Refusal{Code: approval.ReviewNotIndependent}
	}
	if err := h.checkModels(p.Params); err != nil {
		return approval.Resolved{}, err
	}
	if err := h.runs.checkOpenCode(); err != nil {
		return approval.Resolved{}, err
	}
	dirs, err := h.directories(p.Params)
	if err != nil {
		return approval.Resolved{}, err
	}
	if err := h.checkBranch(p.Params); err != nil {
		return approval.Resolved{}, err
	}
	limits, err := h.limits(ctx)
	if err != nil {
		return approval.Resolved{}, err
	}
	bound, facts, err := h.github.bind(ctx, p.Params)
	if err != nil {
		return approval.Resolved{}, err
	}
	target, _ := h.runs.target(approval.Object{"checkout": p.Params["checkout"]})
	facts["Checkout"] = target.checkout.Path
	for _, role := range []string{"builder", "reviewer"} {
		name, createAt := approval.ReviewLoopWorktree(p.Params, role)
		path := filepath.Join(target.checkout.Worktrees, name)
		if createAt != "" {
			path += " (Beacon creates it at " + createAt + ")"
		}
		facts[strings.ToUpper(role[:1])+role[1:]+" worktree"] = path
	}
	return approval.Resolved{Binding: bound, AccountLabel: bound.Account, DestinationLabel: approval.ReviewLoopTarget(p.Params),
		Facts: facts, Limits: &limits, Directories: &dirs}, nil
}

// limits reads both released routines and takes the first fenced markdown block of each.
func (h *ReviewLoopHandler) limits(ctx context.Context) (approval.ReviewLoopLimits, error) {
	ctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	var texts [2]string
	for i, name := range []string{BuilderLimitsRoutine, ReviewLimitsRoutine} {
		routine, err := h.routine(ctx, name)
		block, ok := approval.ReviewLoopLimitsText(routine)
		if err != nil || !ok || len([]rune(block)) > approval.ReviewLoopTemplateMax {
			return approval.ReviewLoopLimits{}, approval.Refusal{Code: approval.ReviewLoopLimitsUnavailable,
				Detail: "The released " + name + " routine or its markdown block is unavailable."}
		}
		texts[i] = block
	}
	return approval.ReviewLoopLimits{Builder: texts[0], Review: texts[1]}, nil
}

// Unlock opens the GitHub write token after the loop's assertion only when the loop is still to
// create its pull request, its only GitHub write in this build, and authenticates the token's own
// account against the bound write account first. A loop bound to an existing PR, or one whose
// create was already attempted, unseals nothing. The passkey-derived key is not kept; StartLoop
// holds the token in a locked page until the create attempt.
func (h *ReviewLoopHandler) Unlock(f *approval.Frozen, key []byte) (keychain.Secret, error) {
	if len(key) != 32 {
		return keychain.Secret{}, refusal("credential_unavailable")
	}
	if f == nil || f.Limits == nil || f.Directories == nil || !h.github.bound(f) {
		return keychain.Secret{}, refusal("destination_changed")
	}
	if _, create := f.Params["create"]; !create || h.github.pr == nil {
		return keychain.Secret{}, nil
	}
	var status, head string
	if h.loop != nil {
		v, _, err := h.loop.journal.Get(f.ID, h.now())
		if err != nil {
			return keychain.Secret{}, err
		}
		if v.LoopState != nil && (v.LoopState.PRCreateClaimed || v.LoopState.PRNode != "") {
			return keychain.Secret{}, nil
		}
		status = v.Status
		if v.LoopState != nil {
			head = v.LoopState.Head
		}
	}
	write, err := h.github.h.write(key)
	if err != nil || !h.github.h.checkWrite(write) {
		write.Clear()
		return keychain.Secret{}, refusal("credential_unavailable")
	}
	want, _ := f.Destination["write_account"].(int64)
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	if _, err := (githubAPI{h.github.h.provider, write, h.github.engine}).identify(ctx, want); err != nil {
		write.Clear()
		var refused approval.Refusal
		if !errors.As(err, &refused) || refused.Code != "account_mismatch" && refused.Code != "not_a_user" {
			return keychain.Secret{}, refusal("unavailable")
		}
		if status == "needs_reapproval" {
			end := approval.LoopEnd{Outcome: "stopped", Reason: "identity_changed", Head: head}
			_ = h.loop.journal.StopLoopAtReapproval(f.ID, end, h.now())
		}
		return keychain.Secret{}, approval.Refusal{Code: "identity_changed", Detail: "The write token's account is not the one the loop bound."}
	}
	return write, nil
}

// Run never starts a loop; the dispatcher starts it with StartLoop after the approval commits.
func (h *ReviewLoopHandler) Run(context.Context, *approval.Journal, approval.View, keychain.Secret) error {
	return approval.ErrTransition
}

// resolveReapproval offers the persisted statement of a loop a restart stopped, after checking
// every bound identity again. A substitution stops the loop with identity_changed instead.
func (h *ReviewLoopHandler) resolveReapproval(ctx context.Context, p approval.Proposal) (approval.Resolved, error) {
	f, err := h.CheckReapproval(ctx, p.ID)
	if err != nil {
		return approval.Resolved{}, err
	}
	facts := approval.Object{"Resumes": "the loop where the restart stopped it, with the same statement, counters and deadline"}
	return approval.Resolved{Binding: f.Binding, AccountLabel: f.Account, DestinationLabel: approval.ReviewLoopTarget(f.Params),
		Facts: facts, Limits: f.Limits, Directories: f.Directories, Persisted: &f}, nil
}

// CheckReapproval checks every identity a loop that needs reapproval bound, before the fresh
// assertion is offered or committed (DEC-108). A substitution ends the loop.
func (h *ReviewLoopHandler) CheckReapproval(ctx context.Context, id string) (approval.Frozen, error) {
	if h.loop == nil {
		return approval.Frozen{}, refusal("not_configured")
	}
	v, _, err := h.loop.journal.Get(id, h.now())
	if err != nil {
		return approval.Frozen{}, err
	}
	if v.Type != approval.ReviewLoop || v.Status != "needs_reapproval" || v.Frozen == nil || v.Frozen.Directories == nil || v.LoopState == nil {
		return approval.Frozen{}, approval.ErrTransition
	}
	target, err := h.runs.target(approval.Object{"checkout": v.Frozen.Params["checkout"]})
	if err != nil {
		return approval.Frozen{}, err
	}
	// One bounded read, then the directories after it: a GitHub outage refuses this review now
	// instead of holding the caller, and the engine keeps any longer retries in its own worker.
	r := &loopRun{h: h, e: h.loop, id: id, f: v.Frozen, state: v.LoopState, checkout: target.checkout}
	_, stop, err := h.checkGitHub(ctx, h.loop, v.Frozen, v.LoopState, false)
	if errors.Is(err, errLoopPaused) {
		return approval.Frozen{}, refusal("unavailable")
	}
	if err != nil {
		return approval.Frozen{}, err
	}
	if !stop.stopped() {
		stop = r.checkDirectories()
	}
	if stop.stopped() {
		end := approval.LoopEnd{Outcome: "stopped", Reason: stop.reason, Head: v.LoopState.Head}
		if err := h.loop.journal.StopLoopAtReapproval(id, end, h.now()); err != nil {
			return approval.Frozen{}, err
		}
		return approval.Frozen{}, approval.Refusal{Code: stop.reason, Detail: "The loop stopped: a bound identity no longer matches."}
	}
	return *v.Frozen, nil
}

// reviewLoopGitHub reads the identities a loop statement binds with the GitHub read token.
type reviewLoopGitHub struct {
	h      *mergeHandler
	pr     *prCreateHandler // the loop's own PR creation; nil without pr_create_repositories
	repos  map[string]bool  // pr_create_repositories, lowercased
	reads  *budget          // intake
	engine *budget          // identity, head and comparison reads of running loops
}

func (p *Providers) reviewLoopGitHub() *reviewLoopGitHub {
	if p == nil || p.github == nil || p.githubSetupOnly {
		return nil
	}
	g := &reviewLoopGitHub{h: p.github, repos: map[string]bool{}, reads: p.loopIntake, engine: p.loopEngine}
	if p.prCreate != nil {
		g.repos, g.pr = p.prCreate.repos, p.prCreate
	}
	return g
}

func (g *reviewLoopGitHub) bound(f *approval.Frozen) bool {
	n, _ := f.Destination["write_account"].(int64)
	return f.Origin == g.h.binding.Origin && n == g.h.user
}

type loopRepository struct {
	ID       int64  `json:"id"`
	NodeID   string `json:"node_id"`
	FullName string `json:"full_name"`
}

type loopPull struct {
	Number int64  `json:"number"`
	NodeID string `json:"node_id"`
	State  string `json:"state"`
	Merged bool   `json:"merged"`
	Draft  *bool  `json:"draft"`
	Title  string `json:"title"`
	Base   struct {
		Ref  string         `json:"ref"`
		Repo loopRepository `json:"repo"`
	} `json:"base"`
	Head struct {
		Ref  string         `json:"ref"`
		SHA  string         `json:"sha"`
		Repo loopRepository `json:"repo"`
	} `json:"head"`
}

type loopTarget struct {
	user     githubUser
	repo     loopRepository
	pull     loopPull
	hasPull  bool
	repoName string
}

func (g *reviewLoopGitHub) read(ctx context.Context, a githubAPI, params approval.Object, allowlist bool) (loopTarget, error) {
	t := loopTarget{repoName: strings.ToLower(fmt.Sprint(params["repo"]))}
	if _, create := params["create"]; allowlist && create && !g.repos[t.repoName] {
		return t, approval.Refusal{Code: "repository_not_configured", Detail: "Add the repository to pr_create_repositories to let a loop open its pull request."}
	}
	var err error
	if t.user, err = a.identify(ctx, g.h.user); err != nil {
		return t, err
	}
	ans, err := a.get(ctx, ghLoopRepository, "/repos/"+t.repoName, nil)
	if err == nil {
		err = ans.decode(&t.repo)
	}
	if err != nil {
		return t, ghLoopRepository.explain(ctx, ans.status, err)
	}
	if t.repo.ID <= 0 || t.repo.ID > 1<<53-1 || !approval.ValidGitHubNodeID(t.repo.NodeID) || !strings.EqualFold(t.repo.FullName, t.repoName) {
		return t, ghLoopRepository.unavailable("incomplete or invalid response")
	}
	n, ok := params["pr"].(int64)
	if !ok {
		return t, nil
	}
	ans, err = a.get(ctx, ghLoopPull, "/repos/"+t.repoName+"/pulls/"+strconv.FormatInt(n, 10), nil)
	if err == nil && ans.status == http.StatusNotFound {
		return t, refusal("pr_missing")
	}
	if err == nil {
		err = ans.decode(&t.pull)
	}
	if err != nil {
		return t, ghLoopPull.explain(ctx, ans.status, err)
	}
	p := t.pull
	switch {
	case p.Number != n || !approval.ValidGitHubNodeID(p.NodeID) || p.Draft == nil || p.State == "" || p.Base.Repo.ID != t.repo.ID:
		return t, ghLoopPull.unavailable("incomplete or invalid response")
	case p.State != "open":
		return t, refusal("not_open")
	case *p.Draft:
		return t, approval.Refusal{Code: approval.ReviewLoopPRDraft, Detail: "The pull request is a draft. Mark it ready for review first."}
	case p.Base.Ref != params["base"]:
		return t, refusal("base_changed")
	case p.Head.Ref != params["branch"] || p.Head.Repo.ID != t.repo.ID:
		return t, approval.Refusal{Code: "branch_mismatch", Detail: "The pull request's head is not this repository's named branch."}
	case !sha40.MatchString(p.Head.SHA):
		return t, ghLoopPull.unavailable("incomplete or invalid response")
	}
	t.hasPull = true
	return t, nil
}

// intake runs the allowlist check and, for an existing PR, the open and non-draft read.
func (g *reviewLoopGitHub) intake(ctx context.Context, params approval.Object) error {
	if _, create := params["create"]; create {
		if !g.repos[strings.ToLower(fmt.Sprint(params["repo"]))] {
			return approval.Refusal{Code: "repository_not_configured", Detail: "Add the repository to pr_create_repositories to let a loop open its pull request."}
		}
		return nil
	}
	leave, err := g.reads.enter()
	if err != nil {
		return err
	}
	defer leave()
	release, err := g.reads.reserveOpen()
	if err != nil {
		return err
	}
	if err := g.reads.take(g.h.now()); err != nil {
		release()
		return err
	}
	read, err := intakeOpen(ctx, release, g.h.reader, keychain.Secret.Clear)
	if err != nil {
		return err
	}
	defer read.Clear()
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	_, err = g.read(ctx, githubAPI{g.h.provider, read, g.reads}, params, true)
	return err
}

// identities reads what a running loop's GitHub identities are now, with the read token and the
// engine's own read budget, and the pull request's head. The write account is the configured user
// the write token was verified as when saved; the loop's PR creation reads the write token's
// account itself before its write.
func (g *reviewLoopGitHub) identities(ctx context.Context, params approval.Object) (loopIdentity, error) {
	// The vault open cannot be cancelled: wait for it only within ctx, so a slow open can
	// never hold a caller (the dispatcher at reapproval) past its own bound.
	read, release, err := g.h.readCredential(approval.WithBoundedCredentialWait(ctx), g.engine, true)
	if err != nil {
		return loopIdentity{}, err
	}
	defer release()
	ctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	t, err := g.read(ctx, githubAPI{g.h.provider, read, g.engine}, params, false)
	var refused approval.Refusal
	if errors.As(err, &refused) && refused.Code == "not_open" && t.pull.Merged {
		return loopIdentity{}, refusal("pr_merged")
	}
	if err != nil {
		return loopIdentity{}, err
	}
	id := loopIdentity{origin: g.h.binding.Origin, readAccount: t.user.ID, writeAccount: g.h.user, repoNode: t.repo.NodeID}
	if t.hasPull {
		id.prNode, id.head = t.pull.NodeID, t.pull.Head.SHA
	}
	return id, nil
}

// branchHead reads the head branch's tip with the read token, before the loop's own pull request
// exists. A missing branch is head_missing.
func (g *reviewLoopGitHub) branchHead(ctx context.Context, params approval.Object) (string, error) {
	read, release, err := g.h.readCredential(approval.WithBoundedCredentialWait(ctx), g.engine, true)
	if err != nil {
		return "", err
	}
	defer release()
	ctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	repo := strings.ToLower(fmt.Sprint(params["repo"]))
	return githubAPI{g.h.provider, read, g.engine}.branchSHA(ctx, "/repos/"+repo, ghPRHead, fmt.Sprint(params["branch"]))
}

// compare reads GitHub's comparison of base...head with the read token: ahead, identical, behind
// or diverged. A commit GitHub does not know is not_found.
func (g *reviewLoopGitHub) compare(ctx context.Context, params approval.Object, base, head string) (string, error) {
	if !sha40.MatchString(base) || !sha40.MatchString(head) {
		return "", refusal("not_found")
	}
	read, release, err := g.h.readCredential(approval.WithBoundedCredentialWait(ctx), g.engine, true)
	if err != nil {
		return "", err
	}
	defer release()
	ctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	repo := strings.ToLower(fmt.Sprint(params["repo"]))
	ans, err := githubAPI{g.h.provider, read, g.engine}.get(ctx, ghPRCompare, "/repos/"+repo+"/compare/"+base+"..."+head, url.Values{"per_page": {"1"}})
	if err == nil && ans.status == http.StatusNotFound {
		return "", refusal("not_found")
	}
	var c struct {
		Status   string `json:"status"`
		AheadBy  *int64 `json:"ahead_by"`
		BehindBy *int64 `json:"behind_by"`
	}
	if err == nil {
		err = ans.decode(&c)
	}
	if err != nil {
		return "", ghPRCompare.explain(ctx, ans.status, err)
	}
	switch {
	case c.AheadBy == nil || c.BehindBy == nil || *c.AheadBy < 0 || *c.BehindBy < 0:
	case c.Status == "ahead" && *c.AheadBy > 0 && *c.BehindBy == 0, c.Status == "identical" && *c.AheadBy == 0 && *c.BehindBy == 0,
		c.Status == "behind" && *c.AheadBy == 0 && *c.BehindBy > 0, c.Status == "diverged" && *c.AheadBy > 0 && *c.BehindBy > 0:
		return c.Status, nil
	}
	return "", ghPRCompare.unavailable("incomplete or invalid response")
}

// bind reads the GitHub identities at freeze: the API origin, the account of both tokens, and the
// repository and PR node IDs. The write token stays sealed until the assertion, so its account is
// the configured user the token was verified as when saved; every write checks it again.
func (g *reviewLoopGitHub) bind(ctx context.Context, params approval.Object) (approval.Binding, approval.Object, error) {
	read, release, err := g.h.preflightCredential(ctx)
	if err != nil {
		return approval.Binding{}, nil, err
	}
	defer release()
	ctx, cancel := providerReadContext(ctx)
	defer cancel()
	t, err := g.read(ctx, githubAPI{g.h.provider, read, g.h.preflight}, params, true)
	if err != nil {
		return approval.Binding{}, nil, err
	}
	var prNode any
	facts := approval.Object{}
	if t.hasPull {
		prNode = t.pull.NodeID
		facts["Pull request title"] = oneLine(t.pull.Title, 256)
	}
	return approval.Binding{Origin: g.h.binding.Origin, Account: t.user.Login, Destination: approval.Object{
		"repository_node": t.repo.NodeID, "pr_node": prNode, "base": params["base"], "branch": params["branch"],
		"checkout_id": params["checkout"], "read_account": t.user.ID, "write_account": g.h.user,
	}}, facts, nil
}
