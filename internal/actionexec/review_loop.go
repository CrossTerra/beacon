package actionexec

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/keychain"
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

// ReviewLoopHandler checks and freezes agent.review_loop statements. This build has no loop
// engine: an approved statement is recorded and starts nothing, so Run never dispatches.
type ReviewLoopHandler struct {
	runs      *RunHandler
	github    *reviewLoopGitHub
	routine   func(context.Context, string) (string, error) // released routine text, read with the approval-app key
	preflight *ModelPreflight
	now       func() time.Time
}

// NewReviewLoopHandler needs agent runs, the GitHub action provider, the released-routine read
// and the model preflight record.
func NewReviewLoopHandler(runs *RunHandler, p *Providers, routine func(context.Context, string) (string, error), preflight *ModelPreflight, now func() time.Time) (*ReviewLoopHandler, error) {
	g := p.reviewLoopGitHub()
	if runs == nil || g == nil || routine == nil || preflight == nil || now == nil {
		return nil, errors.New("review loops need agent runs, GitHub actions, the playbook and model preflight")
	}
	return &ReviewLoopHandler{runs: runs, github: g, routine: routine, preflight: preflight, now: now}, nil
}

// Preflight is the model check record the review page reads and starts checks through.
func (h *ReviewLoopHandler) Preflight() *ModelPreflight { return h.preflight }

// Proposed starts the model preflight for a newly recorded loop's two models (DEC-105).
func (h *ReviewLoopHandler) Proposed(p approval.Proposal) {
	if p.Type == approval.ReviewLoop {
		h.preflight.Start(approval.ReviewLoopModel(p.Params, "builder"), approval.ReviewLoopModel(p.Params, "reviewer"))
	}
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
	if _, err := h.directories(params); err != nil {
		return err
	}
	return h.github.intake(ctx, params)
}

func (h *ReviewLoopHandler) checkModels(params approval.Object) error {
	for _, role := range []string{"builder", "reviewer"} {
		if !slices.Contains(h.runs.settings.Models, approval.ReviewLoopModel(params, role)) {
			return approval.Refusal{Code: approval.ReviewLoopModelUnavailable, Detail: "The " + role + " model is not configured."}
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
// the local directory identities. It never starts a preflight or waits for one.
func (h *ReviewLoopHandler) Resolve(ctx context.Context, p approval.Proposal) (approval.Resolved, error) {
	if p.Type != approval.ReviewLoop {
		return approval.Resolved{}, approval.Invalid("/type")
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
	at := h.now()
	for _, model := range []string{builder, reviewer} {
		if !h.preflight.Passed(model, at) {
			return approval.Resolved{}, approval.Refusal{Code: approval.ReviewLoopModelUnavailable,
				Detail: "No model check of " + model + " passed in the last ten minutes. Check the selected models on the proposal page first."}
		}
	}
	if err := h.runs.checkOpenCode(); err != nil {
		return approval.Resolved{}, err
	}
	dirs, err := h.directories(p.Params)
	if err != nil {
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

// Unlock opens no write credential: without an engine there is nothing to hold it for.
func (h *ReviewLoopHandler) Unlock(f *approval.Frozen, key []byte) (keychain.Secret, error) {
	if len(key) != 32 {
		return keychain.Secret{}, refusal("credential_unavailable")
	}
	if f == nil || f.Limits == nil || f.Directories == nil || !h.github.bound(f) {
		return keychain.Secret{}, refusal("destination_changed")
	}
	return keychain.Secret{}, nil
}

// Run never starts a loop in this build; the dispatcher records the approval only.
func (h *ReviewLoopHandler) Run(context.Context, *approval.Journal, approval.View, keychain.Secret) error {
	return approval.ErrTransition
}

// reviewLoopGitHub reads the identities a loop statement binds with the GitHub read token.
type reviewLoopGitHub struct {
	h     *mergeHandler
	repos map[string]bool // pr_create_repositories, lowercased
	reads *budget
}

func (p *Providers) reviewLoopGitHub() *reviewLoopGitHub {
	if p == nil || p.github == nil || p.githubSetupOnly {
		return nil
	}
	g := &reviewLoopGitHub{h: p.github, repos: map[string]bool{}, reads: p.loopIntake}
	if p.prCreate != nil {
		g.repos = p.prCreate.repos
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
	Draft  *bool  `json:"draft"`
	Title  string `json:"title"`
	Base   struct {
		Ref  string         `json:"ref"`
		Repo loopRepository `json:"repo"`
	} `json:"base"`
	Head struct {
		Ref  string         `json:"ref"`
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

func (g *reviewLoopGitHub) read(ctx context.Context, a githubAPI, params approval.Object) (loopTarget, error) {
	t := loopTarget{repoName: strings.ToLower(fmt.Sprint(params["repo"]))}
	if _, create := params["create"]; create && !g.repos[t.repoName] {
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
	if err := g.reads.take(g.h.now()); err != nil {
		return err
	}
	read, err := g.h.reader()
	if err != nil {
		return err
	}
	defer read.Clear()
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	_, err = g.read(ctx, githubAPI{g.h.provider, read, g.reads}, params)
	return err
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
	t, err := g.read(ctx, githubAPI{g.h.provider, read, g.h.preflight}, params)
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
