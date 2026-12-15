package actionexec

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/keychain"
)

const (
	ghPRRepository githubReadStep = "repository"
	ghPRHead       githubReadStep = "head branch"
	ghPROpen       githubReadStep = "open pull requests"
	ghPRCompare    githubReadStep = "commit comparison"
)

type prCreateHandler struct {
	*provider // the exact same binding, clients and foreground budgets as merge
	user      int64
	repos     map[string]bool
	intake    *budget
	readBacks mergeReadBacks
}

type prDraft struct {
	Head  string `json:"head"`
	Base  string `json:"base"`
	Title string `json:"title"`
	Body  string `json:"body"`
	Draft bool   `json:"draft"`
}

type pinnedPR struct {
	repo, sha string
	prDraft
}

func (h *prCreateHandler) pin(o approval.Object) (pinnedPR, error) {
	if err := approval.PRCreate.CheckParams(o); err != nil {
		return pinnedPR{}, err
	}
	repo := strings.ToLower(o["repo"].(string))
	if !h.repos[repo] {
		return pinnedPR{}, refusal("repository_not_configured")
	}
	return pinnedPR{repo, o["head_sha"].(string), prDraft{
		o["head"].(string), o["base"].(string), o["title"].(string), o["body"].(string), o["draft"].(bool),
	}}, nil
}

func (m pinnedPR) path() string { return "/repos/" + m.repo }

type prRepo struct {
	ID   int64  `json:"id"`
	Name string `json:"full_name"`
}

func (r prRepo) valid() bool { return r.ID > 0 && r.ID <= 1<<53-1 && approval.MergeRepository(r.Name) }

type prRef struct {
	Ref  string `json:"ref"`
	SHA  string `json:"sha"`
	Repo prRepo `json:"repo"`
}

type prReceipt struct {
	Number int64      `json:"number"`
	NodeID string     `json:"node_id"`
	State  string     `json:"state"`
	User   githubUser `json:"user"`
	Head   prRef      `json:"head"`
	Base   prRef      `json:"base"`
	Title  string     `json:"title"`
	Body   string     `json:"body"`
	Draft  *bool      `json:"draft"`
}

func (p prReceipt) matches(m pinnedPR, repoID int64) bool {
	return p.State == "open" && p.Number > 0 && p.Number <= 1<<53-1 && p.Head.Repo.ID == repoID && p.Base.Repo.ID == repoID &&
		strings.EqualFold(p.Head.Repo.Name, m.repo) && strings.EqualFold(p.Base.Repo.Name, m.repo) &&
		p.Head.Ref == m.Head && p.Head.SHA == m.sha && p.Base.Ref == m.Base
}

func (a githubAPI) prRepository(ctx context.Context, m pinnedPR, expected int64) (prRepo, error) {
	var r prRepo
	ans, err := a.get(ctx, ghPRRepository, m.path(), nil)
	if err == nil {
		err = ans.decode(&r)
	}
	if err != nil {
		return prRepo{}, ghPRRepository.explain(ctx, ans.status, err)
	}
	if !r.valid() || !strings.EqualFold(r.Name, m.repo) || expected != 0 && expected != r.ID {
		return prRepo{}, refusal("repository_changed")
	}
	return r, nil
}

func (a githubAPI) prBranch(ctx context.Context, m pinnedPR, step githubReadStep, ref string) (string, error) {
	return a.branchSHA(ctx, m.path(), step, ref)
}

func (a githubAPI) branchSHA(ctx context.Context, repoPath string, step githubReadStep, ref string) (string, error) {
	ans, err := a.get(ctx, step, repoPath+"/branches/"+url.PathEscape(ref), nil)
	if err == nil && ans.status == http.StatusNotFound {
		if step == ghPRHead {
			return "", refusal("head_missing")
		}
		return "", refusal("base_missing")
	}
	var b struct {
		Name   string `json:"name"`
		Commit struct {
			SHA string `json:"sha"`
		} `json:"commit"`
	}
	if err == nil {
		err = ans.decode(&b)
	}
	if err != nil {
		return "", step.explain(ctx, ans.status, err)
	}
	if b.Name != ref || !sha40.MatchString(b.Commit.SHA) {
		return "", step.unavailable("incomplete or invalid response")
	}
	return b.Commit.SHA, nil
}

func (a githubAPI) checkPRHead(ctx context.Context, m pinnedPR) error {
	sha, err := a.prBranch(ctx, m, ghPRHead, m.Head)
	if err == nil && sha != m.sha {
		return refusal("head_moved")
	}
	return err
}

// GitHub filters by owner:branch. Check repository identity too; a fork is not this head.
// Never choose among multiple open requests on the same head, even if one matches the base.
func (a githubAPI) openPR(ctx context.Context, m pinnedPR, repo prRepo) (prReceipt, error) {
	var found prReceipt
	owner, _, _ := strings.Cut(repo.Name, "/")
	err := githubPages(ctx, ghPROpen, func(q url.Values) (answer, error) {
		q.Set("state", "open")
		q.Set("head", owner+":"+m.Head)
		return a.get(ctx, ghPROpen, m.path()+"/pulls", q)
	}, func(ans answer) (int, bool, error) {
		var pulls []prReceipt
		if ans.decode(&pulls) != nil || pulls == nil {
			return 0, false, refusal("unavailable")
		}
		for _, p := range pulls {
			if p.State != "open" || p.Number <= 0 || p.Number > 1<<53-1 || p.Head.Ref != m.Head || !p.Head.Repo.valid() ||
				p.Base.Repo.ID != repo.ID || !strings.EqualFold(p.Base.Repo.Name, m.repo) || !sha40.MatchString(p.Head.SHA) || p.Base.Ref == "" {
				return 0, false, refusal("unavailable")
			}
			if p.Head.Repo.ID != repo.ID && !strings.EqualFold(p.Head.Repo.Name, m.repo) {
				continue // a fork
			}
			if found.Number != 0 {
				return 0, false, refusal("pr_exists")
			}
			found = p
		}
		return len(pulls), false, nil
	})
	return found, err
}

func (h *prCreateHandler) validateIntake(ctx context.Context, r approval.Request) error {
	m, err := h.pin(r.Params)
	if err != nil {
		return err
	}
	leave, err := h.intake.enter()
	if err != nil {
		return err
	}
	defer leave()
	release, err := h.intake.reserveOpen()
	if err != nil {
		return err
	}
	// Refused proposals also consume intake quota. Reserve before opening the vault.
	if err := h.intake.take(h.now()); err != nil {
		release()
		return err
	}
	read, err := intakeOpen(ctx, release, h.reader, keychain.Secret.Clear)
	if err != nil {
		return err
	}
	defer read.Clear()
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	a := githubAPI{h.provider, read, h.intake}
	_, _, _, _, err = h.checkPR(ctx, a, m, 0, false)
	return err
}

// A final check allows an existing matching PR. Intake and review refuse any existing PR for head.
func (h *prCreateHandler) checkPR(ctx context.Context, a githubAPI, m pinnedPR, expected int64, final bool) (githubUser, int64, string, prReceipt, error) {
	u, err := a.identify(ctx, h.user)
	if err != nil {
		return u, 0, "", prReceipt{}, err
	}
	repo, err := a.prRepository(ctx, m, expected)
	if err != nil {
		return u, 0, "", prReceipt{}, err
	}
	base, err := a.prBranch(ctx, m, ghBranchRead, m.Base)
	if err != nil {
		return u, 0, "", prReceipt{}, err
	}
	p, err := a.openPR(ctx, m, repo)
	if err != nil {
		return u, 0, "", prReceipt{}, err
	}
	if err := a.checkPRHead(ctx, m); err != nil { // the last provider read before dispatch
		return u, 0, "", prReceipt{}, err
	}
	if p.Number != 0 && (!final || !p.matches(m, repo.ID)) {
		return u, 0, "", prReceipt{}, refusal("pr_exists")
	}
	return u, repo.ID, base, p, nil
}

func (h *prCreateHandler) Resolve(ctx context.Context, p approval.Proposal) (approval.Resolved, error) {
	m, err := h.pin(p.Params)
	if err != nil {
		return approval.Resolved{}, err
	}
	read, release, err := h.preflightCredential(ctx)
	if err != nil {
		return approval.Resolved{}, err
	}
	defer release()
	ctx, cancel := providerReadContext(ctx)
	defer cancel()
	a := githubAPI{h.provider, read, h.preflight}
	u, id, base, _, err := h.checkPR(ctx, a, m, 0, false)
	if err != nil {
		return approval.Resolved{}, err
	}
	ans, err := a.get(ctx, ghPRCompare, m.path()+"/compare/"+base+"..."+m.sha, url.Values{"per_page": {"1"}})
	var comparison struct {
		Total *int64 `json:"total_commits"`
		Files []struct {
			Additions int64 `json:"additions"`
			Deletions int64 `json:"deletions"`
		} `json:"files"`
	}
	if err == nil {
		err = ans.decode(&comparison)
	}
	if err != nil {
		return approval.Resolved{}, ghPRCompare.explain(ctx, ans.status, err)
	}
	if comparison.Total == nil || *comparison.Total < 0 || *comparison.Total > 1<<53-1 || comparison.Files == nil || len(comparison.Files) > 300 {
		return approval.Resolved{}, ghPRCompare.unavailable("incomplete or invalid response")
	}
	var additions, deletions int64
	for _, f := range comparison.Files {
		if f.Additions < 0 || f.Additions > 1<<53-1 || f.Deletions < 0 || f.Deletions > 1<<53-1 {
			return approval.Resolved{}, ghPRCompare.unavailable("incomplete or invalid response")
		}
		additions += f.Additions
		deletions += f.Deletions
	}
	stats := fmt.Sprintf("%d commits · %d files · +%d / −%d lines", *comparison.Total, len(comparison.Files), additions, deletions)
	if len(comparison.Files) == 300 {
		stats += " (GitHub limits the file and line counts to the first 300 files)"
	}
	return approval.Resolved{Binding: approval.Binding{Origin: h.binding.Origin, Account: h.binding.Account,
		Destination: approval.Object{"repository_id": id, "head": m.Head, "base": m.Base}},
		AccountLabel: oneLine(u.Login, 80), DestinationLabel: m.repo,
		Facts: approval.Object{"Diffstat at review (display only)": stats}}, nil
}

func (h *prCreateHandler) snapshot(f *approval.Frozen) (pinnedPR, int64, error) {
	if !h.bound(f) {
		return pinnedPR{}, 0, refusal("destination_changed")
	}
	m, err := h.pin(f.Params)
	if err != nil {
		return m, 0, err
	}
	id, _ := f.Destination["repository_id"].(int64)
	if id <= 0 || id > 1<<53-1 || f.Destination["head"] != m.Head || f.Destination["base"] != m.Base {
		return m, 0, refusal("destination_changed")
	}
	return m, id, nil
}

func (h *prCreateHandler) finalPR(ctx context.Context, m pinnedPR, id int64, write keychain.Secret) (prReceipt, error) {
	leave, err := h.final.enter()
	if err != nil {
		return prReceipt{}, err
	}
	defer leave()
	ctx, cancel := providerReadContext(ctx)
	defer cancel()
	_, _, _, p, err := h.checkPR(ctx, githubAPI{h.provider, write, h.final}, m, id, true)
	return p, err
}

func (h *prCreateHandler) Run(ctx context.Context, j *approval.Journal, v approval.View, write keychain.Secret) error {
	if !j.MayDispatch(v.ID) {
		return stopBeforeDispatch(j, v.ID, h.now())
	}
	m, id, err := h.snapshot(v.Frozen)
	var existing prReceipt
	if err == nil {
		existing, err = h.finalPR(ctx, m, id, write)
	}
	if ctx.Err() != nil {
		return stopBeforeDispatch(j, v.ID, h.now())
	}
	if err != nil {
		return h.fail(j, v.ID, "pre_dispatch", err)
	}
	if !j.ClaimDispatch(v.ID) {
		return stopBeforeDispatch(j, v.ID, h.now())
	}
	if existing.Number != 0 {
		return h.confirmPR(j, v.ID, m, existing.Number, false)
	}
	ans, err := h.call(ctx, write, nil, http.MethodPost, m.path()+"/pulls", nil, m.prDraft)
	var p prReceipt
	switch {
	case err == nil && ans.status == http.StatusCreated && ans.decode(&p) == nil && p.matches(m, id) &&
		p.User.ID == h.user && p.Draft != nil && *p.Draft == m.Draft:
		return h.confirmPR(j, v.ID, m, p.Number, true)
	case ans.status == http.StatusCreated && p.Head.SHA != "" && p.Head.SHA != m.sha:
		// Create has no expected-SHA argument. Do not claim success or close the PR if the ref raced.
		return h.fail(j, v.ID, "reply", refusal(approval.PRCreatedAtOtherHead))
	case ans.status == http.StatusUnprocessableEntity:
		// A new PR may have appeared after the last list read. Use only the read token to check.
		p, _ := h.readOpenPR(ctx, m, id)
		if p.matches(m, id) {
			return h.confirmPR(j, v.ID, m, p.Number, false)
		}
		return h.fail(j, v.ID, "reply", refusal("rejected"))
	case ans.status >= 400 && ans.status < 500 && ans.status != http.StatusRequestTimeout:
		return h.fail(j, v.ID, "reply", refusal(fmt.Sprintf("github_%d", ans.status)))
	}
	if err := j.Unknown(v.ID, "reply_unclear", h.now()); err != nil {
		return err
	}
	err = h.Recover(ctx, j, v.ID)
	if errors.Is(err, ErrRecoveryQuota) {
		return nil
	}
	return err
}

// errLoopPRNotCreated is every outcome of a loop's PR creation other than a successful response to
// its own POST carrying the PR's node ID.
var errLoopPRNotCreated = errors.New("the loop's pull request was not created")

// runLoop is a loop's PR creation through this handler, with its adoption, read-back and recovery
// bypassed (DEC-100): an open PR for the branch at the final reads, a 422, an error or an unclear
// reply binds nothing, and only a 201 matching the pinned draft from the write token's account and
// carrying a node ID binds the PR, in one journal frame with the child's result.
func (h *prCreateHandler) runLoop(ctx context.Context, j *approval.Journal, v approval.View, write keychain.Secret) (int64, error) {
	defer write.Clear() // the copy lives only for this call; an erased token arrives empty and is refused
	if v.Loop == "" || !j.MayDispatch(v.ID) {
		_ = stopBeforeDispatch(j, v.ID, h.now())
		return 0, errLoopPRNotCreated
	}
	if write.Empty() {
		_ = j.FailUnclaimed(v.ID, approval.Result{ConfirmedBy: "pre_dispatch", Error: "credential_unavailable"}, h.now())
		return 0, errLoopPRNotCreated
	}
	m, id, err := h.snapshot(v.Frozen)
	var existing prReceipt
	if err == nil {
		existing, err = h.finalPR(ctx, m, id, write)
	}
	if err == nil && existing.Number != 0 {
		err = refusal("pr_exists") // never adopted
	}
	if ctx.Err() != nil {
		_ = stopBeforeDispatch(j, v.ID, h.now())
		return 0, ctx.Err()
	}
	if err != nil {
		_ = h.fail(j, v.ID, "pre_dispatch", err)
		return 0, errors.Join(errLoopPRNotCreated, err)
	}
	if err := j.ClaimLoopPRCreate(v.ID, h.now()); err != nil {
		_ = stopBeforeDispatch(j, v.ID, h.now())
		return 0, errors.Join(errLoopPRNotCreated, err)
	}
	ans, err := h.call(ctx, write, nil, http.MethodPost, m.path()+"/pulls", nil, m.prDraft)
	var p prReceipt
	switch {
	case err == nil && ans.status == http.StatusCreated && ans.decode(&p) == nil && p.matches(m, id) &&
		p.User.ID == h.user && p.Draft != nil && !*p.Draft && !m.Draft && approval.ValidGitHubNodeID(p.NodeID):
		// The binding and the child's receipt commit as one frame, so a crash leaves neither.
		receipt := approval.Result{ConfirmedBy: "reply", Native: fmt.Sprintf("github:pr:%s#%d", m.repo, p.Number), Text: approval.PRCreated}
		if err := j.RecordLoopPRCreated(v.ID, p.Number, p.NodeID, receipt, h.now()); err != nil {
			return 0, err
		}
		return p.Number, nil
	case ans.status == http.StatusCreated && p.Head.SHA != "" && p.Head.SHA != m.sha:
		_ = h.fail(j, v.ID, "reply", refusal(approval.PRCreatedAtOtherHead))
	case ans.status == http.StatusUnprocessableEntity:
		_ = h.fail(j, v.ID, "reply", refusal("rejected"))
	case ans.status >= 400 && ans.status < 500 && ans.status != http.StatusRequestTimeout:
		_ = h.fail(j, v.ID, "reply", refusal(fmt.Sprintf("github_%d", ans.status)))
	default:
		_ = j.Unknown(v.ID, "reply_unclear", h.now()) // never read back for a loop
	}
	return 0, errLoopPRNotCreated
}

func (h *prCreateHandler) confirmPR(j *approval.Journal, proposal string, m pinnedPR, number int64, created bool) error {
	r := approval.Result{ConfirmedBy: "read_back", Native: fmt.Sprintf("github:pr:%s#%d", m.repo, number), Text: approval.PRFound}
	if created {
		r.ConfirmedBy, r.Text = "reply", approval.PRCreated
	}
	return j.SetResult(proposal, r, h.now())
}

func (h *prCreateHandler) readOpenPR(ctx context.Context, m pinnedPR, id int64) (prReceipt, error) {
	leave, err := h.recovery.enter()
	if err != nil {
		return prReceipt{}, err
	}
	defer leave()
	read, err := h.reader()
	if err != nil {
		return prReceipt{}, err
	}
	defer read.Clear()
	ctx, cancel := providerReadContext(ctx)
	defer cancel()
	a := githubAPI{h.provider, read, h.recovery}
	if _, err := a.identify(ctx, h.user); err != nil {
		return prReceipt{}, err
	}
	repo, err := a.prRepository(ctx, m, id)
	if err != nil {
		return prReceipt{}, err
	}
	return a.openPR(ctx, m, repo)
}

func (h *prCreateHandler) Due(v approval.View) bool {
	if v.Status != "outcome_unknown" || !h.bound(v.Frozen) {
		return false
	}
	if _, _, err := h.snapshot(v.Frozen); err != nil {
		return false
	}
	a, seen := h.readBacks.get(v.ID)
	return !seen || h.now().Sub(a.last) >= mergeReadBackDelay(a.count)
}

func (h *prCreateHandler) Reconcile(ctx context.Context, j *approval.Journal, id string) error {
	err := h.reconcile(ctx, j, id, false)
	if errors.Is(err, ErrRecoveryQuota) {
		return nil
	}
	return err
}

func (h *prCreateHandler) Recover(ctx context.Context, j *approval.Journal, id string) error {
	return h.reconcile(ctx, j, id, true)
}

func (h *prCreateHandler) reconcile(ctx context.Context, j *approval.Journal, id string, automatic bool) error {
	v, done, ok := h.readView(ctx, j, id, approval.PRCreate)
	if !ok {
		return nil
	}
	defer done()
	m, repoID, err := h.snapshot(v.Frozen)
	if err != nil {
		return nil
	}
	p, err := h.readOpenPR(ctx, m, repoID)
	if quotaDenied(err) {
		return ErrRecoveryQuota
	}
	if automatic {
		h.readBacks.mark(id, h.now())
	}
	// An unclear reply needs stronger evidence than an already-existing PR before dispatch.
	if err != nil || !p.matches(m, repoID) || p.User.ID != h.user || p.Title != m.Title || p.Body != m.Body || p.Draft == nil || *p.Draft != m.Draft {
		return nil
	}
	err = h.confirmPR(j, id, m, p.Number, false)
	if err == nil {
		h.readBacks.forget(id)
	}
	return err
}
