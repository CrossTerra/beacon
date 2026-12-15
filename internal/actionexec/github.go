package actionexec

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/keychain"
	"github.com/CrossTerra/beacon/internal/prgates"
)

const mergeSettle = time.Minute

var sha40 = regexp.MustCompile(`^[0-9a-f]{40}$`)

type mergeHandler struct {
	*provider
	user        int64
	openMu      sync.Mutex
	firstOpen   map[string]time.Time
	sawMerged   map[string]bool // a merged:true read, even without a SHA; blocks a later not_merged
	readBacks   mergeReadBacks
	labelRepos  map[string]bool // immutable display-only repository list
	labelClient *http.Client
	mergePoll   *budget
}

const mergeReadBackMax = 15 * time.Minute

type mergeAttempt struct {
	last  time.Time
	count int
}

// Automatic recovery keeps the one-minute cadence until settle, then doubles up to 15 minutes.
// Read again calls Reconcile directly and is not delayed by this.
type mergeReadBacks struct {
	mu       sync.Mutex
	attempts map[string]mergeAttempt
}

func (r *mergeReadBacks) mark(id string, at time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.attempts == nil {
		r.attempts = make(map[string]mergeAttempt)
	}
	n := min(r.attempts[id].count+1, 8)
	r.attempts[id] = mergeAttempt{at, n}
}

func (r *mergeReadBacks) get(id string) (mergeAttempt, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	a, ok := r.attempts[id]
	return a, ok
}

func (r *mergeReadBacks) forget(id string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.attempts, id)
}

func mergeReadBackDelay(count int) time.Duration {
	shift := min(max(count-1, 0), 4)
	d := time.Minute << shift
	if d > mergeReadBackMax {
		return mergeReadBackMax
	}
	return d
}

type pinnedMerge struct {
	repo, base, head, method string
	number                   int64
	// A review loop's frozen node IDs, which every gate read must name; empty for a merge.
	repoNode, pullNode string
}

func pinMerge(o approval.Object) (pinnedMerge, error) {
	if err := approval.Merge.CheckParams(o); err != nil {
		return pinnedMerge{}, err
	}
	repo, base := o["repo"].(string), o["base"].(string)
	for _, segment := range strings.Split(repo+"/"+base, "/") {
		if segment == "" || segment == "." || segment == ".." {
			return pinnedMerge{}, refusal("destination_changed")
		}
	}
	return pinnedMerge{repo: repo, base: base, head: o["head"].(string), method: o["method"].(string), number: o["number"].(int64)}, nil
}

func (m pinnedMerge) repoPath() string { return "/repos/" + m.repo }
func (m pinnedMerge) pullPath() string {
	return m.repoPath() + "/pulls/" + strconv.FormatInt(m.number, 10)
}

type githubUser struct {
	ID    int64  `json:"id"`
	Login string `json:"login"`
	Type  string `json:"type"`
}

type githubPull struct {
	Number         int64      `json:"number"`
	State          string     `json:"state"`
	Merged         *bool      `json:"merged"`
	Mergeable      *bool      `json:"mergeable"`
	MergeableState string     `json:"mergeable_state"`
	Title          string     `json:"title"`
	User           githubUser `json:"user"`
	MergeCommit    string     `json:"merge_commit_sha"`
	MergedBy       githubUser `json:"merged_by"`
	Base           struct {
		Ref  string `json:"ref"`
		SHA  string `json:"sha"`
		Repo struct {
			ID       int64  `json:"id"`
			FullName string `json:"full_name"`
			Private  *bool  `json:"private"`
		} `json:"repo"`
	} `json:"base"`
	Head struct {
		SHA string `json:"sha"`
	} `json:"head"`
}

type githubAPI struct {
	*provider
	key   keychain.Secret
	reads *budget
}

func (a githubAPI) get(ctx context.Context, step githubReadStep, path string, q url.Values) (answer, error) {
	return a.call(ctx, a.key, a.reads, http.MethodGet, path, q, nil, string(step))
}

func (h *mergeHandler) identify(ctx context.Context, a githubAPI) (githubUser, error) {
	return a.identify(ctx, h.user)
}

func (a githubAPI) identify(ctx context.Context, id int64) (githubUser, error) {
	user, _, err := a.identifyHeaders(ctx, id)
	return user, err
}

func (a githubAPI) identifyHeaders(ctx context.Context, id int64) (githubUser, http.Header, error) {
	var user githubUser
	ans, err := a.get(ctx, ghAccountRead, "/user", nil)
	if err == nil {
		err = ans.decode(&user)
	}
	if err != nil {
		return user, nil, ghAccountRead.anchorError(ctx, ans, err)
	}
	if user.ID <= 0 || user.Type == "" {
		return user, nil, ghAccountRead.unavailable("incomplete or invalid response")
	}
	if user.Type != "User" {
		return user, nil, refusal("not_a_user")
	}
	if user.ID != id {
		return user, nil, refusal("account_mismatch")
	}
	return user, ans.header, nil
}

// classicRepoScope reports whether GitHub lists the exact classic repo scope
// for the token that made this request. Narrower repo scopes do not count.
func classicRepoScope(h http.Header) bool {
	for _, value := range h.Values("X-OAuth-Scopes") {
		for _, scope := range strings.Split(value, ",") {
			if strings.TrimSpace(scope) == "repo" {
				return true
			}
		}
	}
	return false
}

func (a githubAPI) pull(ctx context.Context, m pinnedMerge) (githubPull, error) {
	var p githubPull
	started := a.now()
	ans, err := a.get(ctx, ghPullRead, m.pullPath(), nil)
	if err == nil {
		err = ans.decode(&p)
	}
	if err != nil {
		return p, ghPullRead.anchorError(ctx, ans, err)
	}
	if ans.status == http.StatusOK && ctx.Err() == nil {
		a.observeMergeREST(m, p, started)
	}
	if p.Base.Repo.ID <= 0 || p.Base.Repo.ID > 1<<53-1 || p.Merged == nil ||
		p.Base.Ref == "" || !sha40.MatchString(p.Head.SHA) || (p.State != "open" && p.State != "closed") {
		return p, ghPullRead.unavailable("incomplete or invalid response")
	}
	return p, nil
}

func (p *provider) observeMergeREST(m pinnedMerge, pull githubPull, started time.Time) {
	if pull.Number != m.number || !strings.EqualFold(pull.Base.Repo.FullName, m.repo) || pull.State != "closed" || pull.Merged == nil {
		return
	}
	state := "CLOSED"
	if *pull.Merged {
		state = "MERGED"
	}
	p.observeMergeTerminal(m.repo, m.number, state, started)
}

func (p *provider) observeMergeTerminal(repo string, number int64, state string, started time.Time) {
	if p.mergeJournal == nil {
		return
	}
	terminal := approval.MergeClosed
	if state == "MERGED" {
		terminal = approval.MergeMergedOtherwise
	}
	// A failed append fails the journal closed. The read is still valid evidence
	// for the caller (but no new approval can commit to an unhealthy journal).
	_ = p.mergeJournal.RetirePendingMerges(repo, number, terminal, started, p.now())
}

func (p githubPull) matches(m pinnedMerge, repoID int64) error {
	switch {
	case !p.sameRepo(m, repoID):
		return refusal("repository_changed")
	case *p.Merged:
		return refusal("already_merged")
	case p.State != "open":
		return refusal("not_open")
	case p.Base.Ref != m.base:
		return refusal("base_changed")
	case p.Head.SHA != m.head:
		return refusal("head_moved")
	}
	return nil
}

func (p githubPull) sameRepo(m pinnedMerge, repoID int64) bool {
	return (repoID == 0 || p.Base.Repo.ID == repoID) &&
		(p.Base.Repo.FullName == "" || strings.EqualFold(p.Base.Repo.FullName, m.repo))
}

func (p githubPull) mergeability(allowUnstable bool) error {
	if p.Mergeable == nil {
		return refusal("mergeability_unknown")
	}
	if !*p.Mergeable || (p.MergeableState != "clean" && p.MergeableState != "has_hooks" &&
		!(allowUnstable && p.MergeableState == "unstable")) {
		return refusal("not_mergeable")
	}
	return nil
}

// A policy refusal is not evidence of recomputation. Only explicit unknown
// or a dirty verdict with a different observed base tip can defer it.
func (p githubPull) preflightMergeability(ctx context.Context, api githubAPI, m pinnedMerge, allowUnstable, window bool) error {
	err := p.mergeability(allowUnstable)
	if err == nil || !window {
		return err
	}
	switch p.MergeableState {
	case "blocked", "draft", "behind":
		return refusal("not_mergeable")
	case "unknown":
		if p.Mergeable != nil {
			return pendingMergeability()
		}
	case "dirty":
		if p.Mergeable != nil && sha40.MatchString(p.Base.SHA) {
			base, readErr := api.branchSHA(ctx, m.repoPath(), ghBranchRead, m.base)
			if readErr == nil && base != p.Base.SHA {
				return pendingMergeability()
			}
		}
	}
	return err
}

func pendingMergeability() error {
	return approval.MergeabilityPending{Refusal: approval.Refusal{Code: "not_mergeable"}}
}

func (h *mergeHandler) precheck(ctx context.Context, api githubAPI, m pinnedMerge, repoID int64, window bool) (approval.Resolved, error) {
	return h.precheckChecks(ctx, api, m, repoID, window, false)
}

// With separateBugbot, the caller judges Bugbot from the same token's check
// runs, so the generic check summary cannot mask a pending or absent result.
func (h *mergeHandler) precheckChecks(ctx context.Context, api githubAPI, m pinnedMerge, repoID int64, window, separateBugbot bool) (approval.Resolved, error) {
	user, err := h.identify(ctx, api)
	if err != nil {
		return approval.Resolved{}, err
	}
	p, err := api.pull(ctx, m)
	if err != nil {
		return approval.Resolved{}, err
	}
	if err := p.matches(m, repoID); err != nil {
		return approval.Resolved{}, err
	}
	if err := p.preflightMergeability(ctx, api, m, true, window); err != nil {
		return approval.Resolved{}, err
	}
	if err := api.reviews(ctx, m); err != nil {
		return approval.Resolved{}, err
	}
	required, err := api.requiredChecks(ctx, m)
	if err != nil {
		return approval.Resolved{}, err
	}
	var mode approval.MergeEvidence
	var checks string
	worst, err := api.checkRuns(ctx, m, separateBugbot)
	if separateBugbot {
		delete(required.names, prgates.BugbotCheckName)
	}
	switch err {
	case errCheckRunsPermission:
		if err := p.mergeability(false); err != nil {
			return approval.Resolved{}, err
		}
		evidence, err := api.fallbackChecks(ctx, m, required)
		if err != nil {
			return approval.Resolved{}, err
		}
		fresh, err := api.pull(ctx, m)
		if err != nil {
			return approval.Resolved{}, err
		}
		if err := fresh.matches(m, p.Base.Repo.ID); err != nil {
			return approval.Resolved{}, err
		}
		if !sha40.MatchString(p.Base.SHA) || !sha40.MatchString(fresh.Base.SHA) {
			return approval.Resolved{}, ghPullRead.unavailable("incomplete or invalid response")
		}
		if fresh.Base.SHA != p.Base.SHA {
			if window {
				switch fresh.MergeableState {
				case "blocked", "draft", "behind":
				default:
					return approval.Resolved{}, pendingMergeability()
				}
			}
			return approval.Resolved{}, refusal("base_changed")
		}
		if err := fresh.preflightMergeability(ctx, api, m, false, window); err != nil {
			return approval.Resolved{}, err
		}
		p = fresh
		mode = approval.MergeEvidenceWorkflowRuns
		checks = evidence.summary(p.MergeableState, m.head)
	case nil:
		if err := api.commitStatuses(ctx, m, worst); err != nil {
			return approval.Resolved{}, err
		}
		for name := range required.names {
			if _, ok := worst[name]; !ok {
				worst[name] = pending
			}
		}
		report := reportChecks(worst)
		if err := report.requirePassing(); err != nil {
			return approval.Resolved{}, err
		}
		checks = report.summary()
	default:
		return approval.Resolved{}, err
	}
	name := m.repo
	if strings.EqualFold(p.Base.Repo.FullName, name) {
		name = p.Base.Repo.FullName
	}
	return approval.Resolved{Binding: approval.Binding{Origin: h.binding.Origin, Account: h.binding.Account,
		Destination: approval.Object{"repository_id": p.Base.Repo.ID, "pr": m.number, "base": m.base}},
		MergeEvidence: mode,
		AccountLabel:  oneLine(user.Login, 80), DestinationLabel: fmt.Sprintf("%s · #%d · %s", m.base, m.number, name),
		Facts: approval.Object{"Title": oneLine(p.Title, 256), "Mergeable": p.MergeableState,
			"Reviews": "no changes requested", "Checks": checks, "Head": m.head}}, nil
}

func (h *mergeHandler) Resolve(ctx context.Context, p approval.Proposal) (approval.Resolved, error) {
	return h.resolve(ctx, p, false)
}

func (h *mergeHandler) ResolveWindow(ctx context.Context, p approval.Proposal) (approval.Resolved, error) {
	return h.resolve(ctx, p, true)
}

func (h *mergeHandler) resolve(ctx context.Context, p approval.Proposal, window bool) (approval.Resolved, error) {
	m, err := pinMerge(p.Params)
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
	if p.WhenReady() {
		return h.resolveWhenReady(ctx, githubAPI{h.provider, read, h.preflight}, m, p.SignalLocalOnly)
	}
	return h.precheck(ctx, githubAPI{h.provider, read, h.preflight}, m, 0, window)
}

func (h *mergeHandler) Run(ctx context.Context, j *approval.Journal, v approval.View, write keychain.Secret) error {
	if !j.MayDispatch(v.ID) {
		return stopBeforeDispatch(j, v.ID, h.now())
	}
	m, repoID, err := mergeSnapshot(v.Frozen)
	api := githubAPI{h.provider, write, h.final}
	if err == nil {
		err = h.finalReads(ctx, api, m, repoID, v.Frozen.MergeEvidence)
	}
	// A cancelled parent aborts before the write. The GET's own error is only a provider refusal
	// when this request is still running.
	if ctx.Err() != nil {
		return stopBeforeDispatch(j, v.ID, h.now())
	}
	if err != nil {
		return h.fail(j, v.ID, "pre_dispatch", err)
	}
	if !j.ClaimDispatch(v.ID) {
		return stopBeforeDispatch(j, v.ID, h.now())
	}
	return h.sendMerge(ctx, j, v, m, write)
}

func (h *mergeHandler) sendMerge(ctx context.Context, j *approval.Journal, v approval.View, m pinnedMerge, write keychain.Secret) error {
	a, err := h.call(ctx, write, nil, http.MethodPut, m.pullPath()+"/merge", nil,
		map[string]string{"sha": m.head, "merge_method": m.method})
	if v.WhenReady() {
		write.Clear() // do not retain the dispatch copy during read-back
		if err == nil && a.status == http.StatusOK {
			reply, parseErr := approval.ParseObject(a.body)
			sha, _ := reply["sha"].(string)
			switch {
			case parseErr != nil:
				a.body = nil
			case reply["merged"] == false:
				return h.fail(j, v.ID, "reply", refusal("rejected"))
			case reply["merged"] != true || !sha40.MatchString(sha):
				a.body = nil
			default:
				return h.merged(j, v.ID, sha, "reply")
			}
		}
	}
	reason := "reply_lost"
	if err == nil {
		var reply struct {
			Merged bool   `json:"merged"`
			SHA    string `json:"sha"`
		}
		switch {
		case a.status == 200 && a.decode(&reply) == nil && reply.Merged && sha40.MatchString(reply.SHA):
			return h.merged(j, v.ID, reply.SHA, "reply")
		case a.status >= 400 && a.status < 500:
			return h.fail(j, v.ID, "reply", refusal(mergeRejection(a.status)))
		case a.status >= 500:
			reason = "server_error"
		default:
			reason = "reply_unclear"
		}
	}
	if err := j.Unknown(v.ID, reason, h.now()); err != nil {
		return err
	}
	if err := h.reconcile(ctx, j, v.ID, true); err != nil && !errors.Is(err, ErrRecoveryQuota) {
		return err
	}
	return nil
}

func mergeSnapshot(f *approval.Frozen) (pinnedMerge, int64, error) {
	if f == nil {
		return pinnedMerge{}, 0, refusal("destination_changed")
	}
	m, err := pinMerge(f.Params)
	if err != nil {
		return m, 0, err
	}
	repo, _ := f.Destination["repository_id"].(int64)
	if repo <= 0 || f.Destination["pr"] != m.number || f.Destination["base"] != m.base {
		return m, 0, refusal("destination_changed")
	}
	return m, repo, nil
}

func (h *mergeHandler) finalReads(ctx context.Context, api githubAPI, m pinnedMerge, repoID int64, approved approval.MergeEvidence) error {
	if approved != "" && approved != approval.MergeEvidenceJobs && approved != approval.MergeEvidenceWorkflowRuns {
		return refusal("destination_changed")
	}
	leave, err := api.reads.enter()
	if err != nil {
		return err
	}
	defer leave()
	ctx, cancel := providerReadContext(ctx)
	defer cancel()
	resolved, err := h.precheck(ctx, api, m, repoID, false)
	if err != nil {
		return err
	}
	if err := checkMergeEvidence(approved, resolved.MergeEvidence); err != nil {
		return err
	}
	if resolved.MergeEvidence == approval.MergeEvidenceWorkflowRuns {
		return nil // fallback precheck already re-read the pull request after the checks
	}
	p, err := api.pull(ctx, m)
	if err != nil {
		return err
	}
	return p.matches(m, repoID)
}

func checkMergeEvidence(approved, observed approval.MergeEvidence) error {
	if observed != "" && observed != approval.MergeEvidenceWorkflowRuns {
		return refusal("destination_changed")
	}
	if observed == approval.MergeEvidenceWorkflowRuns && approved != observed {
		return refusal("check_evidence_weaker")
	}
	return nil
}

func mergeRejection(status int) string {
	switch status {
	case 403:
		return "forbidden"
	case 404:
		return "not_found"
	case 405:
		return "not_mergeable"
	case 409:
		return "head_moved"
	case 422:
		return "rejected"
	default:
		return "github_" + strconv.Itoa(status)
	}
}

func (h *mergeHandler) merged(j *approval.Journal, id, sha, by string) error {
	r := approval.Result{ConfirmedBy: by, Native: "github:merge:" + sha}
	if by == "reply" {
		r.Text = "Merged as " + sha[:7] + "."
	} else {
		r.Evidence = "Read back: merged as " + sha[:7] + " by this account."
	}
	return j.SetResult(id, r, h.now())
}

// Recover is the automatic read-back. The attempt is recorded only after this call owns the id and
// a metered GET is not refused, so a manual read or a quota denial cannot advance the backoff.
func (h *mergeHandler) Recover(ctx context.Context, j *approval.Journal, id string) error {
	return h.reconcile(ctx, j, id, true)
}

func (h *mergeHandler) Due(v approval.View) bool {
	if v.Status != "outcome_unknown" || !h.bound(v.Frozen) {
		return false
	}
	at := h.now()
	a, seen := h.readBacks.get(v.ID)
	// The second open observation is due a minute after the first, even if backoff would wait longer.
	if first, ok := h.openFirst(v.ID); ok && at.Sub(first) >= mergeSettle && (!seen || a.last.Before(first.Add(mergeSettle))) {
		return true
	}
	if !seen {
		return true // one read after launch, even long after the reply was lost
	}
	delay := time.Minute
	if !v.UnknownAt.IsZero() && at.Sub(v.UnknownAt) >= mergeSettle {
		delay = mergeReadBackDelay(a.count)
	}
	return at.Sub(a.last) >= delay
}

func (h *mergeHandler) openFirst(id string) (time.Time, bool) {
	h.openMu.Lock()
	defer h.openMu.Unlock()
	first, ok := h.firstOpen[id]
	return first, ok
}

func (h *mergeHandler) Reconcile(ctx context.Context, j *approval.Journal, id string) error {
	if err := h.reconcile(ctx, j, id, false); err != nil && !errors.Is(err, ErrRecoveryQuota) {
		return err
	}
	return nil
}

func (h *mergeHandler) reconcile(ctx context.Context, j *approval.Journal, id string, automatic bool) error {
	v, done, ok := h.readView(ctx, j, id, approval.Merge)
	if !ok {
		return nil // settled, or a manual read already owns the id
	}
	defer done()
	m, repoID, err := mergeSnapshot(v.Frozen)
	if err != nil {
		return nil
	}
	leave, err := h.recovery.enter()
	if err != nil {
		return h.quota(automatic, err)
	}
	defer leave()
	read, err := h.reader()
	if err != nil {
		return nil
	}
	defer read.Clear()
	ctx, cancel := providerReadContext(ctx)
	defer cancel()
	api := githubAPI{h.provider, read, h.recovery}
	if _, err := h.identify(ctx, api); err != nil {
		if quotaDenied(err) {
			return h.quota(automatic, err)
		}
		h.noteAttempt(id, automatic)
		return nil
	}
	p, err := api.pull(ctx, m)
	if quotaDenied(err) {
		return h.quota(automatic, err)
	}
	h.noteAttempt(id, automatic)
	if err != nil || !p.sameRepo(m, repoID) {
		return nil
	}
	if *p.Merged {
		// Keep this observation even when the actor or SHA is still missing. A later open read must
		// not use an older open sample to decide the pull request was never merged.
		h.noteMerged(id)
		// A different actor, head, or base is not this approval. A missing actor or merge SHA can
		// still be Beacon's own merge before GitHub finishes attributing it; Swift fails that case.
		conflict := p.Head.SHA != m.head || p.Base.Ref != m.base || (p.MergedBy.ID > 0 && p.MergedBy.ID != h.user)
		if conflict {
			return h.settled(id, h.fail(j, id, "read_back", refusal("merged_otherwise")))
		}
		if p.MergedBy.ID == h.user && sha40.MatchString(p.MergeCommit) {
			return h.settled(id, h.merged(j, id, p.MergeCommit, "read_back"))
		}
		return nil
	}
	if h.mergedSeen(id) {
		return nil
	}
	at := h.now()
	if p.State != "open" || !v.UnknownAt.IsZero() && at.Sub(v.UnknownAt) >= mergeSettle && h.openSettled(id, at) {
		return h.settled(id, h.fail(j, id, "read_back", refusal("not_merged")))
	}
	return nil
}

func (h *mergeHandler) noteAttempt(id string, automatic bool) {
	if automatic {
		h.readBacks.mark(id, h.now())
	}
}

func (h *mergeHandler) quota(automatic bool, err error) error {
	if automatic && quotaDenied(err) {
		return ErrRecoveryQuota
	}
	return nil
}

func (h *mergeHandler) settled(id string, err error) error {
	if err != nil {
		return err
	}
	h.forgetOpen(id)
	h.readBacks.forget(id)
	return nil
}

func (h *mergeHandler) openSettled(id string, at time.Time) bool {
	h.openMu.Lock()
	defer h.openMu.Unlock()
	if h.firstOpen == nil {
		h.firstOpen = make(map[string]time.Time)
	}
	first, ok := h.firstOpen[id]
	if !ok || at.Before(first) {
		h.firstOpen[id] = at
		return false
	}
	return at.Sub(first) >= mergeSettle
}

func (h *mergeHandler) noteMerged(id string) {
	h.openMu.Lock()
	defer h.openMu.Unlock()
	if h.sawMerged == nil {
		h.sawMerged = make(map[string]bool)
	}
	h.sawMerged[id] = true
	delete(h.firstOpen, id)
}

func (h *mergeHandler) mergedSeen(id string) bool {
	h.openMu.Lock()
	defer h.openMu.Unlock()
	return h.sawMerged[id]
}

func (h *mergeHandler) forgetOpen(id string) {
	h.openMu.Lock()
	defer h.openMu.Unlock()
	delete(h.firstOpen, id)
	delete(h.sawMerged, id)
}
