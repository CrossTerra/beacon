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
	"github.com/CrossTerra/beacon/internal/prgates"
)

const BugbotThreadGrace = 5 * time.Minute

// DeferredMerge is implemented only by the GitHub merge handler. Polling never
// uses the write token; the dispatcher supplies it only for the ready attempt.
type DeferredMerge interface {
	PollMerge(context.Context, approval.View) (prgates.Result, error)
	// On a durable dispatch claim, release the parked credential before sending.
	// ErrDeferredMergeRead means no claim or write occurred and reads may retry.
	MergeReady(context.Context, *approval.Journal, approval.View, keychain.Secret, func()) error
}

func (h *mergeHandler) resolveWhenReady(ctx context.Context, api githubAPI, m pinnedMerge) (approval.Resolved, error) {
	user, err := h.identify(ctx, api)
	if err != nil {
		return approval.Resolved{}, err
	}
	p, err := api.pullWhenReady(ctx, m)
	if err != nil {
		return approval.Resolved{}, err
	}
	if err := p.matches(m, 0); err != nil {
		return approval.Resolved{}, err
	}
	r, err := api.mergeGates(ctx, m)
	if err != nil {
		return approval.Resolved{}, err
	}
	if r.Gates.Head.Reason == "head_moved" || r.Gates.MergeState.Reason == "base_changed" {
		return approval.Resolved{}, refusal("destination_changed")
	}
	r = r.ForMergeWait(true)
	facts := approval.Object{"Title": oneLine(p.Title, 256), "Pinned head": m.head, "Gate verdict": r.Verdict,
		"Execution": "One merge attempt only when ready, before the deadline. Restart requires fresh approval."}
	for name, g := range map[string]prgates.Gate{"Head gate": r.Gates.Head, "CI gate": r.Gates.CI,
		"Reviews gate": r.Gates.Reviews, "Bugbot check gate": r.Gates.BugbotCheck,
		"Bugbot threads gate": r.Gates.BugbotThreads, "Merge state gate": r.Gates.MergeState} {
		facts[name] = string(g.State) + " · " + g.Reason
	}
	return approval.Resolved{Binding: approval.Binding{Origin: h.binding.Origin, Account: h.binding.Account,
		Destination: approval.Object{"repository_id": p.Base.Repo.ID, "pr": m.number, "base": m.base}},
		AccountLabel: oneLine(user.Login, 80), DestinationLabel: fmt.Sprintf("%s · #%d · %s", m.base, m.number, m.repo), Facts: facts}, nil
}

func (a githubAPI) mergeGates(ctx context.Context, m pinnedMerge) (prgates.Result, error) {
	var readErr error
	r := prgates.Evaluate(ctx, func(ctx context.Context, method, path string, query url.Values, body any) (int, http.Header, []byte, error) {
		if readErr != nil {
			return 0, nil, nil, readErr
		}
		ans, err := a.call(ctx, a.key, a.reads, method, path, query, body, "pull request gates")
		if stop := githubReadStop(ans); stop != "" {
			readErr = refusal(stop)
		} else if quotaDenied(err) || errors.Is(err, refusal(approval.WindowPreflightReadTimeout)) {
			readErr = err
		}
		return ans.status, ans.header, ans.body, err
	}, prgates.Target{Repo: m.repo, Number: m.number, ExpectedHead: m.head, ExpectedBase: m.base})
	return r, readErr
}

var ErrDeferredMergeRead = errors.New("when-ready merge evidence unavailable")

// Keep the ordinary HTTP read diagnosis unchanged. The deferred worker alone
// consumes the fixed terminal classification; no provider text is stored.
type githubAnchorRefusal struct {
	err  error
	stop string
}

func (e githubAnchorRefusal) Error() string { return e.err.Error() }
func (e githubAnchorRefusal) Unwrap() error { return e.err }

func (s githubReadStep) anchorError(ctx context.Context, ans answer, err error) error {
	err = s.explain(ctx, ans.status, err)
	// Only a 404 on the account or pull request itself is terminal. An
	// auxiliary 404 says that particular gate could not be read.
	if ans.status == http.StatusNotFound {
		return githubAnchorRefusal{err, "not_found"}
	}
	if stop := githubReadStop(ans); stop != "" {
		return githubAnchorRefusal{err, stop}
	}
	return err
}

func githubReadStop(ans answer) string {
	switch ans.status {
	case http.StatusUnauthorized:
		return "unauthorized"
	case http.StatusForbidden:
		// A 403 alone could be a secondary rate limit. Treat only documented
		// permission replies without throttling evidence as definite refusals.
		if !github403WithoutThrottle(ans) {
			return ""
		}
		body, err := approval.ParseObject(ans.body)
		if err == nil {
			if msg, _ := body["message"].(string); msg == "Forbidden" || msg == "Resource not accessible by personal access token" || msg == "Resource not accessible by integration" {
				return "forbidden"
			}
		}
	}
	return ""
}

func (h *mergeHandler) PollMerge(ctx context.Context, v approval.View) (prgates.Result, error) {
	if !v.WhenReady() || v.Frozen == nil || !h.MatchesWindowBinding(v.Frozen) {
		return prgates.Result{}, refusal("destination_changed")
	}
	m, repoID, err := mergeSnapshot(v.Frozen)
	if err != nil {
		return prgates.Result{}, err
	}
	read, release, err := h.readCredential(approval.WithBoundedCredentialWait(ctx), h.mergePoll, true)
	if err != nil {
		return prgates.Result{}, err
	}
	defer release()
	ctx, cancel := providerReadContext(ctx)
	defer cancel()
	a := githubAPI{h.provider, read, h.mergePoll}
	if _, err := h.identify(ctx, a); err != nil {
		return prgates.Result{}, err
	}
	p, err := a.pullWhenReady(ctx, m)
	if err != nil {
		return prgates.Result{}, err
	}
	if err := p.matches(m, repoID); err != nil {
		return prgates.Result{}, err
	}
	return a.mergeGates(ctx, m)
}

// MergeStopReason prefers verified binding changes or an objection over read
// errors. A missing auxiliary read alone is not evidence about the target.
func MergeStopReason(r prgates.Result, err error) string {
	switch {
	case r.Gates.Head.Reason == "head_moved":
		return "head_moved"
	case r.Gates.Head.Reason == "pull_request_changed":
		return "repository_changed"
	case r.Gates.MergeState.Reason == "base_changed":
		return "base_changed"
	case r.Gates.MergeState.Reason == "not_open":
		return "not_mergeable"
	case r.Gates.Reviews == (prgates.Gate{State: prgates.Fail, Reason: "changes_requested"}):
		return "changes_requested"
	}
	var anchor githubAnchorRefusal
	if errors.As(err, &anchor) {
		return anchor.stop
	}
	var refused approval.Refusal
	if errors.As(err, &refused) {
		switch refused.Code {
		case "head_moved", "base_changed", "repository_changed", "destination_changed", "account_mismatch", "not_a_user",
			"unauthorized", "forbidden", "not_found", "changes_requested":
			return refused.Code
		case "already_merged":
			return "merged_otherwise"
		case "not_open":
			return "not_mergeable"
		}
	}
	return ""
}

func (h *mergeHandler) MergeReady(ctx context.Context, j *approval.Journal, v approval.View, write keychain.Secret, release func()) error {
	if !v.WhenReady() || v.Frozen == nil || !h.MatchesWindowBinding(v.Frozen) || write.Empty() {
		return approval.ErrTransition
	}
	grant := v.Frozen.Version
	m, repoID, err := mergeSnapshot(v.Frozen)
	if err != nil {
		return j.ObserveMerge(v.ID, grant, approval.MergeGates{}, "final_checks_refused", h.now())
	}
	r, err := h.finalWhenReady(ctx, githubAPI{h.provider, write, h.final}, m, repoID)
	if ctx.Err() != nil {
		return approval.ErrTransition // deadline or service stop is handled by the waiting worker
	}
	gates := r.Reasons()
	if !gates.Valid() || r.Unavailable() {
		gates = approval.MergeGates{}
	}
	if reason := MergeStopReason(r, err); reason != "" {
		return j.ObserveMerge(v.ID, grant, gates, reason, h.now())
	}
	if r.Unavailable() || mergeReadUnavailable(err) ||
		r.Verdict == "waiting" && r.Gates.MergeState.Reason == "mergeability_unknown" {
		return ErrDeferredMergeRead
	}
	if err != nil || r.Verdict != "ready" || r.HeadSHA != m.head || !gates.Ready() {
		return j.ObserveMerge(v.ID, grant, gates, "final_checks_refused", h.now())
	}
	if err := j.ClaimReadyMerge(v.ID, grant, gates, h.now()); err != nil {
		return err
	}
	release()
	return h.sendMerge(ctx, j, v, m, write)
}

func mergeReadUnavailable(err error) bool {
	var refused approval.Refusal
	return errors.Is(err, errProviderReadDeadline) || quotaDenied(err) ||
		errors.As(err, &refused) && (refused.Code == "mergeability_unknown" || refused.Code == "unavailable" || strings.HasSuffix(refused.Code, "_unavailable"))
}

func (h *mergeHandler) finalWhenReady(ctx context.Context, api githubAPI, m pinnedMerge, repoID int64) (prgates.Result, error) {
	leave, err := api.reads.enter()
	if err != nil {
		return prgates.Result{}, err
	}
	defer leave()
	ctx, cancel := providerReadContext(ctx)
	defer cancel()
	// Preserve the ordinary preflight (including required checks) without ever
	// substituting fallback evidence for the stricter when-ready gates.
	resolved, err := h.precheck(ctx, api, m, repoID, false)
	if err != nil {
		return prgates.Result{}, err
	}
	if resolved.MergeEvidence != "" {
		return prgates.Result{}, refusal("check_evidence_weaker")
	}
	r, err := api.mergeGates(ctx, m)
	if err != nil || r.Verdict != "ready" {
		return r, err
	}
	p, err := api.pullWhenReady(ctx, m)
	if err != nil {
		return r, err
	}
	if err := p.matches(m, repoID); err != nil {
		return r, err
	}
	return r, p.mergeability(false)
}

func (a githubAPI) pullWhenReady(ctx context.Context, m pinnedMerge) (githubPull, error) {
	p, err := a.pull(ctx, m)
	if err != nil {
		return p, err
	}
	if p.Number <= 0 || p.Base.Repo.FullName == "" || !sha40.MatchString(p.Base.SHA) {
		return p, ghPullRead.unavailable("incomplete or invalid response")
	}
	if p.Number != m.number {
		return p, refusal("destination_changed")
	}
	return p, nil
}
