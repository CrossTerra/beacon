package actionexec

import (
	"cmp"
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

// BugbotCheckWriteToken is review's display reason for a Bugbot gate deferred
// to the write token. It is never stored as a gate snapshot.
const BugbotCheckWriteToken = "bugbot_check_write_token"

// DeferredMerge is implemented only by the GitHub merge handler. Polling uses
// the write token only to read Bugbot's check runs for an approval frozen with
// write-token evidence. The dispatcher's function rechecks custody and returns
// a copy of the wait's own token, or an empty one once the grant has ended; it
// is nil for every other evidence mode. Every other poll read uses the
// unattended token.
type DeferredMerge interface {
	PollMerge(context.Context, approval.View, func() keychain.Secret) (prgates.Result, error)
	// On a durable dispatch claim, release the parked credential before sending.
	// ErrDeferredMergeRead means no claim or write occurred and reads may retry.
	// Final reads use reads, which ends with the grant; the send uses ctx.
	MergeReady(ctx, reads context.Context, j *approval.Journal, v approval.View, write keychain.Secret, release func()) error
}

func (h *mergeHandler) resolveWhenReady(ctx context.Context, api githubAPI, m pinnedMerge, localOnly bool) (approval.Resolved, error) {
	user, err := h.identify(ctx, api)
	if err != nil {
		return approval.Resolved{}, reviewMergeAnchor(err)
	}
	p, err := api.pullWhenReady(ctx, m)
	if err != nil {
		return approval.Resolved{}, reviewMergeAnchor(err)
	}
	if err := p.matches(m, 0); err != nil {
		return approval.Resolved{}, err
	}
	private := p.Base.Repo.Private != nil && *p.Base.Repo.Private
	r, mode, err := api.mergeGates(ctx, m, nil, private)
	if err != nil {
		return approval.Resolved{}, err
	}
	if r.Gates.Head.Reason == "head_moved" || r.Gates.MergeState.Reason == "base_changed" {
		return approval.Resolved{}, refusal("destination_changed")
	}
	if r.Gates.MergeState.Reason == "not_open" {
		return approval.Resolved{}, refusal("not_open")
	}
	if r.Gates.BugbotCheck.Reason == approval.BugbotResultNotReadable {
		return approval.Resolved{}, approval.Refusal{Code: approval.BugbotResultNotReadable, Detail: approval.BugbotUnreadableMessage}
	}
	if !localOnly && mode == approval.MergeEvidenceBugbotReview {
		return approval.Resolved{}, approval.Refusal{Code: "check_evidence_local_only",
			Detail: "This proposal opted into record delivery and requires a readable Bugbot check with a success conclusion."}
	}
	r = r.ForMergeWait(true)
	facts := approval.Object{"Title": oneLine(p.Title, 256), "Pinned head": m.head, "Gate verdict": r.Verdict,
		"Execution": "One merge attempt only when ready, before the deadline. Restart requires fresh approval."}
	if mode.UsesWorkflowRuns() {
		facts["Check evidence"] = "Check runs are not readable with this token. Beacon uses Actions workflow runs, commit statuses and GitHub’s merge-state verdict for CI."
		switch mode {
		case approval.MergeEvidenceBugbotRollup:
			facts["Bugbot evidence"] = "Bugbot’s check in GitHub’s status rollup for the pinned head."
		case approval.MergeEvidenceBugbotReview:
			facts["Bugbot evidence"] = "Bugbot’s completed review on the pinned head, not its check run. Beacon still checks for unresolved threads."
		case approval.MergeEvidenceWriteTokenCheckRuns:
			facts["Bugbot evidence"] = "The read token cannot see Bugbot’s result on this private repository. Bugbot will be checked with the write token when the merge is started: its check run on the pinned head must conclude success. Beacon still checks for unresolved threads."
		}
	}
	for name, g := range map[string]prgates.Gate{"Head gate": r.Gates.Head, "CI gate": r.Gates.CI,
		"Reviews gate": r.Gates.Reviews, "Bugbot check gate": r.Gates.BugbotCheck,
		"Bugbot threads gate": r.Gates.BugbotThreads, "Merge state gate": r.Gates.MergeState} {
		facts[name] = string(g.State) + " · " + g.Reason
	}
	return approval.Resolved{Binding: approval.Binding{Origin: h.binding.Origin, Account: h.binding.Account,
		Destination: approval.Object{"repository_id": p.Base.Repo.ID, "pr": m.number, "base": m.base}},
		MergeEvidence: mode,
		AccountLabel:  oneLine(user.Login, 80), DestinationLabel: fmt.Sprintf("%s · #%d · %s", m.base, m.number, m.repo), Facts: facts}, nil
}

func reviewMergeAnchor(err error) error {
	var anchor githubAnchorRefusal
	if errors.As(err, &anchor) {
		var r approval.Refusal
		_ = errors.As(anchor.err, &r)
		r.Code = anchor.stop
		return r
	}
	return err
}

// approved is nil during review, before there is a wait to preserve. Only
// review may choose write-token Bugbot evidence, and only on a repository the
// pull request read verified as private, after the read token's definite
// permission refusal on check runs (DEC-90). Then the rollup's shape no longer
// matters: unless it shows a Bugbot result or a pinned review passes where
// DEC-88 accepts one, any rollup that is absent, refused, has withheld check-run
// nodes or has no Bugbot run defers Bugbot to the write token. A transient read
// failure, an unrecognised HTTP reply or the deadline never decides.
func (a githubAPI) mergeGates(ctx context.Context, m pinnedMerge, approved *approval.MergeEvidence, private bool) (prgates.Result, approval.MergeEvidence, error) {
	var readErr error
	var mode approval.MergeEvidence
	// deferrable records that the Bugbot evidence may defer to the write token;
	// it is decided only after every review read has finished. unsettled
	// records a read that cannot support deferral: a transport error, a reply
	// other than 200 or a recognised permission refusal, or the deadline.
	var retryBugbot, fallback, deferrable, unsettled bool
	var rollupRuns prgates.BugbotRuns
	rollupCode := "not_read"
	read := func(ctx context.Context, method, path string, query url.Values, body any) (int, http.Header, []byte, error) {
		if readErr != nil {
			return 0, nil, nil, readErr
		}
		ans, err := a.call(ctx, a.key, a.reads, method, path, query, body, string(ghGatesRead))
		if err == nil && ctx.Err() == nil && method == http.MethodGet && query.Get("page") == "1" &&
			path == m.repoPath()+"/commits/"+m.head+"/check-runs" && checkRunsPermission(ans) {
			return ans.status, ans.header, ans.body, prgates.ErrCheckRunsUnreadable
		}
		if err != nil || ctx.Err() != nil || ans.status != http.StatusOK && githubReadStop(ans) != "forbidden" {
			unsettled = true
		}
		if stop := githubReadStop(ans); stop != "" {
			readErr = refusal(stop)
		} else if quotaDenied(err) {
			readErr = err
		}
		return ans.status, ans.header, ans.body, err
	}
	r := prgates.EvaluateObserved(ctx, read, prgates.Target{Repo: m.repo, Number: m.number, ExpectedHead: m.head, ExpectedBase: m.base,
		RepoNode: m.repoNode, PullNode: m.pullNode},
		func(ctx context.Context, review prgates.Gate) (prgates.Gate, prgates.Gate, int) {
			mode, fallback = approval.MergeEvidenceWorkflowRuns, true
			ci, checks, err := a.workflowCI(ctx, m)
			if quotaDenied(err) {
				readErr = err
			}
			if ci.Reason == "check_runs_unavailable" {
				return ci, prgates.Gate{State: prgates.Pending, Reason: "not_evaluated"}, 0
			}
			if approved != nil && *approved == approval.MergeEvidenceWriteTokenCheckRuns {
				// The caller reads Bugbot with the write token; no rollup or review can stand in.
				mode = approval.MergeEvidenceWriteTokenCheckRuns
				return ci, prgates.Gate{State: prgates.Pending, Reason: "not_evaluated"}, checks
			}
			// reply names a rollup read that cannot decide deferral: a transient
			// failure, or an HTTP reply other than 200 or a recognised permission
			// refusal (such as a 403 with only a rate-limit message).
			var reply string
			var rollup prgates.RollupRead
			var bugbot prgates.Gate
			bugbot, rollup, _, rollupRuns = prgates.BugbotRollupObserved(ctx, func(ctx context.Context, method, path string, query url.Values, body any) (int, http.Header, []byte, error) {
				ans, err := a.call(ctx, a.key, a.reads, method, path, query, body, string(ghGatesRead))
				switch {
				case quotaDenied(err):
					readErr, reply = err, "unavailable"
				case ans.status == http.StatusUnauthorized:
					readErr, reply = refusal("unauthorized"), "unavailable"
				case err != nil || ans.status >= 500 || ans.status == http.StatusTooManyRequests ||
					ans.status == http.StatusForbidden && !github403WithoutThrottle(ans):
					readErr, reply = refusal("unavailable"), "unavailable"
				case githubReadStop(ans) == "forbidden":
					return ans.status, ans.header, ans.body, prgates.ErrBugbotRollupForbidden
				case ans.status != http.StatusOK:
					reply = "unrecognised_reply"
				}
				return ans.status, ans.header, ans.body, err
			}, m.repo, m.head)
			rollupCode = cmp.Or(reply, rollup.Code())
			switch {
			case rollup == prgates.RollupComplete && bugbot.Reason != "bugbot_check_missing":
				mode = approval.MergeEvidenceBugbotRollup
			case rollup == prgates.RollupAbsent && approved != nil && *approved == approval.MergeEvidenceBugbotRollup:
				// An absent rollup isn't evidence that this grant must downgrade,
				// even if a weaker review is visible during this read.
				retryBugbot = true
			case (rollup == prgates.RollupAbsent || rollup == prgates.RollupForbidden) && review.State == prgates.Pass:
				mode, bugbot = approval.MergeEvidenceBugbotReview, review
			case rollup != prgates.RollupIncomplete && rollup != prgates.RollupUnrecognised && reply == "" && approved == nil && private:
				// Absent, refused, withheld nodes, or complete with no Bugbot run.
				// The gate stays unreadable until the remaining reads finish.
				deferrable = true
			default:
				retryBugbot = rollup != prgates.RollupForbidden
			}
			return ci, bugbot, checks
		}, a.mergeClosureObserver(m.repo, m.number))
	if mode == approval.MergeEvidenceBugbotRollup {
		r.Bugbot = rollupRuns
	}
	if context.Cause(ctx) == errProviderReadDeadline {
		approval.MarkReviewDeadline(ctx)
	}
	if deferrable && !unsettled && readErr == nil && ctx.Err() == nil && !r.Unavailable() &&
		r.Gates.BugbotCheck.Reason == approval.BugbotResultNotReadable {
		mode = approval.MergeEvidenceWriteTokenCheckRuns
		r = r.WithBugbotCheck(prgates.Gate{State: prgates.Pending, Reason: BugbotCheckWriteToken})
	}
	if approved == nil && (fallback || r.Gates.BugbotCheck.Reason != "not_evaluated") {
		approval.RecordReviewBugbot(ctx, bugbotEvidenceCode(fallback, mode, r.Gates.BugbotCheck), rollupCode)
	}
	// Finish independent destination and review checks before deferring an
	// approved wait. A temporary gap never grants authority to start a write.
	if approved != nil && retryBugbot && readErr == nil {
		readErr = ErrDeferredMergeRead
	}
	return r, mode, readErr
}

// bugbotEvidenceCode names review's Bugbot evidence decision with a fixed
// local diagnostic token.
func bugbotEvidenceCode(fallback bool, mode approval.MergeEvidence, bugbot prgates.Gate) string {
	switch {
	case !fallback && strings.HasPrefix(bugbot.Reason, "bugbot_check_"):
		return "check_runs"
	case mode == approval.MergeEvidenceBugbotRollup:
		return "rollup"
	case mode == approval.MergeEvidenceBugbotReview:
		return "review"
	case mode == approval.MergeEvidenceWriteTokenCheckRuns:
		return "write_token_check_runs"
	}
	return "none"
}

func (a githubAPI) workflowCI(ctx context.Context, m pinnedMerge) (ci prgates.Gate, checks int, err error) {
	ci = prgates.Gate{State: prgates.Pass, Reason: "checks_passed_or_skipped"}
	if checks, err = a.actionsRuns(ctx, m); err != nil {
		var runs actionsNotGreen
		switch {
		case errors.As(err, &runs) && runs.rank == pending:
			ci = prgates.Gate{State: prgates.Pending, Reason: "checks_pending"}
		case errors.As(err, &runs):
			ci = prgates.Gate{State: prgates.Fail, Reason: "check_run_failed"}
		default:
			ci = prgates.Gate{State: prgates.Fail, Reason: "check_runs_unavailable"}
			return ci, 0, err
		}
	}
	return ci, checks, err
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

func (h *mergeHandler) PollMerge(ctx context.Context, v approval.View, write func() keychain.Secret) (prgates.Result, error) {
	if !v.WhenReady() || v.Frozen == nil || !h.MatchesWindowBinding(v.Frozen) {
		return prgates.Result{}, refusal("destination_changed")
	}
	deferred := v.Frozen.MergeEvidence == approval.MergeEvidenceWriteTokenCheckRuns
	if deferred && write == nil {
		return prgates.Result{}, refusal("credential_unavailable")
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
	r, mode, err := a.mergeGates(ctx, m, &v.Frozen.MergeEvidence, false)
	if deferred {
		// Only the write token's own read may set the Bugbot gate in this mode,
		// even if the unattended token can now read check runs.
		r = r.WithBugbotCheck(prgates.Gate{State: prgates.Pending, Reason: "not_evaluated"})
		if err != nil || r.Gates.Head.Reason != "head_verified" || ctx.Err() != nil {
			return r, err
		}
		// The caller revalidates custody and copies the token only now, after the
		// unattended reads, so a grant that ended meanwhile is never used.
		token := write()
		defer token.Clear()
		if token.Empty() {
			return r, refusal("credential_unavailable")
		}
		gate, err := githubAPI{h.provider, token, h.mergePoll}.writeTokenBugbot(ctx, m)
		return r.WithBugbotCheck(gate), err
	}
	if err == nil {
		err = checkDeferredEvidence(v.Frozen.MergeEvidence, mode, r.Gates.BugbotCheck)
	}
	return r, err
}

// writeTokenBugbot reads the Bugbot gate from the write token's own read of
// check runs on the pinned head. Nothing else is read with this token here.
// A definite permission refusal on any page means this token cannot read check
// runs: the Bugbot gate is unreadable, not a credential stop.
func (a githubAPI) writeTokenBugbot(ctx context.Context, m pinnedMerge) (prgates.Gate, error) {
	var readErr error
	var refused bool
	gate := prgates.BugbotCheckRuns(ctx, func(ctx context.Context, method, path string, query url.Values, body any) (int, http.Header, []byte, error) {
		if method != http.MethodGet || path != m.repoPath()+"/commits/"+m.head+"/check-runs" {
			return 0, nil, nil, refusal("unavailable")
		}
		ans, err := a.call(ctx, a.key, a.reads, method, path, query, body, string(ghChecksRead))
		if err == nil && ctx.Err() == nil && (checkRunsPermission(ans) || githubReadStop(ans) == "forbidden") {
			refused = true
			return ans.status, ans.header, ans.body, prgates.ErrCheckRunsUnreadable
		}
		if stop := githubReadStop(ans); stop != "" {
			readErr = refusal(stop)
		} else if quotaDenied(err) {
			readErr = err
		}
		return ans.status, ans.header, ans.body, err
	}, m.repo, m.head)
	if context.Cause(ctx) == errProviderReadDeadline {
		approval.MarkReviewDeadline(ctx)
	}
	if refused {
		return prgates.Gate{State: prgates.Fail, Reason: approval.BugbotResultNotReadable}, nil
	}
	return gate, readErr
}

func bugbotPendingGate(g prgates.Gate) bool {
	return g.Reason == "bugbot_check_pending" || g.Reason == "bugbot_check_missing"
}

// DeferredStopGates is the snapshot recorded with a stop. A complete read is
// kept as is. A write-token Bugbot failure, or the write token's refusal to
// read check runs, is verified evidence on its own, so it is kept, whatever the
// stop reason, while unverified gates are recorded as not evaluated.
func DeferredStopGates(approved approval.MergeEvidence, r prgates.Result, complete bool) approval.MergeGates {
	gates := r.Reasons()
	if complete {
		return gates
	}
	if approved != approval.MergeEvidenceWriteTokenCheckRuns || r.Gates.BugbotCheck.State != prgates.Fail ||
		r.Gates.BugbotCheck.Reason != "bugbot_check_not_successful" && r.Gates.BugbotCheck.Reason != approval.BugbotResultNotReadable {
		return approval.MergeGates{}
	}
	for i, code := range gates {
		if i == 3 {
			continue
		}
		var only approval.MergeGates
		only[i] = code
		for j := range only {
			if j != i {
				only[j] = "not_evaluated"
			}
		}
		if code == "" || strings.HasSuffix(code, "_unavailable") || !only.Valid() {
			gates[i] = "not_evaluated"
		}
	}
	return gates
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
		case "check_evidence_weaker":
			return "gates_blocked"
		}
	}
	return ""
}

// DeferredMergeStopReason adds the write-token Bugbot stops to MergeStopReason.
// Only a complete write-token read of a completed run, or the write token's
// refusal to read check runs, sets those gate reasons for this evidence; any
// other approval keeps its existing stop reasons.
func DeferredMergeStopReason(approved approval.MergeEvidence, r prgates.Result, err error) string {
	reason := MergeStopReason(r, err)
	if reason != "" || approved != approval.MergeEvidenceWriteTokenCheckRuns {
		return reason
	}
	switch r.Gates.BugbotCheck {
	case prgates.Gate{State: prgates.Fail, Reason: "bugbot_check_not_successful"}:
		return approval.BugbotNotSuccessful
	case prgates.Gate{State: prgates.Fail, Reason: approval.BugbotResultNotReadable}:
		return "gates_blocked" // the write token cannot read check runs, even if another gate is unavailable
	}
	return ""
}

func (h *mergeHandler) MergeReady(ctx, reads context.Context, j *approval.Journal, v approval.View, write keychain.Secret, release func()) error {
	if !v.WhenReady() || v.Frozen == nil || !h.MatchesWindowBinding(v.Frozen) || write.Empty() {
		return approval.ErrTransition
	}
	grant := v.Frozen.Version
	m, repoID, err := mergeSnapshot(v.Frozen)
	if err != nil {
		return j.ObserveMerge(v.ID, grant, approval.MergeGates{}, "final_checks_refused", h.now())
	}
	r, err := h.finalWhenReady(reads, githubAPI{h.provider, write, h.final}, m, repoID, v.Frozen.MergeEvidence)
	if ctx.Err() != nil || reads.Err() != nil {
		return approval.ErrTransition // deadline, service stop or an ended grant is handled by the waiting worker
	}
	gates := r.Reasons()
	complete := gates.Valid() && !r.Unavailable()
	if !complete {
		gates = approval.MergeGates{}
	}
	if reason := DeferredMergeStopReason(v.Frozen.MergeEvidence, r, err); reason != "" {
		return j.ObserveMerge(v.ID, grant, DeferredStopGates(v.Frozen.MergeEvidence, r, complete), reason, h.now())
	}
	var refused approval.Refusal
	if errors.As(err, &refused) && refused.Code == approval.BugbotPending {
		// Not a stop: record what the final read saw, then return to polling.
		if err := h.observeBugbotPending(j, v.ID, grant, r.Gates.BugbotCheck); err != nil {
			return err
		}
		return ErrDeferredMergeRead
	}
	if r.Unavailable() || mergeReadUnavailable(err) ||
		r.Verdict == "waiting" && r.Gates.MergeState.Reason == "mergeability_unknown" {
		return ErrDeferredMergeRead
	}
	if err != nil || r.Verdict != "ready" || r.HeadSHA != m.head || !gates.ReadyFor(v.Frozen.MergeEvidence) {
		return j.ObserveMerge(v.ID, grant, gates, "final_checks_refused", h.now())
	}
	if err := j.ClaimReadyMerge(v.ID, grant, gates, h.now()); err != nil {
		if errors.Is(err, approval.ErrDeferredMergeRecordEvidence) {
			return j.ObserveMerge(v.ID, grant, gates, "final_checks_refused", h.now())
		}
		return err
	}
	release()
	return h.sendMerge(ctx, j, v, m, write)
}

// observeBugbotPending replaces only the Bugbot gate in the saved waiting
// snapshot, so status never shows an earlier success. Gates without a saved
// observation are recorded as not evaluated.
func (h *mergeHandler) observeBugbotPending(j *approval.Journal, id string, grant int64, bugbot prgates.Gate) error {
	v, _, err := j.Get(id, h.now())
	if err != nil {
		return err
	}
	gates := v.GateReasons
	if gates == (approval.MergeGates{}) {
		gates = approval.MergeGates{"not_evaluated", "not_evaluated", "not_evaluated", "", "not_evaluated", "not_evaluated"}
	}
	gates[3] = bugbot.Reason
	if !gates.Valid() {
		return nil
	}
	return j.ObserveMerge(id, grant, gates, "", h.now())
}

func mergeReadUnavailable(err error) bool {
	var refused approval.Refusal
	return errors.Is(err, ErrDeferredMergeRead) || errors.Is(err, errProviderReadDeadline) || quotaDenied(err) ||
		errors.As(err, &refused) && (refused.Code == "mergeability_unknown" || refused.Code == "unavailable" ||
			refused.Code == approval.BugbotPending || strings.HasSuffix(refused.Code, "_unavailable"))
}

func (h *mergeHandler) finalWhenReady(ctx context.Context, api githubAPI, m pinnedMerge, repoID int64, approved approval.MergeEvidence) (prgates.Result, error) {
	leave, err := api.reads.enter()
	if err != nil {
		return prgates.Result{}, err
	}
	defer leave()
	ctx, cancel := providerReadContext(ctx)
	defer cancel()
	// Preserve ordinary preflight (including required checks), then read the
	// deferred gates independently. Neither read can downgrade the approval.
	deferred := approved == approval.MergeEvidenceWriteTokenCheckRuns
	if deferred {
		// Read the dedicated Bugbot gate before the preflight classifies the merge
		// state: a pending required Bugbot check makes GitHub report it blocked.
		gate, err := api.writeTokenBugbot(ctx, m)
		bugbot := prgates.Result{}.WithBugbotCheck(gate)
		switch {
		case err != nil:
			return bugbot, err
		case bugbotPendingGate(gate):
			return bugbot, refusal(approval.BugbotPending)
		case gate.Reason == approval.BugbotResultNotReadable:
			return bugbot, refusal("check_evidence_weaker")
		case gate.State != prgates.Pass:
			return bugbot, nil // a definite failure stops; an incomplete read retries
		}
	}
	resolved, err := h.precheckChecks(ctx, api, m, repoID, false, deferred)
	if err != nil {
		return prgates.Result{}, err
	}
	r, mode, err := api.mergeGates(ctx, m, &approved, false)
	if err != nil {
		return r, err
	}
	if deferred {
		// The write token must read Bugbot's check runs directly on this head.
		switch {
		case resolved.MergeEvidence != "" || mode != "":
			return r, refusal("check_evidence_weaker")
		case bugbotPendingGate(r.Gates.BugbotCheck):
			return r, refusal(approval.BugbotPending)
		}
	}
	if resolved.MergeEvidence.UsesWorkflowRuns() && !approved.UsesWorkflowRuns() && r.Gates.BugbotCheck.Reason != approval.BugbotResultNotReadable {
		return r, refusal("check_evidence_weaker")
	}
	if err := checkDeferredEvidence(approved, mode, r.Gates.BugbotCheck); err != nil {
		return r, err
	}
	if r.Verdict != "ready" {
		return r, nil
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

func checkDeferredEvidence(approved, observed approval.MergeEvidence, bugbot prgates.Gate) error {
	if bugbot.Reason == approval.BugbotResultNotReadable {
		return nil // the unreadable gate itself blocks, with the specific reason
	}
	if !observed.UsesWorkflowRuns() {
		return checkMergeEvidence(approved, observed)
	}
	if !approved.UsesWorkflowRuns() {
		return refusal("check_evidence_weaker")
	}
	if approved == approval.MergeEvidenceBugbotRollup && observed == approval.MergeEvidenceBugbotReview {
		return refusal("check_evidence_weaker")
	}
	return nil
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
