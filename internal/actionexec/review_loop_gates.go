package actionexec

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/prgates"
)

// The review loop's gates (phase 17): the CI, review, Bugbot and merge-state gates of
// internal/prgates at the pinned head, read with the GitHub read token on a when-ready merge's
// cadence, the Bugbot wait before the first review of each head, and the Bugbot threads a
// review answers. A loop never reads with the GitHub write token: it never holds one.

// loopThreadsOverLimit stops a loop whose head has more unresolved Bugbot threads than a child is
// shown: Beacon never lists only some of them.
var loopThreadsOverLimit = loopStop{reason: "run_failed", code: "bugbot_threads_over_limit"}

const (
	loopThreadsMax  = 50               // unresolved Bugbot threads a child can be shown
	loopGatePoll    = 2 * time.Minute  // a when-ready merge's first poll interval, doubled after each poll
	loopGatePollMax = 5 * time.Minute  // and its longest
	loopChecksStall = 90 * time.Minute // a head's gates may wait this long with no change
	loopGateRereads = 3                // reads again at once of a snapshot that saw the base move mid-read
	loopChecksMax   = 50               // failing checks listed in {{checks}}
)

var changesRequested = prgates.Gate{State: prgates.Fail, Reason: "changes_requested"}

// pinned is the loop's target at head: the statement's repository, pull request and base ref, and
// the repository and pull request node IDs frozen with it, which every GraphQL read must name.
func (g *reviewLoopGitHub) pinned(f *approval.Frozen, head string) pinnedMerge {
	n, _ := f.Params["pr"].(int64)
	repoNode, _ := f.Destination["repository_node"].(string)
	pullNode, _ := f.Destination["pr_node"].(string)
	return pinnedMerge{repo: strings.ToLower(fmt.Sprint(f.Params["repo"])), base: fmt.Sprint(f.Params["base"]), head: head, number: n,
		repoNode: repoNode, pullNode: pullNode}
}

// api opens the read token under the loop gate budget.
func (g *reviewLoopGitHub) api(ctx context.Context) (githubAPI, func(), error) {
	read, release, err := g.h.readCredential(approval.WithBoundedCredentialWait(ctx), g.gates, true)
	if err != nil {
		return githubAPI{}, nil, err
	}
	return githubAPI{g.h.provider, read, g.gates}, release, nil
}

// gateRead evaluates every gate at the pinned head with the read token, in the existing Bugbot
// evidence order (check runs, then the status rollup, then a pinned no-new-issues review). It
// never defers Bugbot to the write token: when only the write token could read Bugbot's result,
// the Bugbot gate stays unreadable and the loop's gates wait.
func (g *reviewLoopGitHub) gateRead(ctx context.Context, f *approval.Frozen, head string) (prgates.Result, approval.MergeEvidence, error) {
	a, release, err := g.api(ctx)
	if err != nil {
		return prgates.Result{}, "", err
	}
	defer release()
	ctx, cancel := providerReadContext(ctx)
	defer cancel()
	m := g.pinned(f, head)
	if m.repoNode == "" || m.pullNode == "" {
		return prgates.Result{}, "", refusal("destination_changed")
	}
	return a.mergeGates(ctx, m, nil, false)
}

// threads lists the pull request's unresolved Bugbot threads at the pinned head.
func (g *reviewLoopGitHub) threads(ctx context.Context, f *approval.Frozen, head string) ([]prgates.Thread, prgates.ThreadsRead) {
	a, release, err := g.api(ctx)
	if err != nil {
		return nil, prgates.ThreadsUnavailable
	}
	defer release()
	ctx, cancel := providerReadContext(ctx)
	defer cancel()
	m := g.pinned(f, head)
	if m.repoNode == "" || m.pullNode == "" {
		return nil, prgates.ThreadsUnavailable
	}
	threads, read := prgates.BugbotThreads(ctx, func(ctx context.Context, method, path string, query url.Values, body any) (int, http.Header, []byte, error) {
		if method != http.MethodPost || path != prgates.GraphQLPath {
			return 0, nil, nil, refusal("unavailable")
		}
		ans, err := a.call(ctx, a.key, a.reads, method, path, query, body, string(ghGatesRead))
		return ans.status, ans.header, ans.body, err
	}, prgates.Target{Repo: m.repo, Number: m.number, ExpectedHead: head, ExpectedBase: m.base, RepoNode: m.repoNode, PullNode: m.pullNode})
	for _, t := range threads {
		if !approval.ValidGitHubNodeID(t.ID) {
			return nil, prgates.ThreadsUnavailable // a thread ID a review could not answer
		}
	}
	return threads, read
}

// failingChecks is the {{checks}} text: the check runs and commit statuses the gate read itself
// classified as failing, and, when that read used Actions workflow runs for CI because the read
// token cannot read check runs, the failing workflow runs, read with the same classification as
// that gate. It is data for a gate-fix child; the gate decides.
func (g *reviewLoopGitHub) failingChecks(ctx context.Context, f *approval.Frozen, snap loopGateSnapshot, head string) (string, error) {
	var lines []string
	for _, c := range snap.r.Failing {
		lines = append(lines, checkLine(c.Name, c.Conclusion, c.URL))
	}
	if snap.mode.UsesWorkflowRuns() {
		a, release, err := g.api(ctx)
		if err != nil {
			return "", err
		}
		defer release()
		ctx, cancel := providerReadContext(ctx)
		defer cancel()
		workflows, err := a.failingWorkflows(ctx, g.pinned(f, head))
		if err != nil {
			return "", err
		}
		lines = append(lines, workflows...)
	}
	slices.Sort(lines)
	if len(lines) > loopChecksMax {
		lines = append(lines[:loopChecksMax], "[more failing checks not listed]")
	}
	return strings.Join(lines, "\n"), nil
}

// failingWorkflows lists the latest completed run of each Actions workflow on the head that did
// not pass, by the classification the workflow CI gate uses.
func (a githubAPI) failingWorkflows(ctx context.Context, m pinnedMerge) ([]string, error) {
	type run struct {
		ID         int64     `json:"id"`
		WorkflowID int64     `json:"workflow_id"`
		Name       string    `json:"name"`
		Head       string    `json:"head_sha"`
		Status     string    `json:"status"`
		Conclusion string    `json:"conclusion"`
		Started    time.Time `json:"run_started_at"`
		URL        string    `json:"html_url"`
	}
	latest := map[int64]run{}
	err := actionsPages(ctx, ghRunsRead, func(q url.Values) (answer, error) {
		q.Set("head_sha", m.head)
		return a.get(ctx, ghRunsRead, m.repoPath()+"/actions/runs", q)
	}, func(ans answer) (int, *int, error) {
		var page struct {
			Total *int  `json:"total_count"`
			Runs  []run `json:"workflow_runs"`
		}
		if ans.decode(&page) != nil || page.Runs == nil {
			return 0, nil, refusal("unavailable")
		}
		for _, r := range page.Runs {
			if r.ID <= 0 || r.Head != m.head || r.WorkflowID <= 0 {
				return 0, nil, refusal("unavailable")
			}
			if prev, ok := latest[r.WorkflowID]; !ok || r.Started.After(prev.Started) || r.Started.Equal(prev.Started) && r.ID > prev.ID {
				latest[r.WorkflowID] = r
			}
		}
		return len(page.Runs), page.Total, nil
	})
	if err != nil {
		return nil, err
	}
	var lines []string
	for _, r := range latest {
		if r.Status == "completed" && checkConclusion(r.Status, r.Conclusion) == failed {
			lines = append(lines, checkLine(r.Name, r.Conclusion, r.URL))
		}
	}
	return lines, nil
}

func checkLine(name, conclusion, link string) string {
	line := oneLine(name, 200) + ": " + oneLine(conclusion, 40)
	if link = oneLine(link, 500); link != "" {
		line += " " + link
	}
	return line
}

// changedFiles reads the paths GitHub's comparison from base to head changes, including the
// paths renamed from. complete is false when GitHub may have listed only some of them.
func (g *reviewLoopGitHub) changedFiles(ctx context.Context, f *approval.Frozen, base, head string) ([]string, bool, error) {
	if !sha40.MatchString(base) || !sha40.MatchString(head) {
		return nil, false, nil
	}
	a, release, err := g.api(ctx)
	if err != nil {
		return nil, false, err
	}
	defer release()
	ctx, cancel := providerReadContext(ctx)
	defer cancel()
	m := g.pinned(f, head)
	ans, err := a.get(ctx, ghPRCompare, m.repoPath()+"/compare/"+base+"..."+head, url.Values{"per_page": {"1"}})
	if err == nil && ans.status == http.StatusNotFound {
		return nil, false, nil
	}
	var c struct {
		Status string `json:"status"`
		Files  []struct {
			Name     string `json:"filename"`
			Previous string `json:"previous_filename"`
		} `json:"files"`
	}
	if err == nil {
		err = ans.decode(&c)
	}
	if err != nil {
		return nil, false, ghPRCompare.explain(ctx, ans.status, err)
	}
	if c.Status != "ahead" || c.Files == nil {
		return nil, false, nil
	}
	var paths []string
	for _, f := range c.Files {
		paths = append(paths, f.Name)
		if f.Previous != "" {
			paths = append(paths, f.Previous)
		}
	}
	// GitHub lists at most 300 files in a comparison.
	return paths, len(c.Files) < 300, nil
}

// loopGateSnapshot is one gate read at the pinned head.
type loopGateSnapshot struct {
	r        prgates.Result
	mode     approval.MergeEvidence
	complete bool // every gate was read and none is unavailable
}

func (s loopGateSnapshot) ready(head string) bool {
	return s.complete && s.r.Verdict == "ready" && s.r.HeadSHA == head && s.r.Reasons().ReadyFor(s.mode)
}

// bugbotConcluded reports a Bugbot result on the head from every reporting app: a passing check
// or review, or a completed run that did not succeed with no run of either app still pending. A
// failure from one app does not end the wait while the other is still running.
func (s loopGateSnapshot) bugbotConcluded() bool {
	g := s.r.Gates.BugbotCheck
	return g.State == prgates.Pass || g.Reason == "bugbot_check_not_successful" && !s.r.Bugbot.Pending
}

// readGates checks every identity and the head, then reads the gates at the pinned head, bound to
// the frozen repository and pull request node IDs and base ref. Only a snapshot that saw the base
// branch's tip move mid-read (between its first and final reads, or between thread pages) is read
// again at once, a few times. A read naming another repository or pull request stops the loop with
// identity_changed, another base ref with base_changed, and a moved head with
// head_moved_externally.
func (r *loopRun) readGates(ctx context.Context, head string) (loopGateSnapshot, loopStop, error) {
	for attempt := 0; ; attempt++ {
		if stop, err := r.checkHead(ctx, head); stop.stopped() || err != nil {
			return loopGateSnapshot{}, stop, err
		}
		res, mode, err := r.h.github.gateRead(ctx, r.f, head)
		if ctx.Err() != nil {
			return loopGateSnapshot{}, loopStop{}, ctx.Err()
		}
		switch {
		case res.Gates.Head.Reason == "head_moved":
			return loopGateSnapshot{}, loopStop{reason: "head_moved_externally"}, nil
		case res.Gates.Head.Reason == "pull_request_changed":
			return loopGateSnapshot{}, loopStop{reason: "identity_changed"}, nil
		case res.Gates.MergeState.Reason == "base_changed" && !res.BaseTipMoved:
			return loopGateSnapshot{}, loopStop{reason: "base_changed"}, nil
		}
		if res.BaseTipMoved && attempt < loopGateRereads {
			continue
		}
		complete := err == nil && !res.Unavailable() && res.Reasons().Valid() && !res.BaseTipMoved
		return loopGateSnapshot{r: res, mode: mode, complete: complete}, loopStop{}, nil
	}
}

// gatePause waits d, or pauses the loop when the wait would pass its deadline.
func (r *loopRun) gatePause(ctx context.Context, d time.Duration) error {
	deadline, _ := time.Parse(time.RFC3339Nano, r.param("deadline"))
	if !r.h.now().Add(d).Before(deadline) || !r.e.wait(ctx, d) {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return errLoopPaused
	}
	return nil
}

// bugbotWait waits, before the first review of a head, until Bugbot has concluded on it or
// bugbot_wait_minutes have passed, polling on the when-ready cadence.
func (r *loopRun) bugbotWait(ctx context.Context, head string) (loopStop, error) {
	minutes, _ := r.f.Params["bugbot_wait_minutes"].(int64)
	if minutes <= 0 {
		return loopStop{}, nil
	}
	until := r.h.now().Add(time.Duration(minutes) * time.Minute)
	delay := loopGatePoll
	for {
		snap, stop, err := r.readGates(ctx, head)
		if stop.stopped() || err != nil {
			return stop, err
		}
		if snap.bugbotConcluded() {
			return loopStop{}, nil
		}
		left := until.Sub(r.h.now())
		if left <= 0 {
			return loopStop{}, nil
		}
		if err := r.gatePause(ctx, min(delay, left)); err != nil {
			return loopStop{}, err
		}
		delay = min(2*delay, loopGatePollMax)
	}
}

// listThreads lists the unresolved Bugbot threads at the pinned head once. A moved head, another
// repository or pull request, a changed base ref or a closed pull request stops the loop; ok is
// false when the listing is unavailable, and the caller reads again from its own poll, which
// checks every identity first. More threads than a child can be shown stops the loop for the
// person rather than listing some of them.
func (r *loopRun) listThreads(ctx context.Context, head string) (threads []prgates.Thread, ok bool, stop loopStop, err error) {
	threads, read := r.h.github.threads(ctx, r.f, head)
	switch read {
	case prgates.ThreadsListed:
		if len(threads) > loopThreadsMax {
			return nil, false, loopThreadsOverLimit, nil
		}
		return threads, true, loopStop{}, nil
	case prgates.ThreadsHeadMoved:
		return nil, false, loopStop{reason: "head_moved_externally"}, nil
	case prgates.ThreadsChanged:
		return nil, false, loopStop{reason: "identity_changed"}, nil
	case prgates.ThreadsBaseChanged:
		return nil, false, loopStop{reason: "base_changed"}, nil
	case prgates.ThreadsNotOpen:
		// The identity read names the stop: a closed or merged pull request.
		if stop, err := r.checkHead(ctx, head); stop.stopped() || err != nil {
			return nil, false, stop, err
		}
	}
	return nil, false, loopStop{}, ctx.Err()
}

// reviewThreads lists the threads for a review, reading again every 30 seconds while the listing
// is unavailable, each time after checking every identity, the head and the base ref again.
func (r *loopRun) reviewThreads(ctx context.Context, head string) ([]prgates.Thread, loopStop, error) {
	for {
		threads, ok, stop, err := r.listThreads(ctx, head)
		if ok || stop.stopped() || err != nil {
			return threads, stop, err
		}
		if err := r.gatePause(ctx, loopReadRetry); err != nil {
			return nil, loopStop{}, err
		}
		if stop, err := r.checkHead(ctx, head); stop.stopped() || err != nil {
			return nil, stop, err
		}
	}
}

// threadsData is the {{threads}} block: each thread's ID, path:line and quoted first line.
func threadsData(threads []prgates.Thread) approval.LoopPromptData {
	lines := make([]string, 0, len(threads))
	for _, t := range threads {
		at := t.Path
		if t.Line > 0 {
			at += ":" + strconv.FormatInt(t.Line, 10)
		}
		lines = append(lines, t.ID+" "+at+" "+strconv.Quote(t.Text))
	}
	return approval.LoopPromptData{Source: approval.LoopDataGitHub, Text: strings.Join(lines, "\n")}
}

func threadIDs(threads []prgates.Thread) []string {
	ids := make([]string, 0, len(threads))
	for _, t := range threads {
		ids = append(ids, t.ID)
	}
	return ids
}

// usesPlaceholder reports whether a statement template uses a placeholder.
func (r *loopRun) usesPlaceholder(path, name string) bool {
	for _, t := range approval.ReviewLoopTemplates(r.f.Params) {
		if t.Path == path {
			return strings.Contains(t.Text, "{{"+name+"}}")
		}
	}
	return false
}

// gates reads the gates at an approved head until they pass, a gate round starts, or the loop
// stops: a human's changes requested, a Bugbot run that did not run, a disputed or (until
// thread resolution is built) resolvable Bugbot thread, or 90 minutes with no gate change. A
// failing CI check leads to a gate-fix round and BEHIND or DIRTY to an update round, each toward
// caps.gate_rounds. With every gate green the loop ends approved at the head.
func (r *loopRun) gates(ctx context.Context, head, verdict string) (loopNext, loopStop, error) {
	if verdict == "" {
		verdict = r.state.Verdict
	}
	if r.state.Phase == "gates" && r.state.Head == head && len(r.state.StepChildren) == 1 {
		return r.resumeGateRound(ctx, head) // a gate round whose child a resumed loop already made
	}
	if stop, err := r.checkHead(ctx, head); stop.stopped() || err != nil {
		return loopNext{}, stop, err
	}
	if r.state.Phase != "gates" || r.state.Head != head {
		step := approval.LoopStep{Phase: "gates", Round: r.state.Round, Head: head, Verdict: verdict, VerdictHead: head}
		if err := r.e.journal.RecordLoopStep(r.id, r.grant, step, r.h.now()); err != nil {
			return loopNext{}, loopStop{}, journalGone(err)
		}
		if err := r.reload(); err != nil {
			return loopNext{}, loopStop{}, err
		}
	}
	if approval.ReviewLoopMergeIncluded(r.f.Params) {
		// Intake and freeze refuse include in this build; a statement with it holds here.
		return loopNext{}, loopStop{}, journalGone(r.e.journal.HoldLoop(r.id, r.grant, approval.LoopWaitingMerge, r.h.now()))
	}
	delay := loopGatePoll
	changed := r.h.now()
	var last approval.MergeGates
	for {
		snap, stop, err := r.readGates(ctx, head)
		if stop.stopped() || err != nil {
			return loopNext{}, stop, err
		}
		g := snap.r.Gates
		switch {
		case g.Reviews == changesRequested:
			return loopNext{}, loopStop{reason: "changes_requested"}, nil
		case snap.r.Bugbot.NotRun:
			return loopNext{}, loopStop{reason: "bugbot_not_run"}, nil
		}
		if snap.complete {
			gates := snap.r.Reasons()
			if gates != last {
				last, changed = gates, r.h.now()
				if err := r.recordGates(head, verdict, gates); err != nil {
					return loopNext{}, loopStop{}, err
				}
			}
			ciFailed := g.CI.State == prgates.Fail
			switch {
			case g.BugbotThreads.Reason == "bugbot_thread_unresolved":
				next, stop, err, handled := r.threadGate(ctx, head, snap, ciFailed)
				if handled || stop.stopped() || err != nil {
					return next, stop, err
				}
			case ciFailed:
				return r.gateRound(ctx, head, "gate_fix", nil, &snap)
			case g.MergeState.Reason == "behind" || g.MergeState.Reason == "dirty":
				return r.gateRound(ctx, head, "update", nil, nil)
			case snap.ready(head):
				stop, err := r.approved(ctx, head)
				return loopNext{}, stop, err
			}
			if r.h.now().Sub(changed) >= loopChecksStall {
				return loopNext{}, loopStop{reason: "checks_stalled"}, nil
			}
		}
		if err := r.gatePause(ctx, delay); err != nil {
			return loopNext{}, loopStop{}, err
		}
		delay = min(2*delay, loopGatePollMax)
	}
}

// recordGates records the gate reasons the loop sees now, as a gates step at the head.
func (r *loopRun) recordGates(head, verdict string, gates approval.MergeGates) error {
	if r.state.Gates != nil && *r.state.Gates == gates {
		return nil
	}
	step := approval.LoopStep{Phase: "gates", Round: r.state.Round, Head: head, Verdict: verdict, VerdictHead: head, Gates: &gates}
	if err := r.e.journal.RecordLoopStep(r.id, r.grant, step, r.h.now()); err != nil {
		return journalGone(err)
	}
	return r.reload()
}

// approved ends the loop approved at a green head, after every identity and the head are checked
// again.
func (r *loopRun) approved(ctx context.Context, head string) (loopStop, error) {
	if r.e.afterGates != nil {
		if err := r.e.afterGates(ctx, head); err != nil {
			return loopStop{}, err
		}
	}
	if stop, err := r.checkHead(ctx, head); stop.stopped() || err != nil {
		return stop, err
	}
	return loopStop{}, journalGone(r.e.journal.EndLoop(r.id, r.grant, approval.LoopEnd{Outcome: "approved", Head: head}, r.h.now()))
}

// threadGate answers unresolved Bugbot threads at an approved head. A thread the head's review
// marked DISPUTED stops the loop. A thread that meets every resolution condition stops it with
// bugbot_resolution_unavailable, since this build resolves no thread, using no gate round. Every
// other thread, including a FIXED one that fails a condition, is OPEN and leads to a gate-fix
// round that lists them. handled is false when no thread could be listed now: the gate poll then
// reads again, with every identity, review and stall check first.
func (r *loopRun) threadGate(ctx context.Context, head string, snap loopGateSnapshot, ciFailed bool) (loopNext, loopStop, error, bool) {
	threads, ok, stop, err := r.listThreads(ctx, head)
	if stop.stopped() || err != nil {
		return loopNext{}, stop, err, true
	}
	if !ok || len(threads) == 0 {
		return loopNext{}, loopStop{}, nil, false // unavailable now, or resolved since the gate read
	}
	answers := map[string]string{}
	if review := r.state.Review; review != nil && review.Pin == head && !review.Unreadable && !review.Mismatched() {
		answers = review.Threads
	}
	for _, t := range threads {
		if answers[t.ID] == "DISPUTED" {
			return loopNext{}, loopStop{reason: "bugbot_disputed"}, nil, true
		}
	}
	for _, t := range threads {
		ok, stop, err := r.resolvable(ctx, head, t, answers)
		if stop.stopped() || err != nil {
			return loopNext{}, stop, err, true
		}
		if ok {
			return loopNext{}, loopStop{reason: "bugbot_resolution_unavailable"}, nil, true
		}
	}
	var checks *loopGateSnapshot
	if ciFailed {
		checks = &snap
	}
	next, stop, err := r.gateRound(ctx, head, "gate_fix", threads, checks)
	return next, stop, err, true
}

// resolvable checks DEC-109's five conditions for one listed thread: its first comment is the
// Bugbot app's and it is unresolved (the listing), the gate-fix round that moved the head to this
// one listed it, this head's fresh review approves it and marks the thread FIXED, GitHub's
// comparison across that round changes the thread's file, and the head is still this one.
func (r *loopRun) resolvable(ctx context.Context, head string, t prgates.Thread, answers map[string]string) (bool, loopStop, error) {
	review := r.state.Review
	if answers[t.ID] != "FIXED" || review == nil || review.Verdict == "request_changes" ||
		r.state.GateThreadsPin == "" || !slices.Contains(r.state.GateThreads, t.ID) {
		return false, loopStop{}, nil
	}
	files, err := loopRead(r, ctx, func(ctx context.Context) ([]string, error) {
		files, complete, err := r.h.github.changedFiles(ctx, r.f, r.state.GateThreadsPin, head)
		if !complete {
			files = nil
		}
		return files, err
	})
	if err != nil {
		return false, loopStop{}, err
	}
	if !slices.Contains(files, t.Path) {
		return false, loopStop{}, nil
	}
	if stop, err := r.checkHead(ctx, head); stop.stopped() || err != nil {
		return false, stop, err
	}
	return true, loopStop{}, nil
}

// gateRound runs a gate-fix or update round on the approved head: a fresh builder run with the
// failing checks of the snapshot whose CI gate failed (nil when it did not) and the open Bugbot
// threads it lists (gate-fix) or none (update), then requires a new head that is a strict
// descendant of it, which gets a fresh review.
func (r *loopRun) gateRound(ctx context.Context, head, kind string, threads []prgates.Thread, failed *loopGateSnapshot) (loopNext, loopStop, error) {
	if r.state.GateRounds >= r.cap("gate_rounds") {
		return loopNext{}, loopStop{reason: "cap_gate_rounds"}, nil
	}
	round := loopRound{phase: "gates", round: r.state.Round, head: head, role: "builder", path: "templates." + kind,
		values: r.values(head, head, r.state.GateRounds+1), verdict: r.state.Verdict}
	if kind == "gate_fix" {
		round.data = map[string]approval.LoopPromptData{}
		if failed != nil {
			checks, err := loopRead(r, ctx, func(ctx context.Context) (string, error) { return r.h.github.failingChecks(ctx, r.f, *failed, head) })
			if err != nil {
				return loopNext{}, loopStop{}, err
			}
			round.data["checks"] = approval.LoopPromptData{Source: approval.LoopDataGitHub, Text: checks}
		}
		if len(threads) != 0 {
			round.data["threads"] = threadsData(threads)
			if r.usesPlaceholder(round.path, "threads") {
				round.threads = threadIDs(threads)
			}
		}
	}
	if _, stop, err := r.runRound(ctx, round); stop.stopped() || err != nil {
		return loopNext{}, stop, err
	}
	next, stop, err := r.pushed(ctx, "fix_pushed_nothing", head)
	if stop.stopped() || err != nil {
		return loopNext{}, stop, err
	}
	return loopNext{phase: "review", head: next}, loopStop{}, nil
}

// resumeGateRound continues a gate round whose child the loop recorded before a restart: the
// settled child's push is checked as the round's own.
func (r *loopRun) resumeGateRound(ctx context.Context, head string) (loopNext, loopStop, error) {
	if _, stop, err := r.runRound(ctx, loopRound{phase: "gates", round: r.state.Round, head: head, role: "builder"}); stop.stopped() || err != nil {
		return loopNext{}, stop, err
	}
	next, stop, err := r.pushed(ctx, "fix_pushed_nothing", head)
	if stop.stopped() || err != nil {
		return loopNext{}, stop, err
	}
	return loopNext{phase: "review", head: next}, loopStop{}, nil
}
