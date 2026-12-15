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

const (
	loopGatePoll    = 2 * time.Minute  // a when-ready merge's first poll interval, doubled after each poll
	loopGatePollMax = 5 * time.Minute  // and its longest
	loopChecksStall = 90 * time.Minute // a head's gates may wait this long with no change
	loopGateRereads = 3                // reads again at once of a snapshot that saw the base move mid-read
	loopChecksMax   = 50               // failing checks listed in {{checks}}
)

var changesRequested = prgates.Gate{State: prgates.Fail, Reason: "changes_requested"}

func (g *reviewLoopGitHub) pinned(params approval.Object, head string) pinnedMerge {
	n, _ := params["pr"].(int64)
	return pinnedMerge{repo: strings.ToLower(fmt.Sprint(params["repo"])), base: fmt.Sprint(params["base"]), head: head, number: n}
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
func (g *reviewLoopGitHub) gateRead(ctx context.Context, params approval.Object, head string) (prgates.Result, approval.MergeEvidence, error) {
	a, release, err := g.api(ctx)
	if err != nil {
		return prgates.Result{}, "", err
	}
	defer release()
	ctx, cancel := providerReadContext(ctx)
	defer cancel()
	return a.mergeGates(ctx, g.pinned(params, head), nil, false)
}

// threads lists the pull request's unresolved Bugbot threads at the pinned head.
func (g *reviewLoopGitHub) threads(ctx context.Context, params approval.Object, head string) ([]prgates.Thread, prgates.ThreadsRead) {
	a, release, err := g.api(ctx)
	if err != nil {
		return nil, prgates.ThreadsUnavailable
	}
	defer release()
	ctx, cancel := providerReadContext(ctx)
	defer cancel()
	m := g.pinned(params, head)
	threads, read := prgates.BugbotThreads(ctx, func(ctx context.Context, method, path string, query url.Values, body any) (int, http.Header, []byte, error) {
		if method != http.MethodPost || path != prgates.GraphQLPath {
			return 0, nil, nil, refusal("unavailable")
		}
		ans, err := a.call(ctx, a.key, a.reads, method, path, query, body, string(ghGatesRead))
		return ans.status, ans.header, ans.body, err
	}, prgates.Target{Repo: m.repo, Number: m.number, ExpectedHead: head, ExpectedBase: m.base})
	for _, t := range threads {
		if !approval.ValidGitHubNodeID(t.ID) {
			return nil, prgates.ThreadsUnavailable // a thread ID a review could not answer
		}
	}
	return threads, read
}

// failingChecks lists the failing checks on the pinned head as GitHub reports them: check runs
// other than Bugbot's (or, when the read token cannot read check runs, Actions workflow runs) and
// commit statuses, each with its conclusion and GitHub's URL. It is data for a gate-fix child; the
// gate itself decides.
func (g *reviewLoopGitHub) failingChecks(ctx context.Context, params approval.Object, head string) (string, error) {
	a, release, err := g.api(ctx)
	if err != nil {
		return "", err
	}
	defer release()
	ctx, cancel := providerReadContext(ctx)
	defer cancel()
	m := g.pinned(params, head)
	var lines []string
	type run struct {
		ID         int64  `json:"id"`
		Name       string `json:"name"`
		Status     string `json:"status"`
		Conclusion string `json:"conclusion"`
		URL        string `json:"html_url"`
		App        struct {
			ID   int64  `json:"id"`
			Slug string `json:"slug"`
		} `json:"app"`
	}
	type key struct {
		app  int64
		name string
	}
	latest := map[key]run{}
	read := 0
	err = githubPages(ctx, ghChecksRead, func(q url.Values) (answer, error) {
		q.Set("filter", "all")
		ans, err := a.get(ctx, ghChecksRead, m.repoPath()+"/commits/"+head+"/check-runs", q)
		if err == nil && ctx.Err() == nil && q.Get("page") == "1" && checkRunsPermission(ans) {
			return ans, errCheckRunsPermission
		}
		return ans, err
	}, func(ans answer) (int, bool, error) {
		var list struct {
			Total int   `json:"total_count"`
			Runs  []run `json:"check_runs"`
		}
		if ans.decode(&list) != nil || list.Runs == nil {
			return 0, false, refusal("unavailable")
		}
		for _, r := range list.Runs {
			if r.Name == "" {
				return 0, false, refusal("unavailable")
			}
			if prgates.IsBugbotRun(r.Name, r.App.Slug) {
				continue
			}
			k := key{r.App.ID, r.Name}
			if prev, ok := latest[k]; !ok || r.ID > prev.ID {
				latest[k] = r
			}
		}
		read += len(list.Runs)
		return len(list.Runs), read < list.Total, nil
	})
	switch err {
	case nil:
		for _, r := range latest {
			if checkConclusion(r.Status, r.Conclusion) == failed {
				lines = append(lines, checkLine(r.Name, r.Conclusion, r.URL))
			}
		}
	case errCheckRunsPermission:
		if lines, err = a.failingWorkflows(ctx, m); err != nil {
			return "", err
		}
	default:
		return "", err
	}
	err = githubPages(ctx, ghStatusRead, func(q url.Values) (answer, error) {
		return a.get(ctx, ghStatusRead, m.repoPath()+"/commits/"+head+"/status", q)
	}, func(ans answer) (int, bool, error) {
		var combined struct {
			Total    int `json:"total_count"`
			Statuses []struct {
				Context string `json:"context"`
				State   string `json:"state"`
				URL     string `json:"target_url"`
			} `json:"statuses"`
		}
		if ans.decode(&combined) != nil || combined.Statuses == nil {
			return 0, false, refusal("unavailable")
		}
		for _, s := range combined.Statuses {
			if s.State == "failure" || s.State == "error" {
				lines = append(lines, checkLine(s.Context, s.State, s.URL))
			}
		}
		return len(combined.Statuses), false, nil
	})
	if err != nil {
		return "", err
	}
	slices.Sort(lines)
	if len(lines) > loopChecksMax {
		lines = append(lines[:loopChecksMax], "[more failing checks not listed]")
	}
	return strings.Join(lines, "\n"), nil
}

// failingWorkflows lists the latest run of each Actions workflow on the head that failed.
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
func (g *reviewLoopGitHub) changedFiles(ctx context.Context, params approval.Object, base, head string) ([]string, bool, error) {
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
	m := g.pinned(params, head)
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

// bugbotConcluded reports a Bugbot result on the head: a passing check or review, or a completed
// run that did not succeed.
func (s loopGateSnapshot) bugbotConcluded() bool {
	g := s.r.Gates.BugbotCheck
	return g.State == prgates.Pass || g.Reason == "bugbot_check_not_successful"
}

// readGates checks every identity and the head, then reads the gates at the pinned head. A
// snapshot that saw the base move mid-read (a changed base between its first and final reads, or
// between thread pages) is read again at once, a few times, after the identity check confirms the
// base ref itself is unchanged; a changed base ref stops the loop there. A moved head stops it.
func (r *loopRun) readGates(ctx context.Context, head string) (loopGateSnapshot, loopStop, error) {
	for attempt := 0; ; attempt++ {
		if stop, err := r.checkHead(ctx, head); stop.stopped() || err != nil {
			return loopGateSnapshot{}, stop, err
		}
		res, mode, err := r.h.github.gateRead(ctx, r.f.Params, head)
		if ctx.Err() != nil {
			return loopGateSnapshot{}, loopStop{}, ctx.Err()
		}
		switch res.Gates.Head.Reason {
		case "head_moved":
			return loopGateSnapshot{}, loopStop{reason: "head_moved_externally"}, nil
		case "pull_request_changed":
			return loopGateSnapshot{}, loopStop{reason: "identity_changed"}, nil
		}
		baseMoved := res.Gates.MergeState.Reason == "base_changed" || res.Gates.BugbotThreads.Reason == "bugbot_threads_unavailable"
		if baseMoved && attempt < loopGateRereads {
			continue
		}
		complete := err == nil && !res.Unavailable() && res.Reasons().Valid() && !baseMoved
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

// listThreads lists the unresolved Bugbot threads at the pinned head, reading again every 30
// seconds while the listing is unavailable. A moved head, changed base ref or closed pull request
// stops the loop.
func (r *loopRun) listThreads(ctx context.Context, head string) ([]prgates.Thread, loopStop, error) {
	for {
		threads, read := r.h.github.threads(ctx, r.f.Params, head)
		switch read {
		case prgates.ThreadsListed:
			return threads, loopStop{}, nil
		case prgates.ThreadsHeadMoved:
			return nil, loopStop{reason: "head_moved_externally"}, nil
		case prgates.ThreadsBaseChanged, prgates.ThreadsNotOpen:
			// The identity read names the stop: a changed base ref, or a closed or merged PR.
			if stop, err := r.checkHead(ctx, head); stop.stopped() || err != nil {
				return nil, stop, err
			}
		}
		if ctx.Err() != nil {
			return nil, loopStop{}, ctx.Err()
		}
		if err := r.gatePause(ctx, loopReadRetry); err != nil {
			return nil, loopStop{}, err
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
		case snap.r.BugbotNotRun:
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
				next, stop, err, handled := r.threadGate(ctx, head, ciFailed)
				if handled || stop.stopped() || err != nil {
					return next, stop, err
				}
			case ciFailed:
				return r.gateRound(ctx, head, "gate_fix", nil, true)
			case g.MergeState.Reason == "behind" || g.MergeState.Reason == "dirty":
				return r.gateRound(ctx, head, "update", nil, false)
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
// round that lists them. handled is false when no thread could be listed now.
func (r *loopRun) threadGate(ctx context.Context, head string, ciFailed bool) (loopNext, loopStop, error, bool) {
	threads, stop, err := r.listThreads(ctx, head)
	if stop.stopped() || err != nil {
		return loopNext{}, stop, err, true
	}
	if len(threads) == 0 {
		return loopNext{}, loopStop{}, nil, false // resolved since the gate read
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
	next, stop, err := r.gateRound(ctx, head, "gate_fix", threads, ciFailed)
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
		files, complete, err := r.h.github.changedFiles(ctx, r.f.Params, r.state.GateThreadsPin, head)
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
// failing checks and the open Bugbot threads it lists (gate-fix) or none (update), then requires a
// new head that is a strict descendant of it, which gets a fresh review.
func (r *loopRun) gateRound(ctx context.Context, head, kind string, threads []prgates.Thread, withChecks bool) (loopNext, loopStop, error) {
	if r.state.GateRounds >= r.cap("gate_rounds") {
		return loopNext{}, loopStop{reason: "cap_gate_rounds"}, nil
	}
	round := loopRound{phase: "gates", round: r.state.Round, head: head, role: "builder", path: "templates." + kind,
		values: r.values(head, head, r.state.GateRounds+1), verdict: r.state.Verdict}
	if kind == "gate_fix" {
		round.data = map[string]approval.LoopPromptData{}
		if withChecks {
			checks, err := loopRead(r, ctx, func(ctx context.Context) (string, error) { return r.h.github.failingChecks(ctx, r.f.Params, head) })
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
