package prgates

import (
	"context"
	"errors"
	"iter"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/CrossTerra/beacon/internal/approval"
)

type checkRun struct {
	ID         int64  `json:"id"`
	Name       string `json:"name"`
	Head       string `json:"head_sha"`
	Status     string `json:"status"`
	Conclusion string `json:"conclusion"`
	URL        string `json:"html_url"`
	App        struct {
		ID   int64  `json:"id"`
		Slug string `json:"slug"`
	} `json:"app"`
}

const BugbotCheckName = "Cursor Bugbot"

// ErrCheckRunsUnreadable is an opt-in signal from the caller, not a conclusion
// prgates draws from an HTTP status or credential type.
var ErrCheckRunsUnreadable = errors.New("check runs unreadable")

func (r checkRun) state() State {
	switch r.Status {
	case "queued", "in_progress", "pending", "requested", "waiting":
		if r.Conclusion == "" {
			return Pending
		}
	case "completed":
		switch r.Conclusion {
		case "success", "skipped":
			return Pass
		case "action_required", "cancelled", "failure", "neutral", "stale", "startup_failure", "timed_out":
			return Fail
		}
	}
	return "" // missing or unrecognized evidence
}

func (r checkRun) bugbot() bool { return IsBugbotRun(r.Name, r.App.Slug) }

// IsBugbotRun identifies the Cursor Bugbot check from either of its apps.
func IsBugbotRun(name, appSlug string) bool {
	return name == BugbotCheckName && (appSlug == "cursor" || appSlug == "cursor-bugbot")
}

// BugbotCheckRuns reads every check run on the pinned head and judges only
// Bugbot: the latest run per app, with any pending or non-success result
// winning. Read must signal ErrCheckRunsUnreadable for a definite permission
// refusal on the first page; any other incomplete read is unavailable.
func BugbotCheckRuns(ctx context.Context, read Read, repo, head string) Gate {
	if !approval.MergeRepository(repo) || !sha.MatchString(head) {
		return Gate{Fail, "check_runs_unavailable"}
	}
	var refused bool
	runs, ok := readRuns(ctx, func(ctx context.Context, method, path string, q url.Values, body any) (int, http.Header, []byte, error) {
		status, headers, b, err := read(ctx, method, path, q, body)
		refused = q.Get("page") == "1" && ctx.Err() == nil && errors.Is(err, ErrCheckRunsUnreadable)
		return status, headers, b, err
	}, "/repos/"+repo+"/commits/"+head+"/check-runs", head)
	switch {
	case refused:
		return bugbotUnreadable()
	case !ok || ctx.Err() != nil:
		return Gate{Fail, "check_runs_unavailable"}
	}
	return bugbotCheckGate(maps.Values(runs))
}

type runKey struct {
	app  int64
	name string
}

func readRuns(ctx context.Context, read Read, path, head string) (map[runKey]checkRun, bool) {
	latest := map[runKey]checkRun{}
	seen := map[int64]bool{}
	count := pageCount{total: -1}
	ok := restPages(ctx, read, path, true, func(_ int, b []byte) (bool, bool) {
		var p struct {
			Total *int       `json:"total_count"`
			Runs  []checkRun `json:"check_runs"`
		}
		if !decode(http.StatusOK, b, &p) || p.Runs == nil || !count.add(p.Total, len(p.Runs)) {
			return false, false
		}
		for _, r := range p.Runs {
			if r.ID <= 0 || seen[r.ID] || r.Head != head || r.Name == "" || r.App.ID <= 0 || r.state() == "" ||
				r.Name == BugbotCheckName && r.App.Slug == "" {
				return false, false
			}
			seen[r.ID] = true
			key := runKey{r.App.ID, r.Name}
			if r.ID > latest[key].ID {
				latest[key] = r
			}
		}
		return count.read < count.total, true
	})
	return latest, ok
}

type pageCount struct{ total, read int }

func (c *pageCount) add(total *int, n int) bool {
	if total == nil || *total < 0 || *total > pageLimit*pageSize || (c.total >= 0 && c.total != *total) ||
		n > pageSize || c.read+n > *total || n == 0 && c.read < *total {
		return false
	}
	c.total = *total
	c.read += n
	return true
}

// commitStatus is the latest status of one context.
type commitStatus struct {
	state           State
	conclusion, url string
}

func readStatuses(ctx context.Context, read Read, path, head string) (map[string]commitStatus, bool) {
	// The combined endpoint returns only the latest status for each context and echoes the SHA.
	latest := map[string]commitStatus{}
	count := pageCount{total: -1}
	ok := restPages(ctx, read, path, false, func(_ int, b []byte) (bool, bool) {
		var p struct {
			Total    *int   `json:"total_count"`
			Head     string `json:"sha"`
			Statuses []struct {
				Name  string `json:"context"`
				State string `json:"state"`
				URL   string `json:"target_url"`
			} `json:"statuses"`
		}
		if !decode(http.StatusOK, b, &p) || p.Head != head || p.Statuses == nil || !count.add(p.Total, len(p.Statuses)) {
			return false, false
		}
		for _, s := range p.Statuses {
			if _, seen := latest[s.Name]; s.Name == "" || seen {
				return false, false
			}
			status := commitStatus{conclusion: s.State, url: s.URL}
			switch s.State {
			case "success":
				status.state = Pass
			case "pending":
				status.state = Pending
			case "error", "failure":
				status.state = Fail
			default:
				return false, false
			}
			latest[s.Name] = status
		}
		return count.read < count.total, true
	})
	return latest, ok
}

func checksGate(ctx context.Context, read Read, path, head string, fallback CheckFallback, review Gate) (ci, bugbot Gate, runs BugbotRuns, failing []FailingCheck) {
	var alternate bool
	latest, ok := readRuns(ctx, func(ctx context.Context, method, path string, q url.Values, body any) (int, http.Header, []byte, error) {
		status, headers, b, err := read(ctx, method, path, q, body)
		alternate = fallback != nil && q.Get("page") == "1" && ctx.Err() == nil && errors.Is(err, ErrCheckRunsUnreadable)
		return status, headers, b, err
	}, path+"/check-runs", head)
	var checks int
	if alternate {
		ci, bugbot, checks = fallback(ctx, review)
	} else {
		if !ok {
			g := Gate{Fail, "check_runs_unavailable"}
			return g, g, BugbotRuns{}, nil
		}
		bugbot = bugbotCheckGate(maps.Values(latest))
		runs = observeBugbot(maps.Values(latest), bugbot)
	}
	statuses, ok := readStatuses(ctx, read, path+"/status", head)
	if !ok {
		return Gate{Fail, "commit_statuses_unavailable"}, bugbot, runs, nil
	}
	checks += len(statuses)
	pending := ci.State == Pending
	for _, run := range latest {
		if run.bugbot() {
			continue // Bugbot has its own gate and cannot establish CI coverage.
		}
		checks++
		state := run.state()
		if state == Fail {
			failing = append(failing, FailingCheck{run.Name, run.Conclusion, run.URL})
		}
		pending = pending || state == Pending
	}
	for name, s := range statuses {
		if s.state == Fail {
			failing = append(failing, FailingCheck{name, s.conclusion, s.url})
		}
		pending = pending || s.state == Pending
	}
	slices.SortFunc(failing, func(a, b FailingCheck) int {
		return strings.Compare(a.Name+"\x00"+a.Conclusion, b.Name+"\x00"+b.Conclusion)
	})
	if ci.State == Fail {
		return ci, bugbot, runs, failing
	}
	for _, run := range latest {
		if !run.bugbot() && run.state() == Fail {
			return Gate{Fail, "check_run_failed"}, bugbot, runs, failing
		}
	}
	for _, s := range statuses {
		if s.state == Fail {
			return Gate{Fail, "commit_status_failed"}, bugbot, runs, failing
		}
	}
	if pending {
		return Gate{Pending, "checks_pending"}, bugbot, runs, failing
	}
	if checks == 0 {
		return Gate{Pending, "no_checks"}, bugbot, runs, failing
	}
	return Gate{Pass, "checks_passed_or_skipped"}, bugbot, runs, failing
}

// observeBugbot reports what Bugbot's runs showed beside their gate.
func observeBugbot(runs iter.Seq[checkRun], gate Gate) BugbotRuns {
	pending := false
	for run := range runs {
		pending = pending || run.bugbot() && run.state() == Pending
	}
	return BugbotRuns{NotRun: gate.Reason == "bugbot_check_not_successful" && bugbotNotRun(runs), Pending: pending}
}

// bugbotNotRun reports Bugbot runs that completed skipped or neutral, beside any that
// succeeded, with none pending or otherwise unsuccessful: Bugbot did not run on the head.
func bugbotNotRun(runs iter.Seq[checkRun]) bool {
	seen := false
	for run := range runs {
		if !run.bugbot() {
			continue
		}
		switch {
		case run.state() == Pending:
			return false
		case run.Conclusion == "skipped", run.Conclusion == "neutral":
			seen = true
		case run.Conclusion != "success":
			return false
		}
	}
	return seen
}

func bugbotCheckGate(runs iter.Seq[checkRun]) Gate {
	gate := Gate{Pending, "bugbot_check_missing"}
	for run := range runs {
		// A passing run cannot override a failing or pending run from Bugbot.
		if !run.bugbot() {
			continue
		}
		switch {
		case run.state() == Pending:
			gate = Gate{Pending, "bugbot_check_pending"}
		case run.Conclusion != "success":
			return Gate{Fail, "bugbot_check_not_successful"}
		case gate.Reason == "bugbot_check_missing":
			gate = Gate{Pass, "bugbot_check_successful"}
		}
	}
	return gate
}
