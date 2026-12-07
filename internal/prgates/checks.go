package prgates

import (
	"context"
	"net/http"
)

type checkRun struct {
	ID         int64  `json:"id"`
	Name       string `json:"name"`
	Head       string `json:"head_sha"`
	Status     string `json:"status"`
	Conclusion string `json:"conclusion"`
	App        struct {
		Slug string `json:"slug"`
	} `json:"app"`
}

const bugbotCheckName = "Cursor Bugbot"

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

func (r checkRun) bugbot() bool {
	return r.Name == bugbotCheckName && (r.App.Slug == "cursor" || r.App.Slug == "cursor-bugbot")
}

func readRuns(ctx context.Context, read Read, path, head string) (map[string]checkRun, checkRun, bool) {
	latest := map[string]checkRun{}
	seen := map[int64]bool{}
	var bugbot checkRun
	count := pageCount{total: -1}
	ok := restPages(ctx, read, path, true, func(b []byte) (bool, bool) {
		var p struct {
			Total *int       `json:"total_count"`
			Runs  []checkRun `json:"check_runs"`
		}
		if !decode(http.StatusOK, b, &p) || p.Runs == nil || !count.add(p.Total, len(p.Runs)) {
			return false, false
		}
		for _, r := range p.Runs {
			if r.ID <= 0 || seen[r.ID] || r.Head != head || r.Name == "" || r.state() == "" ||
				r.Name == bugbotCheckName && r.App.Slug == "" {
				return false, false
			}
			seen[r.ID] = true
			if r.ID > latest[r.Name].ID {
				latest[r.Name] = r
			}
			// A check with the same name from a different app cannot satisfy Bugbot.
			if r.bugbot() && r.ID > bugbot.ID {
				bugbot = r
			}
		}
		return count.read < count.total, true
	})
	return latest, bugbot, ok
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

func readStatuses(ctx context.Context, read Read, path, head string) (map[string]State, bool) {
	// The combined endpoint returns only the latest status for each context and echoes the SHA.
	latest := map[string]State{}
	count := pageCount{total: -1}
	ok := restPages(ctx, read, path, false, func(b []byte) (bool, bool) {
		var p struct {
			Total    *int   `json:"total_count"`
			Head     string `json:"sha"`
			Statuses []struct {
				Name  string `json:"context"`
				State string `json:"state"`
			} `json:"statuses"`
		}
		if !decode(http.StatusOK, b, &p) || p.Head != head || p.Statuses == nil || !count.add(p.Total, len(p.Statuses)) {
			return false, false
		}
		for _, s := range p.Statuses {
			if s.Name == "" || latest[s.Name] != "" {
				return false, false
			}
			switch s.State {
			case "success":
				latest[s.Name] = Pass
			case "pending":
				latest[s.Name] = Pending
			case "error", "failure":
				latest[s.Name] = Fail
			default:
				return false, false
			}
		}
		return count.read < count.total, true
	})
	return latest, ok
}

func checksGate(ctx context.Context, read Read, path, head string) (ci, bugbot Gate) {
	runs, bot, ok := readRuns(ctx, read, path+"/check-runs", head)
	if !ok {
		g := Gate{Fail, "check_runs_unavailable"}
		return g, g
	}
	switch {
	case bot.ID == 0:
		bugbot = Gate{Pending, "bugbot_check_missing"}
	case bot.state() == Pending:
		bugbot = Gate{Pending, "bugbot_check_pending"}
	case bot.Conclusion != "success":
		bugbot = Gate{Fail, "bugbot_check_not_successful"}
	default:
		bugbot = Gate{Pass, "bugbot_check_successful"}
	}
	statuses, ok := readStatuses(ctx, read, path+"/status", head)
	if !ok {
		return Gate{Fail, "commit_statuses_unavailable"}, bugbot
	}
	if len(runs)+len(statuses) == 0 {
		return Gate{Pending, "no_checks"}, bugbot
	}
	var pending bool
	for _, run := range runs {
		state := run.state()
		if state == Fail {
			return Gate{Fail, "check_run_failed"}, bugbot
		}
		pending = pending || state == Pending
	}
	for _, state := range statuses {
		if state == Fail {
			return Gate{Fail, "commit_status_failed"}, bugbot
		}
		pending = pending || state == Pending
	}
	if pending {
		return Gate{Pending, "checks_pending"}, bugbot
	}
	return Gate{Pass, "checks_passed_or_skipped"}, bugbot
}
