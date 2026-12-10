package actionexec

import (
	"context"
	"fmt"
	"maps"
	"net/url"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/CrossTerra/beacon/internal/approval"
)

type actionsRun struct {
	ID         int64     `json:"id"`
	WorkflowID int64     `json:"workflow_id"`
	Number     int64     `json:"run_number"`
	Attempt    int64     `json:"run_attempt"`
	Started    time.Time `json:"run_started_at"`
	Head       string    `json:"head_sha"`
	Status     string    `json:"status"`
	Conclusion string    `json:"conclusion"`
}

type actionsNotGreen struct {
	approval.Refusal
	rank checkRank
}

func (e actionsNotGreen) Unwrap() error { return e.Refusal }

func (r actionsRun) newer(other actionsRun) bool {
	if !r.Started.Equal(other.Started) {
		return r.Started.After(other.Started)
	}
	if r.Number != other.Number {
		return r.Number > other.Number
	}
	if r.Attempt != other.Attempt {
		return r.Attempt > other.Attempt
	}
	// Ambiguous ties cannot hide a failure.
	return checkConclusion(r.Status, r.Conclusion) > checkConclusion(other.Status, other.Conclusion)
}

// A successful read must account for the advertised list, not just the entries on the first page.
func actionsPages(ctx context.Context, step githubReadStep, read func(url.Values) (answer, error), use func(answer) (int, *int, error)) error {
	total, readCount := -1, 0
	return githubPages(ctx, step, read, func(ans answer) (int, bool, error) {
		n, count, err := use(ans)
		if err != nil {
			return 0, false, err
		}
		if count == nil || (total >= 0 && *count != total) || n > mergePageSize || readCount+n > *count || (n == 0 && readCount < *count) {
			return 0, false, refusal("unavailable")
		}
		total = *count
		readCount += n
		return n, readCount < total, nil
	})
}

func (a githubAPI) actionsRuns(ctx context.Context, m pinnedMerge) (int, error) {
	latest := make(map[int64]actionsRun)
	seen := make(map[int64]bool)
	running := make(map[int64]bool)
	err := actionsPages(ctx, ghRunsRead, func(q url.Values) (answer, error) {
		q.Set("head_sha", m.head)
		return a.get(ctx, ghRunsRead, m.repoPath()+"/actions/runs", q)
	}, func(ans answer) (int, *int, error) {
		var page struct {
			Total *int         `json:"total_count"`
			Runs  []actionsRun `json:"workflow_runs"`
		}
		if ans.decode(&page) != nil || page.Runs == nil {
			return 0, nil, refusal("unavailable")
		}
		// GitHub caps searches with head_sha at 1,000 results, so even a list of that size may be incomplete.
		if page.Total != nil && *page.Total >= 1000 {
			return 0, nil, ghRunsRead.unavailable("the run list reached GitHub's search limit")
		}
		for _, run := range page.Runs {
			if run.ID <= 0 || seen[run.ID] || run.Head != m.head || run.WorkflowID <= 0 || run.Number <= 0 || run.Attempt <= 0 || run.Status == "" {
				return 0, nil, refusal("unavailable")
			}
			seen[run.ID] = true
			if run.Status != "completed" {
				running[run.WorkflowID] = true
				continue
			}
			if run.Started.IsZero() {
				return 0, nil, refusal("unavailable")
			}
			if prev, ok := latest[run.WorkflowID]; !ok || run.newer(prev) {
				latest[run.WorkflowID] = run
			}
		}
		return len(page.Runs), page.Total, nil
	})
	if err != nil {
		return 0, err
	}
	for id, run := range latest {
		// A running attempt of this workflow could supersede its last result.
		// It cannot hide a completed failure in a different workflow.
		if !running[id] && checkConclusion(run.Status, run.Conclusion) != passed {
			return 0, actionsNotGreen{approval.Refusal{Code: "checks_not_green", Detail: "An Actions run has not passed."}, failed}
		}
	}
	if len(running) > 0 {
		return 0, actionsNotGreen{approval.Refusal{Code: "checks_not_green", Detail: "An Actions run has not completed."}, pending}
	}
	return len(latest), nil
}

type fallbackChecks struct {
	runs, statuses int
	githubOnly     []string
	rulesUnread    bool
}

func (c fallbackChecks) summary(state, head string) string {
	runs := "no runs for this head"
	if c.runs == 1 {
		runs = "1 workflow run passed"
	} else if c.runs > 1 {
		runs = fmt.Sprintf("%d workflow runs passed", c.runs)
	}
	statuses := "none reported"
	if c.statuses > 0 {
		statuses = fmt.Sprintf("%d passed", c.statuses)
	}
	text := fmt.Sprintf("Check runs are not readable with this token. Used instead: GitHub merge state %s for head %s · Actions: %s · Commit statuses: %s. Not verified by Beacon: individual Actions jobs and check runs from other apps",
		state, head[:7], runs, statuses)
	if len(c.githubOnly) != 0 {
		text += "; required checks " + strings.Join(c.githubOnly, ", ") + " (GitHub's verdict only)"
	}
	if c.rulesUnread {
		text += "; required checks could not be read"
	}
	return text + "."
}

func (a githubAPI) fallbackChecks(ctx context.Context, m pinnedMerge, required requiredChecks) (fallbackChecks, error) {
	evidence := fallbackChecks{rulesUnread: required.incomplete}
	runs, err := a.actionsRuns(ctx, m)
	if err != nil {
		return evidence, err
	}
	evidence.runs = runs
	statuses := make(map[string]checkRank)
	if err := a.commitStatuses(ctx, m, statuses); err != nil {
		return evidence, err
	}
	report := reportChecks(statuses)
	if err := report.requirePassing(); err != nil {
		return evidence, err
	}
	evidence.statuses = len(report.passed)
	for _, name := range slices.Sorted(maps.Keys(required.names)) {
		_, hasStatus := statuses[name]
		if hasStatus && !required.names[name] {
			continue
		}
		// Only names from the required set are displayed. Refuse rather than omit or truncate one.
		if strings.TrimSpace(name) != name || utf8.RuneCountInString(name) > 200 ||
			strings.ContainsFunc(name, func(r rune) bool { return !unicode.IsPrint(r) || r == utf8.RuneError }) {
			return evidence, ghRulesRead.unavailable("invalid required check name")
		}
		evidence.githubOnly = append(evidence.githubOnly, name)
	}
	return evidence, nil
}
