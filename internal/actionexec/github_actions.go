package actionexec

import (
	"context"
	"fmt"
	"maps"
	"net/url"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/CrossTerra/beacon/internal/approval"
)

type actionsRun struct {
	ID         int64  `json:"id"`
	Attempt    int64  `json:"run_attempt"`
	Head       string `json:"head_sha"`
	Status     string `json:"status"`
	Conclusion string `json:"conclusion"`
}

type actionsJob struct {
	ID         int64  `json:"id"`
	RunID      int64  `json:"run_id"`
	Attempt    *int64 `json:"run_attempt"`
	Name       string `json:"name"`
	Status     string `json:"status"`
	Conclusion string `json:"conclusion"`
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

func (a githubAPI) actionsRuns(ctx context.Context, m pinnedMerge) ([]actionsRun, error) {
	var runs []actionsRun
	seen := make(map[int64]bool)
	err := actionsPages(ctx, ghRunsRead, func(q url.Values) (answer, error) {
		q.Set("head_sha", m.head)
		return a.get(ctx, m.repoPath()+"/actions/runs", q)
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
			if run.ID <= 0 || seen[run.ID] || run.Head != m.head || run.Attempt <= 0 || run.Status == "" {
				return 0, nil, refusal("unavailable")
			}
			if run.Status != "completed" {
				return 0, nil, approval.Refusal{Code: "checks_not_green", Detail: "An Actions run has not completed."}
			}
			if checkConclusion(run.Status, run.Conclusion) != passed {
				return 0, nil, approval.Refusal{Code: "checks_not_green", Detail: "An Actions run has not passed."}
			}
			seen[run.ID] = true
		}
		runs = append(runs, page.Runs...)
		return len(page.Runs), page.Total, nil
	})
	return runs, err
}

func (a githubAPI) actionsJobs(ctx context.Context, m pinnedMerge, run actionsRun, passing map[string]bool) (int, error) {
	path := fmt.Sprintf("%s/actions/runs/%d/attempts/%d/jobs", m.repoPath(), run.ID, run.Attempt)
	seen := make(map[int64]bool)
	err := actionsPages(ctx, ghJobsRead, func(q url.Values) (answer, error) {
		return a.get(ctx, path, q)
	}, func(ans answer) (int, *int, error) {
		var page struct {
			Total *int         `json:"total_count"`
			Jobs  []actionsJob `json:"jobs"`
		}
		if ans.decode(&page) != nil || page.Jobs == nil {
			return 0, nil, refusal("unavailable")
		}
		for _, job := range page.Jobs {
			if job.ID <= 0 || seen[job.ID] || job.RunID != run.ID || (job.Attempt != nil && *job.Attempt != run.Attempt) || job.Name == "" || job.Status == "" {
				return 0, nil, refusal("unavailable")
			}
			if checkConclusion(job.Status, job.Conclusion) != passed {
				return 0, nil, approval.Refusal{Code: "checks_not_green", Detail: "An Actions job has not passed."}
			}
			seen[job.ID] = true
			passing[job.Name] = true
		}
		return len(page.Jobs), page.Total, nil
	})
	if err == nil && len(seen) == 0 {
		return 0, ghJobsRead.unavailable("no jobs were reported for a completed run")
	}
	return len(seen), err
}

type fallbackChecks struct {
	jobs, statuses int
	githubOnly     []string
	rulesUnread    bool
}

func (c fallbackChecks) summary(state, head string) string {
	jobs := "no runs for this head"
	if c.jobs == 1 {
		jobs = "1 job passed"
	} else if c.jobs > 1 {
		jobs = fmt.Sprintf("%d jobs passed", c.jobs)
	}
	statuses := "none reported"
	if c.statuses > 0 {
		statuses = fmt.Sprintf("%d passed", c.statuses)
	}
	text := fmt.Sprintf("Check runs are not readable with this token. Used instead: GitHub merge state %s for head %s · Actions: %s · Commit statuses: %s. Not verified by Beacon: check runs from other apps",
		state, head[:7], jobs, statuses)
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
	jobs := make(map[string]bool)
	for _, run := range runs {
		n, err := a.actionsJobs(ctx, m, run, jobs)
		if err != nil {
			return evidence, err
		}
		evidence.jobs += n
	}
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
		source := required.names[name]
		_, hasStatus := statuses[name]
		if (source != requiredGitHubOnly && jobs[name]) || (source == requiredByName && hasStatus) {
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
