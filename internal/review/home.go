package review

import (
	"fmt"
	"net/http"
	"slices"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
)

const runHistoryPageSize = 10

type pendingRow struct {
	approval.Proposal
	Review bool
}

type runRow struct {
	approval.RunSummary
	Duration, Spend string
}

func (s *Site) home(w http.ResponseWriter, r *http.Request, sess session, at time.Time) {
	// Take the run snapshot first: a proposal that starts between reads cannot appear in both lists.
	active, past, err := s.journal.RunSummaries()
	if err != nil {
		http.Error(w, "journal unavailable", http.StatusServiceUnavailable)
		return
	}
	before := r.URL.Query().Get("runs_before")
	if before != "" {
		i := slices.IndexFunc(past, func(row approval.RunSummary) bool { return row.ID == before })
		if i < 0 {
			http.NotFound(w, r)
			return
		}
		past = past[i+1:]
	}
	pending, err := s.journal.Pending(at)
	if err != nil {
		http.Error(w, "journal unavailable", http.StatusServiceUnavailable)
		return
	}
	model := struct {
		Rows                  []pendingRow
		Unknown               []approval.View
		CSRF                  string
		Live, Settings, Batch bool
		ActiveRuns, PastRuns  []runRow
		OlderPage             bool
		NextBefore            string
		ApproveAll            *windowBar
	}{CSRF: sess.csrf, Live: s.actions.Approve != nil, Settings: s.hasSettings(), OlderPage: before != "", ApproveAll: s.windowBar(at, sess.csrf, len(pending))}
	if len(past) > runHistoryPageSize {
		past = past[:runHistoryPageSize]
		model.NextBefore = past[len(past)-1].ID
	}
	model.ActiveRuns = runRows(active, at, true)
	model.PastRuns = runRows(past, at, false)
	for _, p := range pending {
		review := s.supports(p.Type)
		if review && (p.Type == approval.Merge || p.Type == approval.Post) {
			model.Batch = true
		}
		model.Rows = append(model.Rows, pendingRow{p, review})
	}
	if j, ok := s.journal.(interface{ Unknowns() []approval.View }); ok && s.actions.ReadBack != nil {
		for _, v := range j.Unknowns() {
			if v.Type != approval.Run { // unknown launches already appear in run history
				model.Unknown = append(model.Unknown, v)
			}
		}
	}
	render(w, "pending", http.StatusOK, model)
}

func runRows(summaries []approval.RunSummary, at time.Time, running bool) []runRow {
	rows := make([]runRow, 0, len(summaries))
	for _, summary := range summaries {
		end := summary.At
		if running {
			end = at
		}
		row := runRow{RunSummary: summary, Duration: "Unavailable", Spend: "Not reported"}
		if !summary.LaunchedAt.IsZero() && !end.Before(summary.LaunchedAt) {
			row.Duration = "<1s"
			if elapsed := end.Sub(summary.LaunchedAt); elapsed >= time.Second {
				row.Duration = elapsed.Truncate(time.Second).String()
			}
		}
		if running {
			row.Duration += " (running)"
		}
		switch {
		case summary.SpendUSD >= 0.01:
			row.Spend = fmt.Sprintf("$%.2f", summary.SpendUSD)
		case summary.SpendUSD > 0:
			row.Spend = "<$0.01"
		}
		rows = append(rows, row)
	}
	return rows
}

func runStateLabel(state string) string {
	switch state {
	case "executed":
		return "Launch confirmed"
	case string(approval.RunnerWorking):
		return "Running"
	case string(approval.RunnerWaiting):
		return "Waiting for input"
	case string(approval.RunnerStalled):
		return "Stalled"
	case string(approval.RunnerFinished):
		return "Finished"
	case string(approval.RunnerFailed):
		return "Failed"
	case "failed":
		return "Launch failed"
	case "outcome_unknown":
		return "Launch unknown"
	default:
		return "Unknown state"
	}
}
