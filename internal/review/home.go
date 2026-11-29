package review

import (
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
		ActiveRuns, PastRuns  []approval.RunSummary
		OlderPage             bool
		NextBefore            string
	}{CSRF: sess.csrf, Live: s.actions.Approve != nil, Settings: s.hasSettings(), ActiveRuns: active, OlderPage: before != ""}
	if len(past) > runHistoryPageSize {
		past = past[:runHistoryPageSize]
		model.NextBefore = past[len(past)-1].ID
	}
	model.PastRuns = past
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
