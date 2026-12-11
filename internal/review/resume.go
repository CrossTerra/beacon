package review

import (
	"fmt"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
)

// resumeCard lists the runs Beacon proposed to resume after a restart (DEC-89). Its form
// selects exactly these pending proposals, at the versions shown, for one ordinary batch.
// Its row is not an inline decision row: the form opens the full batch review page, as
// Review selected does.
type resumeCard struct {
	CSRF string
	Runs []resumeEntry
}

type resumeEntry struct {
	ID, URL, Runner, PriorModel string
	Checkout, Worktree, Model   string
	Prompt                      string
	Version                     int64
	Ended                       feedTimeText
	Expires                     feedTimeText
}

type resumedRuns interface {
	ResumedRun(string) (approval.ResumedRunInfo, bool)
}

// resumeOrder ranks the pending resume proposals the card lists, in journal order: at most
// ten, the most one assertion can approve, and at most one per recorded checkout identity,
// the oldest, since only one run can hold a directory. The rest stay ordinary rows.
func (s *Site) resumeOrder(at time.Time) map[string]int {
	prior, ok := s.journal.(resumedRuns)
	if !ok || !s.supports(approval.Run) {
		return nil
	}
	pending, err := s.journal.Pending(at)
	if err != nil {
		return nil
	}
	order := map[string]int{}
	checkouts := map[string]bool{}
	for _, p := range pending {
		if !p.BeaconResume || p.Status != "pending" || len(order) == 10 {
			continue
		}
		runner, _ := p.Params["continue"].(string)
		info, ok := prior.ResumedRun(runner)
		if !ok || info.CheckoutID == "" || checkouts[info.CheckoutID] {
			continue
		}
		checkouts[info.CheckoutID] = true
		order[p.ID] = len(order)
	}
	return order
}

func (s *Site) resumeRow(runs []approval.View, csrf string, at time.Time) pendingRow {
	prior, _ := s.journal.(resumedRuns)
	card := resumeCard{CSRF: csrf}
	row := pendingRow{ID: "resume-runs", Resume: &card, rowSummary: rowSummary{
		Title: fmt.Sprintf("Resume interrupted runs · %d", len(runs)),
		Meta:  "Beacon restarted and stopped these runs · one passkey approval resumes them",
		State: "Waiting", Badge: "waiting", Age: true,
	}}
	for _, v := range runs {
		param := func(key string) string { text, _ := v.Params[key].(string); return text }
		entry := resumeEntry{ID: v.ID, URL: "/p/" + v.ID, Runner: param("continue"), Checkout: param("checkout"),
			Worktree: param("worktree"), Model: param("model"), Prompt: param("prompt"), Version: v.Version,
			Expires: displayFeedTime(v.ExpiresAt, at)}
		if prior != nil {
			if info, ok := prior.ResumedRun(entry.Runner); ok {
				entry.PriorModel, entry.Ended = info.Model, displayFeedTime(info.Ended, at)
			}
		}
		card.Runs = append(card.Runs, entry)
		if row.opened.IsZero() || v.ProposedAt.Before(row.opened) {
			row.opened, row.When = v.ProposedAt, displayFeedTime(v.ProposedAt, at)
		}
		if row.expires.IsZero() || v.ExpiresAt.Before(row.expires) {
			row.expires = v.ExpiresAt
		}
	}
	return row
}
