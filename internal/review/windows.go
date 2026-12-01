package review

import (
	"fmt"
	"html/template"
	"net/http"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
)

// Leave off until a subsequent change implements dispatch under a window.
const showApprovalWindows = false

type windowOption struct {
	grant           approval.WindowGrant
	JSON            template.JS
	Grant, Excluded string
}

func windowOffer(g approval.WindowGrant, pending []approval.Proposal, opening string) *windowOption {
	n := 0
	for _, p := range pending {
		if p.Type == g.Action && p.ID != opening {
			n++
		}
	}
	one := "merge"
	if g.Action == approval.Run {
		one = "agent run"
	}
	plural := one
	if n != 1 {
		plural += "s"
	}
	return &windowOption{grant: g,
		Grant:    fmt.Sprintf("Approve this request and approve every %s requested from this Mac until %s.", one, g.Expiry().Local().Format("15:04 MST")),
		Excluded: fmt.Sprintf("%d other pending %s not included.", n, plural)}
}

func (s *Site) canOpenWindow() bool { return s.mac && s.actions.ApproveWindow != nil }

type windowJournal interface {
	Windows(time.Time) ([]approval.OpenWindow, error)
	EndWindow(string, time.Time) error
}

func (s *Site) openWindows(at time.Time) []approval.OpenWindow {
	if j, ok := s.journal.(windowJournal); ok {
		windows, _ := j.Windows(at)
		return windows
	}
	return nil
}

func (s *Site) endWindow(w http.ResponseWriter, r *http.Request) {
	j, ok := s.journal.(windowJournal)
	id := r.PostForm["id"]
	if !ok || len(id) != 1 || !approval.ValidID(id[0], "apr") {
		http.NotFound(w, r)
		return
	}
	if err := j.EndWindow(id[0], s.now()); err != nil {
		refused(w, "End approval window", err)
		return
	}
	http.Redirect(w, r, "/", http.StatusSeeOther)
}
