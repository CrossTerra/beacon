package review

import (
	"fmt"
	"net/http"
	"time"

	"github.com/CrossTerra/beacon/internal/opencodeserver"
)

// WorkLoopView is the Work loop page's snapshot (DEC-112). Entry text is agent output: templates escape it
// and label it untrusted.
type WorkLoopView struct {
	Checkout, Model, Agent string
	Wake                   time.Duration
	State                  string // "", starting, working, idle, failed, interrupted, stopped
	Proposal, Session      string
	Started                time.Time
	Cost                   float64
	Problem                string
	Entries                []opencodeserver.Entry
}

type workLoopPage struct {
	WorkLoopView
	CSRF     string
	Running  bool
	Rows     []workLoopRow
	Refresh  bool
	CostText string
	WakeText string
}

type workLoopRow struct {
	When, Kind, Tool, Status, Text string
}

const workLoopRows = 60

func (s *Site) showWorkLoop(w http.ResponseWriter, r *http.Request) {
	if _, err := s.lookupSessionWithReadLease(r); err != nil {
		s.readSessionError(w, r, err)
		return
	}
	s.sessionRequests.RLock()
	defer s.sessionRequests.RUnlock()
	sess, err := s.lookupSession(r)
	if err != nil {
		s.readSessionError(w, r, err)
		return
	}
	if s.actions.WorkLoop == nil {
		http.NotFound(w, r)
		return
	}
	v := s.actions.WorkLoop()
	page := workLoopPage{WorkLoopView: v, CSRF: sess.csrf, CostText: formatCost(v.Cost), WakeText: "off"}
	if v.Wake > 0 {
		page.WakeText = fmt.Sprintf("every %d minutes when idle", int(v.Wake/time.Minute))
	}
	page.Running = v.State != "" && v.State != "stopped"
	page.Refresh = page.Running && r.Method == http.MethodGet
	entries := v.Entries
	if len(entries) > workLoopRows {
		entries = entries[len(entries)-workLoopRows:]
	}
	for i := len(entries) - 1; i >= 0; i-- { // newest first
		e := entries[i]
		row := workLoopRow{When: e.At.Local().Format("15:04:05"), Kind: string(e.Kind), Tool: e.Tool, Status: e.Status, Text: visibleText(e.Text)}
		if e.Kind == opencodeserver.Delivered {
			row.Text = "Message delivered: " + e.Message
		}
		page.Rows = append(page.Rows, row)
	}
	render(w, "work-loop", http.StatusOK, page)
}

func (s *Site) startWorkLoop(w http.ResponseWriter, r *http.Request) {
	if s.actions.StartWorkLoop == nil {
		http.NotFound(w, r)
		return
	}
	id, err := s.actions.StartWorkLoop()
	if err != nil {
		refused(w, "Start the work loop", err)
		return
	}
	http.Redirect(w, r, "/p/"+id, http.StatusSeeOther)
}

// stopWorkLoop needs only a session: stopping removes authority, like Stop run.
func (s *Site) stopWorkLoop(w http.ResponseWriter, r *http.Request) {
	if s.actions.StopWorkLoop == nil {
		http.NotFound(w, r)
		return
	}
	if err := s.actions.StopWorkLoop(); err != nil {
		refused(w, "Stop the work loop", err)
		return
	}
	http.Redirect(w, r, "/work-loop", http.StatusSeeOther)
}

func formatCost(c float64) string { return fmt.Sprintf("$%.2f", c) }
