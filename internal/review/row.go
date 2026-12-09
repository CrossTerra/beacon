package review

import (
	"net/http"
	"strconv"
	"time"
)

// Negotiation happens only after the ordinary origin, form and session checks.
// This writer changes presentation, never what a handler verifies or commits.
type rowResponse struct {
	http.ResponseWriter
	until time.Time
	now   func() time.Time
}

func (w *rowResponse) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func rowWriter(w http.ResponseWriter, r *http.Request, now func() time.Time) http.ResponseWriter {
	if r.Header.Get("Beacon-Fragment") != "row" {
		return w
	}
	switch r.URL.Path {
	case "/freeze", "/decline":
		if len(r.PostForm["id"]) != 1 {
			return w
		}
	case "/playbook/prepare", playbookDeclinePath, playbookWithdrawPath:
		if len(r.PostForm["selected"]) != 1 {
			return w
		}
	case "/approve", "/playbook/confirm", "/questions/prepare", "/questions/answer", personalPrepare, personalConfirm:
	default:
		return w
	}
	return &rowResponse{ResponseWriter: w, now: now}
}

func rowExpiry(w http.ResponseWriter, until time.Time, now func() time.Time) {
	if row, ok := w.(*rowResponse); ok {
		row.until, row.now = until, now
	}
}

func (s *Site) reviewSessionTime() time.Time {
	s.sessions.mu.Lock()
	defer s.sessions.mu.Unlock()
	return s.sessions.clock.at(s.now())
}

// Keep the page defaults for any other template, including window and batch
// confirmations. The frozen content is rendered by the same partial either way.
func rowTemplate(w http.ResponseWriter, name string, status int, model any) (string, any) {
	row, ok := w.(*rowResponse)
	if !ok {
		return name, model
	}
	switch name {
	case "ceremony", "question-confirm", "personal-confirm", "playbook-confirm", "playbook-decline-confirm", "playbook-withdraw-confirm":
		if !row.until.IsZero() {
			row.Header().Set("Beacon-Review-Milliseconds", strconv.FormatInt(max(0, row.until.Sub(row.now()).Milliseconds()), 10))
		}
		return name + "-row", model
	case "question-result", "playbook-result":
		return rowMessageTemplate(status), model
	case "refused":
		return "row-refused", model
	}
	return name, model
}

func rowMessageTemplate(status int) string {
	if status >= 400 {
		return "row-error"
	}
	return "row-result"
}

func rowResult(w http.ResponseWriter, message string) bool {
	if _, ok := w.(*rowResponse); !ok {
		return false
	}
	render(w, "row-result", http.StatusOK, message)
	return true
}

func fullPageWriter(w http.ResponseWriter) http.ResponseWriter {
	if row, ok := w.(*rowResponse); ok {
		return row.Unwrap()
	}
	return w
}

func returnAfterRow(w http.ResponseWriter, r *http.Request, back, message string) bool {
	if rowResult(w, message) {
		return true
	}
	if back != "" {
		http.Redirect(w, r, back, http.StatusSeeOther)
		return true
	}
	return false
}

func draftReturn(r *http.Request, scope string, ids []string) string {
	if len(ids) != 1 {
		return ""
	}
	switch r.PostForm.Get("from") {
	case "needs-you":
		return "/#row-" + ids[0]
	case "playbook":
		return "/playbook/" + scope + "#" + ids[0]
	case "mine":
		return "/playbook/mine#" + ids[0]
	}
	return ""
}

// A version is optional for existing detail and batch clients. When a row
// supplies one, the exact displayed version must match, even without JS.
func displayedVersion(r *http.Request) (int64, bool) {
	values, present := r.PostForm["version"]
	if !present {
		return 0, true
	}
	if len(values) != 1 {
		return 0, false
	}
	v, err := strconv.ParseInt(values[0], 10, 64)
	return v, err == nil && v > 0
}
