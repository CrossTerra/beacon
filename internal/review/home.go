package review

import (
	"net/http"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
)

type pendingRow struct {
	ID, Title, Agent string
	At               time.Time
	Select           bool
}

func (s *Site) home(w http.ResponseWriter, r *http.Request, sess session, at time.Time) {
	before, ok := parseFeedCursor(r.URL.RawQuery)
	if !ok {
		http.NotFound(w, r)
		return
	}
	snapshot, err := s.journal.Incoming(at)
	if err != nil {
		http.Error(w, "journal unavailable", http.StatusServiceUnavailable)
		return
	}
	if before.watermark > snapshot.LastSeq {
		http.NotFound(w, r)
		return
	}
	model := struct {
		Rows                  []pendingRow
		CSRF                  string
		Live, Settings, Batch bool
		Feed                  []feedRow
		OlderPage             bool
		NextBefore            string
	}{CSRF: sess.csrf, Live: s.actions.Approve != nil, Settings: s.hasSettings(), OlderPage: before.seq != 0}
	// Keep every pending request in journal proposal order, matching /freeze's batch order.
	for _, item := range snapshot.Items {
		if item.Changed.State != "pending" {
			continue
		}
		selectable := (item.Type == approval.Merge || item.Type == approval.Post) && s.supports(item.Type)
		model.Batch = model.Batch || selectable
		model.Rows = append(model.Rows, pendingRow{item.ID, incomingTitle(item), item.Agent, item.Changed.At, selectable})
	}
	model.Feed, model.NextBefore = incomingPage(snapshot, at, before)
	render(w, "home", http.StatusOK, model)
}
