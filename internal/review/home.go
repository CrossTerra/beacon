package review

import (
	"net/http"
	"slices"
	"strconv"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
)

type pendingRow struct {
	ID, Title, Agent string
	At               time.Time
	Select           bool
	Content          feedContent
	Window           pendingWindowControls
}

type unknownRow struct {
	ID   string
	Type approval.Action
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
		Unknown               []unknownRow
		ActiveRuns            []feedRow
		HasRunHistory         bool
		CSRF                  string
		Live, Settings, Batch bool
		Feed                  []feedRow
		OlderPage             bool
		NextBefore            string
		ApproveAll            *windowBar
	}{CSRF: sess.csrf, Live: s.actions.Approve != nil, Settings: s.hasSettings(), OlderPage: before.seq != 0}
	var githubOrigin string
	for _, target := range s.actions.Targets {
		if target.Service == "github" {
			githubOrigin = target.Origin
			break
		}
	}
	// Keep every pending request in journal proposal order, matching /freeze's batch order.
	for _, item := range snapshot.Items {
		if item.Run != nil {
			model.HasRunHistory = true
			if item.Run.Running() {
				row := makeFeedRow(item, at, githubOrigin)
				row.Previous = nil
				model.ActiveRuns = append(model.ActiveRuns, row)
			}
		}
		if item.Changed.State == "outcome_unknown" && item.Type != approval.Run && s.actions.ReadBack != nil {
			model.Unknown = append(model.Unknown, unknownRow{item.ID, item.Type})
		}
		if item.Changed.State != "pending" {
			continue
		}
		controls := s.windowControls(item.ID, at)
		selectable := !controls.Covered && (item.Type == approval.Merge || item.Type == approval.Post) && s.supports(item.Type)
		model.Batch = model.Batch || selectable
		model.Rows = append(model.Rows, pendingRow{item.ID, incomingTitle(item), item.Agent, item.Changed.At, selectable, itemContent(item, githubOrigin), controls})
	}
	slices.SortFunc(model.ActiveRuns, func(a, b feedRow) int { return newestChange(a.At, b.At, a.seq, b.seq) })
	if s.canOpenWindow() {
		if j, ok := s.journal.(interface {
			WindowFeed(int64) []approval.WindowEvent
		}); ok {
			for _, e := range j.WindowFeed(snapshot.LastSeq) {
				snapshot.Items = append(snapshot.Items, approval.IncomingItem{Seq: e.Seq, Changed: approval.IncomingStep{At: e.At}, WindowEvent: &e})
			}
		}
	}
	model.ApproveAll = s.windowBar(at, sess.csrf, len(model.Rows))
	if raw := r.URL.Query().Get("window"); raw != "" && model.ApproveAll != nil {
		seq, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || seq <= 0 {
			http.NotFound(w, r)
			return
		}
		snapshot.Items = slices.DeleteFunc(snapshot.Items, func(item approval.IncomingItem) bool { return item.WindowSequence != seq })
		model.ApproveAll.Filter = seq
	}
	model.Feed, model.NextBefore = incomingPage(snapshot, at, before, githubOrigin)
	render(w, "home", http.StatusOK, model)
}
