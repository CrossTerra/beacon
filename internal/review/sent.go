package review

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/config"
	"github.com/CrossTerra/beacon/internal/outbox"
)

// SentSource is the collector location selected at service startup. It carries
// no credentials and cannot be selected or overridden by the browser.
type SentSource struct {
	Dir, SignalURL string
}

func (s *Site) SetSentSource(source SentSource) { s.sentSource = source }

const sentPageSize = 25

type sentRow struct {
	ID                                      int64
	Title, Source, Seal, Rule, State, Badge string
	TimeLabel, AskLabel, Ask, SignalLink    string
	When                                    feedTimeText
}

type sentPage struct {
	Rows               []sentRow
	Item               *sentRow
	Request            string
	End, Before        int64
	Older, Unavailable bool
}

func (s *Site) sent(w http.ResponseWriter, r *http.Request, now time.Time) {
	id, end, before, ok := sentQuery(r.URL.RawQuery)
	if !ok {
		http.NotFound(w, r)
		return
	}
	model := sentPage{Older: before != 0, Unavailable: s.sentSource.Dir == ""}
	if model.Unavailable {
		if id != 0 || before != 0 {
			http.NotFound(w, r)
			return
		}
		render(w, "sent", http.StatusOK, model)
		return
	}
	// Do not pile up full log scans or hold off sign-out indefinitely.
	if !s.sentScan.TryLock() {
		http.Error(w, "collector history busy; try again", http.StatusServiceUnavailable)
		return
	}
	defer s.sentScan.Unlock()
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	var err error
	if id != 0 {
		var a outbox.Attempt
		a, err = outbox.ReadHistoryAttempt(ctx, s.sentSource.Dir, id)
		if err == nil {
			row := sentItem(a, now, s.sentSource.SignalURL)
			model.Item, model.Request = &row, a.Body
		}
	} else {
		var page outbox.HistoryPage
		page, err = outbox.ReadHistoryPage(ctx, s.sentSource.Dir, end, before, sentPageSize)
		if err == nil {
			model.End, model.Before = page.End, page.Before
			for _, a := range page.Items {
				model.Rows = append(model.Rows, sentItem(a, now, s.sentSource.SignalURL))
			}
		}
	}
	if errors.Is(err, outbox.ErrHistoryPosition) {
		http.NotFound(w, r)
	} else if err != nil {
		// Reader errors can contain private filesystem paths or item IDs.
		http.Error(w, "collector history unavailable", http.StatusServiceUnavailable)
	} else {
		render(w, "sent", http.StatusOK, model)
	}
}

func sentQuery(raw string) (id, end, before int64, ok bool) {
	q, err := url.ParseQuery(raw)
	if err != nil {
		return 0, 0, 0, false
	}
	position := func(name string) int64 {
		v := q[name]
		if len(v) != 1 {
			return 0
		}
		n, _ := strconv.ParseInt(v[0], 10, 64)
		if n <= 0 || strconv.FormatInt(n, 10) != v[0] {
			return 0
		}
		return n
	}
	switch len(q) {
	case 0:
		return 0, 0, 0, true
	case 1:
		id = position("item")
		return id, 0, 0, id != 0
	case 2:
		end, before = position("end"), position("before")
		return 0, end, before, end > before && before > 0
	default:
		return 0, 0, 0, false
	}
}

func sentItem(a outbox.Attempt, now time.Time, signalURL string) sentRow {
	var wire struct {
		Key, Type, Title string
		Open             struct{ Title string }
		Metadata         struct{ Title string }
		Sealed           struct {
			Level, Title string
			Open         struct{ Title string }
		}
		To []string
	}
	row := sentRow{ID: a.ID, Rule: a.Rule, When: displayFeedTime(a.At, now), Ask: "No", AskLabel: "Ask requested"}
	if json.Unmarshal([]byte(a.Body), &wire) == nil {
		source, _, _ := strings.Cut(wire.Type, ".")
		if wire.Type == "thread.titled" {
			source, _, _ = strings.Cut(wire.Key, ":")
		}
		switch source {
		case "github":
			row.Source = "GitHub"
		case "gmail":
			row.Source = "Gmail"
		case "calendar":
			row.Source = "Calendar"
		case "slack":
			row.Source = "Slack"
		case "drive":
			row.Source = "Drive"
		case "jira":
			row.Source = "Jira"
		default:
			row.Source = source
		}
		row.Title = firstSentText(wire.Sealed.Open.Title, wire.Open.Title, wire.Sealed.Title, wire.Title, wire.Metadata.Title, "Untitled request")
		switch wire.Sealed.Level {
		case "owner", "owner+agents":
			row.Seal = "sealed: " + wire.Sealed.Level
		}
		if len(wire.To) != 0 {
			row.Ask = "Yes"
		}
	} else {
		row.Title, row.Ask = "Untitled request", "Unknown"
	}
	row.Source = firstSentText(row.Source, "Unknown source")
	row.Rule = firstSentText(row.Rule, "Not recorded")
	switch a.State {
	case outbox.Sent, outbox.Replayed:
		row.State, row.Badge, row.TimeLabel, row.AskLabel = "Sent", "done", "Delivery recorded", "Opened an ask"
		// Signal resolves the event to its current thread. No remote lookup,
		// and no link built from content in the request or refusal.
		if base, err := config.SignalURL(signalURL); err == nil && base.Scheme == "https" && approval.ValidID(a.EventID, "evt") {
			row.SignalLink = base.JoinPath("e", a.EventID).String()
		}
	case outbox.Rejected:
		row.State, row.Badge, row.TimeLabel = "Refused", "problem", "Refusal recorded"
	case outbox.Pending:
		row.State, row.Badge, row.TimeLabel = "Pending", "progress", "Queued"
	}
	return row
}

func firstSentText(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}
