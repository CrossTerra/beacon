package attention

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/keychain"
)

// Read by subject, not just by number: an old pin can still exist after its subject was moved away.
func (c *Client) readThreads(ctx context.Context, key keychain.Secret) (map[int64]time.Time, error) {
	activity := make(map[int64]time.Time, len(c.binding.Threads))
	for _, pin := range c.binding.Threads {
		row, err := c.request(ctx, key, http.MethodGet, "/api/threads", url.Values{"subject": {pin.Subject}, "text": {"false"}}, nil)
		if err != nil {
			return nil, err
		}
		at, err := matchThread(row, pin)
		if err != nil {
			return nil, err
		}
		if !row.null("merged_into") {
			return nil, ErrBinding
		}
		if !row.null("archived_at") {
			return nil, ErrStale // Search normally hides archived threads; don't accept an empty result for one.
		}
		activity[pin.Number] = at
	}
	return activity, nil
}

func matchThread(row object, pin WorkThread) (time.Time, error) {
	if field[string](row, "id") != pin.ID || field[int64](row, "number") != pin.Number ||
		field[string](row, "subject") != "signal:thread:"+strconv.FormatInt(pin.Number, 10) {
		return time.Time{}, ErrBinding
	}
	subjects, count := field[[]string](row, "subjects"), field[*int](row, "subject_count")
	if subjects == nil || len(subjects) > pageLimit || count == nil || *count < len(subjects) {
		return time.Time{}, ErrMalformed
	}
	if *count > len(subjects) {
		return time.Time{}, ErrIncomplete
	}
	seen := make(map[string]bool, len(subjects))
	for _, subject := range subjects {
		if !validSubject(subject) || seen[subject] {
			return time.Time{}, ErrMalformed
		}
		seen[subject] = true
	}
	if !slices.Contains(subjects, pin.Subject) {
		return time.Time{}, ErrBinding
	}
	at := instant(row, "last_activity_at")
	if at.IsZero() {
		return time.Time{}, ErrMalformed
	}
	return at, nil
}

func (c *Client) matchRow(row object, activity map[int64]time.Time) (int64, error) {
	n := field[int64](row, "number")
	i := slices.IndexFunc(c.binding.Threads, func(p WorkThread) bool { return p.Number == n })
	if i < 0 {
		return 0, ErrBinding
	}
	at, err := matchThread(row, c.binding.Threads[i])
	if err != nil {
		return 0, err
	}
	if !at.Equal(activity[n]) {
		return 0, ErrStale
	}
	return n, nil
}

type locatedEvidence struct {
	Number int64
	Evidence
}

func addEvidence(evidence map[string]locatedEvidence, n int64, kind, id string, at time.Time) error {
	if !approval.ValidID(id, "evt") || at.IsZero() {
		return ErrMalformed
	}
	e := locatedEvidence{n, Evidence{Kind: kind, EventID: id, At: at}}
	if prior, has := evidence[id]; has && prior != e {
		return ErrStale
	}
	evidence[id] = e
	return nil
}

// A queued thread's set of open ask IDs corroborates search results where the reads overlap.
type queuedAsks map[int64]map[string]bool

func (c *Client) readQueue(ctx context.Context, key keychain.Secret, activity map[int64]time.Time, started time.Time, evidence map[string]locatedEvidence) (queuedAsks, error) {
	q := url.Values{
		"person": {c.binding.HumanID}, "status": {"open"}, "ball": {"me"},
		"text": {"false"}, "limit": {strconv.Itoa(pageLimit)},
	}
	for _, pin := range c.binding.Threads {
		q.Add("subject", pin.Subject)
	}
	reply, err := c.request(ctx, key, http.MethodGet, "/api/queue", q, nil)
	if err != nil {
		return nil, err
	}
	if !actorMatches(field[object](reply, "person"), c.binding.HumanID, "human") {
		return nil, ErrBinding
	}
	rows, total, err := firstPage(reply)
	if err != nil {
		return nil, err
	}
	// Signal can fold children under their parents. A folded preview cannot supply full triage
	// evidence, so a short count is incomplete even without a next_cursor.
	if total != len(rows) {
		return nil, ErrIncomplete
	}
	queued := make(queuedAsks)
	for _, row := range rows {
		thread := field[object](row, "thread")
		n, err := c.matchRow(thread, activity)
		if err != nil {
			return nil, err
		}
		if !thread.null("archived_at") {
			return nil, ErrStale
		}
		if _, exists := queued[n]; exists {
			return nil, ErrMalformed // This endpoint has one triage per thread, unlike event search.
		}
		if err := queueEvidence(row, n, started, activity[n], evidence); err != nil {
			return nil, err
		}
		asks, err := queueAsks(row, c.binding.HumanID, field[string](thread, "id"))
		if err != nil {
			return nil, err
		}
		queued[n] = asks
	}
	return queued, nil
}

func queueEvidence(row object, n int64, started, activity time.Time, evidence map[string]locatedEvidence) error {
	children, count := field[[]object](row, "children"), field[*int](row, "children_count")
	if children == nil || count == nil || *count < len(children) {
		return ErrMalformed
	}
	if *count > 0 {
		return ErrIncomplete
	}
	t := field[object](row, "triage")
	if field[string](t, "ball") != "me" {
		return ErrStale
	}
	switch field[string](t, "status") {
	case "awaiting_user", "surfaced", "in_progress":
	case "snoozed":
		if until := instant(t, "snooze_until"); until.IsZero() || until.After(started) {
			return ErrStale
		}
	default:
		return ErrStale
	}
	setAt := instant(t, "set_at")
	if setAt.IsZero() {
		return ErrMalformed
	}
	if setAt.Before(activity) {
		return ErrStale
	}
	if _, known := t["checked_at"]; known && !t.null("checked_at") {
		checkedAt := instant(t, "checked_at")
		if checkedAt.IsZero() {
			return ErrMalformed
		}
		if checkedAt.Before(activity) {
			return ErrStale
		}
	}
	return addEvidence(evidence, n, QueueEvidence, field[string](t, "event_id"), setAt)
}

func queueAsks(row object, human, thread string) (map[string]bool, error) {
	asks := field[[]object](row, "asks")
	if asks == nil {
		return nil, ErrMalformed
	}
	ids := make(map[string]bool, len(asks))
	for _, ask := range asks {
		if !actorMatches(field[object](ask, "to"), human, "human") || field[string](ask, "thread_id") != thread {
			return nil, ErrBinding
		}
		if !ask.null("closed_at") || !ask.null("closed_by") {
			return nil, ErrStale
		}
		id := field[string](ask, "event_id")
		if !approval.ValidID(id, "evt") {
			return nil, ErrMalformed
		}
		ids[id] = true
	}
	return ids, nil
}

func (c *Client) searchAsks(ctx context.Context, key keychain.Secret, activity map[int64]time.Time, queued queuedAsks, evidence map[string]locatedEvidence) error {
	numbers := make([]string, 0, len(c.binding.Threads))
	for _, pin := range c.binding.Threads {
		numbers = append(numbers, strconv.FormatInt(pin.Number, 10))
	}
	type condition struct {
		Field    string `json:"field"`
		Operator string `json:"operator"`
		Value    any    `json:"value"`
	}
	body, err := json.Marshal(map[string]any{
		"group": "event", "text": false, "count": true, "limit": pageLimit,
		"query": map[string]any{"operator": "and", "children": []condition{
			{"thread.number", "in", numbers},
			// These must be siblings: Signal applies both conditions to the same ask.
			{"ask.open", "eq", true},
			{"ask.to", "eq", c.binding.HumanID},
		}},
	})
	if err != nil {
		return ErrBinding
	}
	reply, err := c.request(ctx, key, http.MethodPost, "/api/search", nil, body)
	if err != nil {
		return err
	}
	rows, total, err := firstPage(reply)
	if err != nil {
		return err
	}
	warnings := field[[]object](reply, "warnings")
	if warnings == nil {
		return ErrMalformed
	}
	if len(warnings) != 0 || !isFalse(reply, "total_capped") {
		return ErrIncomplete
	}
	before := len(evidence)
	for _, row := range rows {
		n, err := c.matchRow(field[object](row, "thread"), activity)
		if err != nil {
			return err
		}
		// Search hits have no addressee field. The pinned ask.to predicate supplies that binding;
		// where the queue also supplies ask rows, verify that both reads saw the same open asks.
		event := field[object](row, "event")
		id := field[string](event, "id")
		if asks, ok := queued[n]; ok && !asks[id] {
			return ErrStale
		}
		if err := addEvidence(evidence, n, AskEvidence, id, instant(event, "occurred_at")); err != nil {
			return err
		}
	}
	if len(evidence)-before != total {
		return ErrIncomplete
	}
	for n, asks := range queued {
		for id := range asks {
			if e := evidence[id]; e.Number != n || e.Kind != AskEvidence {
				return ErrStale
			}
		}
	}
	return nil
}

func (c *Client) items(evidence map[string]locatedEvidence) []Item {
	byThread := make(map[int64][]Evidence)
	for _, e := range evidence {
		byThread[e.Number] = append(byThread[e.Number], e.Evidence)
	}
	var items []Item
	for _, pin := range c.binding.Threads {
		if ev := byThread[pin.Number]; len(ev) != 0 {
			slices.SortFunc(ev, func(a, b Evidence) int { return strings.Compare(a.EventID, b.EventID) })
			items = append(items, Item{Label: pin.Label, ThreadID: pin.ID, Number: pin.Number, Evidence: ev})
		}
	}
	return items
}
