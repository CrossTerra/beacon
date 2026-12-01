package review

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
)

func TestFeedTimeCalendarAndClockEdges(t *testing.T) {
	zone, err := time.LoadLocation("America/Los_Angeles")
	must(t, err)
	old := time.Local
	time.Local = zone
	t.Cleanup(func() { time.Local = old })
	parse := func(value string) time.Time {
		if value == "" {
			return time.Time{}
		}
		instant, err := time.Parse(time.RFC3339, value)
		must(t, err)
		return instant
	}
	for _, tc := range []struct{ name, at, now, local, relative string }{
		{"spring forward", "2026-03-08T09:55:00Z", "2026-03-08T10:05:00Z", "01:55", "10 minutes ago"},
		{"exact midnight", "2026-06-10T07:00:00Z", "2026-06-10T07:00:00Z", "00:00", "just now"},
		{"yesterday at midnight", "2026-06-10T06:59:00Z", "2026-06-10T07:00:00Z", "9 Jun, 23:59", "1 minute ago"},
		{"year boundary", "2027-01-01T07:58:00Z", "2027-01-01T08:00:00Z", "31 Dec 2026, 23:58", "2 minutes ago"},
		{"future", "2027-01-01T08:04:00Z", "2027-01-01T08:02:00Z", "00:04", "in 2 minutes"},
		{"zero", "", "2027-01-01T08:02:00Z", "time unknown", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := displayFeedTime(parse(tc.at), parse(tc.now))
			if want := (feedTimeText{tc.at, tc.local, tc.relative}); got != want {
				t.Errorf("got %+v, want %+v", got, want)
			}
		})
	}
	var html bytes.Buffer
	row := makeFeedRow(approval.IncomingItem{Type: approval.Merge, Changed: approval.IncomingStep{State: "pending"}}, time.Now(), "")
	must(t, pages.ExecuteTemplate(&html, "incoming-item", row))
	assertContains(t, html.String(), "</span> time unknown</p>")
	if strings.Contains(html.String(), "datetime=") || strings.Contains(html.String(), "0001") {
		t.Fatal("unknown time rendered as a recorded instant")
	}
}
