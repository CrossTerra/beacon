package approval

import (
	"strings"
	"testing"
	"time"
)

func TestRetirePendingMergeAtExpiryBoundary(t *testing.T) {
	for _, tc := range []struct {
		name                  string
		fraction, before      time.Duration
		observed, afterReplay string
	}{
		{"just before the deadline", 0, time.Nanosecond, MergeMergedOtherwise, MergeMergedOtherwise},
		{"at the deadline", 0, 0, "expired", "expired"},
		{"inside a legacy expiry millisecond", 500 * time.Microsecond, time.Nanosecond, "pending", "expired"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := scratch(t)
			start := time.UnixMilli(t0.UnixMilli()).UTC()
			j := open(t, dir, start)
			r := Request{Type: Merge, Agent: "fixture", Reason: "fixture", Params: Object{
				"repo": "fixture/project", "number": int64(7), "base": "main", "head": strings.Repeat("a", 40), "method": "squash",
			}}
			expires := start.Add(Lifetime + tc.fraction)
			var p Proposal
			if tc.fraction == 0 {
				var err error
				p, err = j.Add(r, PeerLabel{}, start)
				must(t, err)
			} else {
				// Ordinary historical proposal frames can replay with fractional
				// times even though current intake normalizes to milliseconds.
				id, err := j.hooks.newID("apr", start)
				must(t, err)
				p, err = j.add(Proposal{Request: r, ID: id, ProposedAt: start, ExpiresAt: expires, Status: "pending", Version: 1})
				must(t, err)
				must(t, j.Close())
				j = open(t, dir, start)
			}
			at := expires.Add(-tc.before)
			must(t, j.RetirePendingMerges("Fixture/Project", 7, MergeMergedOtherwise, start, at))
			status(t, j, p.ID, at, tc.observed)
			must(t, j.Close())
			status(t, open(t, dir, expires), p.ID, expires, tc.afterReplay)
		})
	}
}
