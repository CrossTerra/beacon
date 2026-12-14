package review

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
)

func intakeTiming(action approval.Action, code string) *approval.ReviewTiming {
	_, timing := approval.WithReviewTiming(context.Background())
	timing.Actions = 1
	timing.IntakeRefused(action, code)
	return timing
}

// Repeated intake refusals are coalesced and limited on their own, so they never spend review's lines
// or hide a different intake refusal.
func TestIntakeLinesKeepReviewCapacityAndCoalesceRepeats(t *testing.T) {
	s := &Site{}
	var logged bytes.Buffer
	s.SetDiagnostics(&logged)
	for range 50 {
		s.LogIntake(intakeTiming(approval.Post, "forbidden"), false)
	}
	s.LogIntake(intakeTiming(approval.PRCreate, "unavailable"), false)
	for range 10 {
		_, review := approval.WithReviewTiming(context.Background())
		review.Actions = 1
		s.LogPreflight(review, true)
	}
	lines := strings.Split(strings.TrimSuffix(logged.String(), "\n"), "\n")
	if len(lines) != 12 || !strings.HasSuffix(lines[0], " code=forbidden intake=slack.post") ||
		!strings.HasSuffix(lines[1], " code=unavailable intake=github.pr.create") {
		t.Fatalf("logged %q", lines)
	}
	for _, line := range lines[2:] {
		if !strings.HasSuffix(line, " outcome=ok code=") {
			t.Fatalf("review line missing or changed: %q", lines)
		}
	}
}

func TestIntakeLogLimitReportsRepeatsAndDrops(t *testing.T) {
	var l intakeLogLimit
	at := time.Date(2026, 12, 14, 15, 0, 0, 0, time.UTC)
	if _, _, ok := l.take("slack.post false forbidden", at); !ok {
		t.Fatal("first line refused")
	}
	for i := range 3 {
		if _, _, ok := l.take("slack.post false forbidden", at.Add(time.Duration(i+1)*10*time.Second)); ok {
			t.Fatal("an identical line within a minute was written")
		}
	}
	for i := range 10 {
		key := "github.pr.create false code" + string(rune('a'+i))
		_, _, ok := l.take(key, at.Add(time.Second))
		if ok != (i < 9) {
			t.Fatalf("distinct line %d: written %v", i, ok)
		}
	}
	repeats, dropped, ok := l.take("slack.post false forbidden", at.Add(61*time.Second))
	if !ok || repeats != 3 || dropped != 1 {
		t.Fatalf("got %d repeats, %d dropped, written %v", repeats, dropped, ok)
	}
}
