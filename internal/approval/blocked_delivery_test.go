package approval

import (
	"testing"
	"time"
)

func TestBlockedDeliveryNamesTypeAndTimeOnly(t *testing.T) {
	dir := scratch(t)
	j := open(t, dir, t0)
	for range 2 {
		put(t, j, mergeRequest())
	}
	if _, blocked := j.BlockedDelivery(); blocked {
		t.Fatal("an undelivered queue is not blocked")
	}
	stopAt := t0.Add(90 * time.Second)
	j.SetWindowClock(func() time.Time { return stopAt })
	s := signalFake(t)
	s.script[key(j, 2)] = []refusal{{status: 400, field: "/metadata/person"}}
	drain(t, j, s, who, DrainResult{Sent: 1, Stopped: "refused:400:/metadata/person"})
	want := BlockedDelivery{Type: "app.action.proposed", Action: Merge, Since: stopAt.UTC()}
	if got, blocked := j.BlockedDelivery(); !blocked || got != want {
		t.Fatalf("blocked delivery = %+v, %v; want %+v", got, blocked, want)
	}
	must(t, j.Close())

	j = open(t, dir, t0.Add(time.Hour))
	if got, blocked := j.BlockedDelivery(); !blocked || got != want {
		t.Fatalf("replayed blocked delivery = %+v, %v; want %+v", got, blocked, want)
	}
	must(t, j.ResumeDelivery())
	if _, blocked := j.BlockedDelivery(); blocked {
		t.Fatal("resume did not clear the stop")
	}
	drain(t, j, s, who, DrainResult{Sent: 1})
	if _, blocked := j.BlockedDelivery(); blocked || j.DeliveryStatus().Waiting != 0 {
		t.Fatal("an accepted head still reports a stop")
	}
}

func TestSignalRecordTypeMatchesProjection(t *testing.T) {
	j, _ := fixtureJournal(t, false)
	j.mu.Lock()
	defer j.mu.Unlock()
	seen := map[string]bool{}
	for _, e := range j.queue {
		b, err := record(j.id, e, j.states[e.ID], who)
		if err != nil {
			continue
		}
		o, err := ParseObject(b)
		must(t, err)
		if got := signalRecordType(e); o["type"] != got {
			t.Fatalf("frame %s: type %q, record says %v", e.Kind, got, o["type"])
		}
		seen[signalRecordType(e)] = true
	}
	if len(seen) < 3 {
		t.Fatalf("fixture exercised too few record types: %v", seen)
	}
	for kind, want := range map[string]string{"window_opened": "app.window.opened", "window_ended": "app.window.ended"} {
		if got := signalRecordType(&frame{Kind: kind}); got != want {
			t.Fatalf("%s: %s", kind, got)
		}
	}
	if got := signalRecordType(&frame{Kind: string(RunnerFinished), Runner: &RunnerEvent{Kind: RunnerFinished}}); got != "app.runner.finished" {
		t.Fatalf("runner record type: %s", got)
	}
}
