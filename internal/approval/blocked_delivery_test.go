package approval

import (
	"strings"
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
	want := BlockedDelivery{Type: "app.action.proposed", Action: Merge, StoppedBy: StoppedByServer, StatusClass: "4xx", Since: stopAt.UTC()}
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

func TestBlockedDeliveryHowItStopped(t *testing.T) {
	stopAt := t0.Add(time.Minute)
	for _, tc := range []struct {
		name string
		stop func(*testing.T, *Journal, *fakeSignal)
		want BlockedDelivery
	}{
		// A 404 can come from a proxy in front of Signal, so it is an ordinary 4xx refusal, not proof of an
		// unsupported record.
		{"404", func(t *testing.T, j *Journal, s *fakeSignal) {
			s.script[key(j, 1)] = []refusal{{status: 404}}
			drain(t, j, s, who, DrainResult{Stopped: "refused:404"})
		}, BlockedDelivery{StoppedBy: StoppedByServer, StatusClass: "4xx", Since: stopAt}},
		{"conflict", func(t *testing.T, j *Journal, s *fakeSignal) {
			s.script[key(j, 1)] = []refusal{{status: 409, code: "conflict", reason: "transition"}}
			drain(t, j, s, who, DrainResult{Stopped: "conflict:transition"})
		}, BlockedDelivery{StoppedBy: StoppedByServer, StatusClass: "4xx", Since: stopAt}},
		{"local", func(t *testing.T, j *Journal, s *fakeSignal) {
			drain(t, j, s, SignalIdentity{Person: "@winton"}, DrainResult{Stopped: "record:/metadata/person"})
			s.mu.Lock()
			defer s.mu.Unlock()
			if len(s.posted) != 0 {
				t.Fatal("a local stop reached the network")
			}
		}, BlockedDelivery{StoppedBy: StoppedLocally, Since: stopAt}},
		{"legacy", func(t *testing.T, j *Journal, _ *fakeSignal) {
			// A stop written before Beacon recorded the time or how it stopped.
			j.mu.Lock()
			defer j.mu.Unlock()
			must(t, j.commit(frame{Kind: "stop", Seq: j.queue[0].Seq, Reason: "refused:400"}))
		}, BlockedDelivery{StoppedBy: StoppedUnknown}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := scratch(t)
			j := open(t, dir, t0)
			put(t, j, mergeRequest())
			j.SetWindowClock(func() time.Time { return stopAt })
			tc.stop(t, j, signalFake(t))
			tc.want.Type, tc.want.Action = "app.action.proposed", Merge
			must(t, j.Close())
			j = open(t, dir, t0.Add(time.Hour))
			if got, blocked := j.BlockedDelivery(); !blocked || got != tc.want {
				t.Fatalf("replayed blocked delivery = %+v, %v; want %+v", got, blocked, tc.want)
			}
		})
	}
	for reason, want := range map[string]*deliveryStop{
		"record:unreadable": {By: StoppedLocally}, "record:/body": {By: StoppedLocally},
		"refused:400:/metadata/person": {By: StoppedByServer, Class: "4xx"}, "refused:405": {By: StoppedByServer, Class: "4xx"},
		"refused:4x0": nil, "other": nil, "": nil,
	} {
		if got := observedStop(reason); (got == nil) != (want == nil) || got != nil && *got != *want {
			t.Errorf("%q: %+v, want %+v", reason, got, want)
		}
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

func TestRecordDeliveryGuidanceNeedsCapabilityEvidenceForAnUpdate(t *testing.T) {
	server := RecordDeliveryGuidance(StoppedByServer)
	if strings.Contains(server, "Update Signal, then") || !strings.Contains(server, "proxy") ||
		!strings.Contains(server, "missing Signal capability") || !strings.Contains(server, "only once the cause is understood") {
		t.Fatalf("server refusal guidance: %s", server)
	}
	for _, by := range []string{StoppedLocally, StoppedUnknown} {
		if text := RecordDeliveryGuidance(by); strings.Contains(text, "Update Signal") || !strings.Contains(text, "only once the cause is understood") {
			t.Fatalf("%s guidance: %s", by, text)
		}
	}
}
