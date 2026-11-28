package attention

import (
	"context"
	"encoding/json"
	"io"
	"maps"
	"net/http"
	"net/url"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/CrossTerra/beacon/internal/coverage"
	"github.com/CrossTerra/beacon/internal/logs"
	"github.com/CrossTerra/beacon/internal/outbox"
	"github.com/CrossTerra/beacon/internal/signal"
)

// Capture the actual reporter's writes and renewals without contacting Signal.
type reportSink struct {
	now            time.Time
	body           []byte
	lease          doc
	writes, claims int
}

func (s *reportSink) Write(_ context.Context, body []byte) (signal.Result, error) {
	s.writes++
	s.body = slices.Clone(body)
	return signal.Result{Outcome: signal.Written, EventID: coverageEvent, Status: http.StatusCreated}, nil
}

func (s *reportSink) ClaimLease(_ context.Context, name, run string, ttl time.Duration) (signal.LeaseResult, error) {
	if s.lease == nil {
		s.lease = doc{"name": name, "run": run, "held": true, "acquired_at": s.now}
	}
	s.claims++
	s.lease["renewed_at"], s.lease["expires_at"] = s.now, s.now.Add(ttl)
	return signal.LeaseResult{Held: true, ExpiresAt: s.now.Add(ttl)}, nil
}

func TestLimitedPassCanLeaveTheSameHealthyReportAndHeartbeat(t *testing.T) {
	const every = time.Minute
	renewAfter := coverage.HeartbeatTTL(every) / 3
	if renewAfter >= coverage.MinSpacing {
		t.Fatal("fixture must renew inside the reporter's snapshot spacing")
	}
	first := time.Now().UTC().Truncate(time.Millisecond).Add(-renewAfter - 10*time.Second)
	run := func(later coverage.Pass, wantStatus string) []exchange {
		t.Helper()
		sink := &reportSink{now: first}
		clock := func() time.Time { return sink.now }
		ob, err := outbox.Open(t.TempDir(), clock)
		if err != nil {
			t.Fatal(err)
		}
		defer ob.Close()
		r := coverage.Reporter{Outbox: ob, Writer: sink, API: sink, Person: "@fixture", Run: fixtureRun, Now: clock, Log: logs.New(io.Discard)}
		var record coverage.Record
		for offset := time.Duration(0); offset <= renewAfter; offset += every {
			sink.now = first.Add(offset)
			pass := coverage.Pass{}
			if offset > 0 {
				pass = later
			}
			record.Observe(fixtureCode, every, pass, sink.now)
			if err := r.Report(t.Context(), fixtureCode, record.Sources[fixtureCode], first.Add(time.Hour)); err != nil {
				t.Fatal(err)
			}
		}
		if record.Sources[fixtureCode].Status(sink.now) != wantStatus || sink.writes != 1 || sink.claims != 2 ||
			sink.lease["renewed_at"] != first.Add(renewAfter) {
			t.Fatal("expected the reporter to keep the original snapshot and renew the heartbeat")
		}
		var event doc
		if err := json.Unmarshal(sink.body, &event); err != nil {
			t.Fatal("could not decode the fixture report")
		}
		actor := doc{"id": fixtureCollector, "type": "integration"}
		event["id"], event["actor"], event["by"], event["sealed"] = coverageEvent, actor, nil, nil
		state := maps.Clone(event["state"].(doc))
		state["event_id"], state["actor"], state["by"], state["sealed"] = coverageEvent, actor, nil, false
		row := missingCoverage(fixtureCode)
		row.answer["state"] = state
		sink.lease["holder"] = actor
		return []exchange{row, {path: "/api/events/" + coverageEvent + "?text=false", answer: event},
			{path: "/api/leases?name=" + url.QueryEscape("beacon:heartbeat:fixture:"+fixtureCode), answer: sink.lease}}
	}
	healthy := run(coverage.Pass{}, coverage.StatusOK)
	limited := run(coverage.Pass{Cut: true}, coverage.StatusLimited)
	if !reflect.DeepEqual(healthy, limited) {
		t.Fatal("Signal coverage should be indistinguishable in the two histories")
	}
	for _, quiet := range []bool{false, true} {
		b := fixtureBinding()
		work, n := script(b), 1
		if quiet {
			work, n = quietScript(b), 0
		}
		c, key := withFixture(t, b, withCoverage(work, limited...))
		got, err := c.Read(t.Context(), key)
		want := []SourceCoverage{{Source: fixtureCode, Status: CoverageLastObservedOK}}
		if err != nil || got.Complete || !got.SignalComplete || len(got.Items) != n || !reflect.DeepEqual(got.Coverage, want) {
			t.Fatalf("wanted partial work with last-observed coverage (quiet=%v): complete=%v items=%d coverage=%v err=%v",
				quiet, got.Complete, len(got.Items), got.Coverage, err)
		}
	}
}
