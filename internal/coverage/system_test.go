package coverage

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/CrossTerra/beacon/internal/buildinfo"
	"github.com/CrossTerra/beacon/internal/outbox"
	"github.com/CrossTerra/beacon/internal/signal"
)

type statusSink struct {
	write func([]byte) (signal.Result, error)
}

func (s statusSink) Write(_ context.Context, body []byte) (signal.Result, error) {
	return s.write(body)
}

func TestStatusSnapshotSpacingAndRetry(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	ob, err := outbox.Open(dir, clock)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ob.Close() }()
	var writes [][]byte
	sink := statusSink{write: func(data []byte) (signal.Result, error) {
		writes = append(writes, bytes.Clone(data))
		var b systemBody
		if err := json.Unmarshal(data, &b); err != nil {
			t.Fatal(err)
		}
		e, ok := ob.Get(b.Key)
		if !ok || e.Kind != outbox.SystemStatus || e.State != outbox.Pending || !bytes.Equal(e.Body, data) {
			t.Fatal("status did not use the synced outbox body")
		}
		if len(writes) == 1 {
			return signal.Result{}, signal.ErrUnavailable
		}
		return signal.Result{Outcome: signal.Written, EventID: "evt_fixture", Status: 201}, nil
	}}
	r := Reporter{Outbox: ob, Writer: sink, Person: "@fixture", Now: clock}
	var rec Record
	names := []string{"source_name", "unobserved_name"}
	report := func(until time.Time) {
		t.Helper()
		if err := r.ReportStatus(t.Context(), names, rec, until); err != nil {
			t.Fatal(err)
		}
	}
	report(now)
	if len(ob.Entries()) != 0 || len(writes) != 0 {
		t.Fatal("expired lease allowed a report")
	}
	rec.Observe(names[0], time.Minute, Pass{}, now)
	report(now.Add(time.Minute))
	var first systemBody
	if err := json.Unmarshal(writes[0], &first); err != nil {
		t.Fatal(err)
	}
	f, _ := json.Marshal(first.State.Fields)
	if first.Subject != "beacon:status:fixture" || first.Type != "beacon.status" || first.Key != fmt.Sprintf("%s:%x", first.Subject, sha256.Sum256(f)) ||
		first.State.Fields.Build != buildinfo.Current() || first.State.Fields.SignalCommit != nil || first.State.Fields.Sources != (sourceHealth{OK: 1, Unknown: 1}) ||
		strings.Contains(string(writes[0]), "source_name") || strings.Contains(string(writes[0]), "unobserved_name") {
		t.Fatalf("bad status envelope: %s", writes[0])
	}
	if err := ob.Close(); err != nil {
		t.Fatal(err)
	}
	ob, err = outbox.Open(dir, clock)
	if err != nil {
		t.Fatal(err)
	}
	r.Outbox = ob
	now = now.Add(time.Second)
	report(now.Add(time.Minute))
	if len(writes) != 2 || !bytes.Equal(writes[0], writes[1]) {
		t.Fatal("pending status was not retried with the same bytes and key after restart")
	}
	now = now.Add(time.Minute)
	rec.Observe(names[0], time.Minute, Pass{Cut: true}, now)
	report(now.Add(time.Minute))
	if len(writes) != 2 {
		t.Fatal("space between reports was less than five minutes")
	}
	now = now.Add(MinSpacing)
	report(now.Add(time.Minute))
	now = now.Add(MinSpacing)
	report(now.Add(time.Minute))
	if len(ob.Entries()) != 2 || len(writes) != 3 {
		t.Fatal("checked_at alone generated a report")
	}
	rec.Observe(names[0], time.Minute, Pass{}, now)
	report(now.Add(time.Minute))
	if entries := ob.Entries(); len(entries) != 3 || entries[2].Key == first.Key || len(writes) != 4 {
		t.Fatal("returning to an older state did not generate a new key")
	}
}
