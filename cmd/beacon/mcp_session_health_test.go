package main

import (
	"fmt"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/CrossTerra/beacon/internal/actsocket"
	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/coverage"
)

func TestSessionBeaconHealth(t *testing.T) {
	f := newDoctorFixture(t) // nonsecret setup, with FIFOs where vault files would be
	f.socket(&actsocket.PairedSignal{Origin: f.prep.Origin, Handle: f.prep.Handle})
	dir := f.manageCollector()
	now := signalSetupTime.UTC()
	binding := playbookBinding{f.prep.Origin, f.prep.Person, f.prep.AssistantActor}
	get := func() approval.Object { return sessionBeaconHealth(t.Context(), f.dir, binding, now) }
	if h := get(); h["service_running"] != true || h["stale"] != nil || h["behind"] != nil || h["reason"] != "coverage_unknown" {
		t.Fatalf("missing coverage reported as healthy: %v", h)
	}
	var record coverage.Record
	last := now.Add(-time.Minute)
	for _, name := range []string{"fixture", "second", "third", "removed"} {
		record.Observe(name, time.Minute, coverage.Pass{}, last)
	}
	must(t, coverage.Write(dir, record))
	// Doctor and Now use the same observations, but Now must not reveal stems.
	f.write(filepath.Join(dir, "personal-restrictions.json"), fmt.Sprintf(`{"origin":%q,"person":%q,"handle":"fixture","version":1,"stems":["gmail:fixture:thread:","calendar:fixture:"]}`, f.prep.Origin, checkPerson), 0o600)
	f.write(filepath.Join(dir, "personal-confirmations.json"), fmt.Sprintf(`{"origin":%q,"person":%q,"handle":"fixture","stems":["calendar:fixture:"]}`, f.prep.Origin, checkPerson), 0o600)
	h := get()
	rows, _ := h["sources"].([]approval.Object)
	if h["status"] != nil || h["stale"] != false || h["behind"] != false || h["since"] != nil || h["collector_mode"] != "send" ||
		h["origin"] != f.prep.Origin || h["handle"] != "@fixture" || h["personal_confirmations_waiting"] != 1 || len(rows) != 3 ||
		!reflect.DeepEqual(rows[0], approval.Object{"source": "fixture", "last_success": last.Format(time.RFC3339), "status": "ok"}) {
		t.Fatalf("unexpected healthy snapshot: %v", h)
	}
	if text := sessionJSON(h); strings.Contains(text, "gmail:") || strings.Contains(text, "private-list") || strings.Contains(text, checkPerson) {
		t.Fatalf("health exposed private state: %s", text)
	}
	old := now.Add(-sessionStaleAfter - time.Minute)
	record.Observe("third", time.Minute, coverage.Pass{}, old)
	must(t, coverage.Write(dir, record))
	if h := get(); h["stale"] != true || h["behind"] != true || h["since"] != old.Add(sessionStaleAfter).Format(time.RFC3339) {
		t.Fatalf("did not report stale coverage despite other recent sources: %v", h)
	}
	record.Observe("third", time.Minute, coverage.Pass{Cut: true}, now)
	must(t, coverage.Write(dir, record))
	if h := get(); h["stale"] != false || h["behind"] != true {
		t.Fatalf("limited coverage was not distinguished from stale coverage: %v", h)
	}
	f.write(filepath.Join(dir, coverage.FileName), "invalid and private", 0o600)
	if h := get(); h["status"] != "unavailable" || h["reason"] != "coverage_unknown" || h["stale"] != nil || h["behind"] != nil || h["sources"] != nil {
		t.Fatalf("unreadable coverage reported as healthy: %v", h)
	}
}

func fixtureCappedHealth(now time.Time) approval.Object {
	last := now.Add(-time.Minute)
	rows := make([]doctorCoverage, 64)
	for i := range rows {
		rows[i] = doctorCoverage{Source: fmt.Sprintf("%s%02d", strings.Repeat("a", 62), i), LastSuccess: &last, Status: coverage.StatusOK}
	}
	old := now.Add(-sessionStaleAfter)
	rows[len(rows)-1].LastSuccess = &old // the stale row will be clipped
	return projectBeaconCoverage(approval.Object{"service_running": true, "origin": "https://" + strings.Repeat("a", 253),
		"handle": "@" + strings.Repeat("a", 128), "collector_mode": "send", "personal_confirmations_waiting": 64}, rows, now, false)
}
