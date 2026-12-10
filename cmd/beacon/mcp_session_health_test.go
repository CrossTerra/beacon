package main

import (
	"context"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/CrossTerra/beacon/internal/actsocket"
	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/config"
	"github.com/CrossTerra/beacon/internal/coverage"
	"github.com/CrossTerra/beacon/internal/service"
	"golang.org/x/sys/unix"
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
	if !reflect.DeepEqual(h["held"], nowUnavailable("not_counted")) {
		t.Fatalf("an uncounted hold queue was not reported unknown: %v", h["held"])
	}
	// A pass record from the collector, with held items for every reason.
	held := []service.HeldCount{
		{Source: "fixture", Reason: service.HeldRule, Items: 1}, {Source: "fixture", Reason: service.HeldBodyNeedsSeal, Items: 2},
		{Source: "second", Reason: service.HeldSensitiveShared, Items: 3}, {Source: "second", Reason: service.WithheldUnrestricted, Items: 4},
		{Source: "third", Reason: service.WithheldUnconfirmed, Items: 5}, {Source: "third", Reason: service.WithheldBindingMissing, Items: 6},
		{Source: "third", Reason: service.HeldUnlabelled, Items: 7},
	}
	must(t, service.WritePass(dir, service.Pass{At: last, Outcome: "ok", Held: service.NewHeld(held)}))
	h = get()
	counts, _ := h["held"].(approval.Object)
	rows, _ = counts["by"].([]approval.Object)
	if counts["items"] != 28 || len(rows) != 7 || counts["by_truncated"] != nil ||
		!reflect.DeepEqual(rows[2], approval.Object{"source": "second", "reason": "sensitive_shared", "items": 3}) ||
		!reflect.DeepEqual(rows[5], approval.Object{"source": "third", "reason": "binding_missing", "items": 6}) ||
		!reflect.DeepEqual(rows[6], approval.Object{"source": "third", "reason": "unlabelled", "items": 7}) {
		t.Fatalf("held counts: %v", h["held"])
	}
	// More pairs than a record keeps: the total stays and the breakdown is marked incomplete.
	over := make([]service.HeldCount, service.MaxHeldCounts+1)
	for i := range over {
		over[i] = service.HeldCount{Source: fmt.Sprintf("source_%02d", i), Reason: service.HeldRule, Items: 1}
	}
	must(t, service.WritePass(dir, service.Pass{At: last, Outcome: "ok", Held: service.NewHeld(over)}))
	if counts, _ := get()["held"].(approval.Object); counts["items"] != service.MaxHeldCounts+1 || counts["by_truncated"] != true {
		t.Fatalf("an incomplete breakdown lost the total: %v", counts)
	}
	many := make([]service.HeldCount, service.MaxHeldCounts)
	for i := range many {
		many[i] = service.HeldCount{Source: fmt.Sprintf("%s%02d", strings.Repeat("s", 62), i), Reason: service.WithheldUnconfirmed, Items: 1}
	}
	must(t, service.WritePass(dir, service.Pass{At: last, Outcome: "ok", Held: service.NewHeld(many)}))
	if counts := get()["held"].(approval.Object); counts["items"] != service.MaxHeldCounts || counts["by_truncated"] != true || sessionSize(counts) > sessionHeldBudget {
		t.Fatalf("clipped held counts lost the total or exceeded the budget: %v", counts)
	}
	f.write(filepath.Join(dir, service.PassName), "not a pass record", 0o600)
	if held := get()["held"]; !reflect.DeepEqual(held, nowUnavailable("state_error")) {
		t.Fatalf("an unreadable pass record was not reported: %v", held)
	}
	// Only a private regular file is read: a FIFO must not block the session, and a link is not followed.
	passPath := filepath.Join(dir, service.PassName)
	elsewhere := filepath.Join(t.TempDir(), service.PassName)
	must(t, service.WritePass(filepath.Dir(elsewhere), service.Pass{At: last, Outcome: "ok", Held: service.NewHeld(held)}))
	must(t, os.Remove(passPath))
	must(t, os.Symlink(elsewhere, passPath))
	if held := get()["held"]; !reflect.DeepEqual(held, nowUnavailable("state_error")) {
		t.Fatalf("a symlinked pass record was followed: %v", held)
	}
	must(t, os.Remove(passPath))
	must(t, unix.Mkfifo(passPath, 0o600))
	done := make(chan approval.Object, 1)
	go func() { done <- get() }()
	select {
	case h := <-done:
		if !reflect.DeepEqual(h["held"], nowUnavailable("state_error")) {
			t.Fatalf("a FIFO pass record was not refused: %v", h["held"])
		}
	case <-time.After(5 * time.Second):
		t.Fatal("reading a FIFO pass record blocked the session")
	}
	must(t, os.Remove(passPath))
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
	// The hold queue persists without readable coverage and after the last source is removed.
	must(t, service.WritePass(dir, service.Pass{At: last, Outcome: "ok", Held: service.NewHeld(held)}))
	if h := get(); h["reason"] != "coverage_unknown" || h["held"].(approval.Object)["items"] != 28 {
		t.Fatalf("held counts hidden by unreadable coverage: %v", h)
	}
	c := f.prep.NewPairedCollector(f.dir)
	c.Mode = config.Send
	c.Seal.Owner.Senders = []string{"private-list.example.test"}
	b, err := c.Marshal()
	must(t, err)
	f.write(c.Path, "# beacon-managed: fake seal, cannot be verified\n"+string(b), 0o600)
	if h := get(); h["collector_mode"] != "send" || h["sources"] != nil || h["held"].(approval.Object)["items"] != 28 {
		t.Fatalf("held counts hidden after the last source was removed: %v", h)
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

// A large held breakdown has its own budget: it must not take space from the coverage source list, and the
// whole session stays within its limit.
func TestSessionHeldDoesNotShrinkSourceList(t *testing.T) {
	f := newDoctorFixture(t)
	f.socket(&actsocket.PairedSignal{Origin: f.prep.Origin, Handle: f.prep.Handle})
	c := f.prep.NewPairedCollector(f.dir)
	c.Mode = config.Send
	c.Seal.Owner.Senders = []string{"private-list.example.test"}
	now := signalSetupTime.UTC()
	var record coverage.Record
	held := make([]service.HeldCount, 0, service.MaxHeldCounts)
	for i := range 64 {
		name := fmt.Sprintf("%s_%02d", strings.Repeat("s", 55), i)
		c.Sources = append(c.Sources, config.Source{Kind: "fixture", Name: name, Path: "unused"})
		record.Observe(name, time.Minute, coverage.Pass{}, now.Add(-time.Minute))
		held = append(held, service.HeldCount{Source: name, Reason: service.WithheldUnconfirmed, Items: 99999})
	}
	b, err := c.Marshal()
	must(t, err)
	f.write(c.Path, "# beacon-managed: fake seal, cannot be verified\n"+string(b), 0o600)
	dir := c.StatePath()
	must(t, coverage.Write(dir, record))
	binding := playbookBinding{f.prep.Origin, f.prep.Person, f.prep.AssistantActor}
	get := func() approval.Object { return sessionBeaconHealth(t.Context(), f.dir, binding, now) }

	// Without a pass record the held section is a short unavailable marker; the source list is what the
	// coverage projection alone produces.
	without := get()
	must(t, service.WritePass(dir, service.Pass{At: now, Outcome: "ok", Held: service.NewHeld(held)}))
	with := get()
	if !reflect.DeepEqual(with["sources"], without["sources"]) || with["sources_truncated"] != without["sources_truncated"] {
		t.Fatalf("a large held breakdown changed the source list: %d rows, want %d",
			len(with["sources"].([]approval.Object)), len(without["sources"].([]approval.Object)))
	}
	counts := with["held"].(approval.Object)
	if counts["items"] != 64*99999 || counts["by_truncated"] != true || sessionSize(counts) > sessionHeldBudget {
		t.Fatalf("held breakdown: %d bytes, %v", sessionSize(counts), counts["by_truncated"])
	}
	coverageOnly := maps.Clone(with)
	delete(coverageOnly, "held")
	if sessionSize(coverageOnly) > sessionHealthBudget {
		t.Fatalf("coverage health exceeded its budget: %d bytes", sessionSize(coverageOnly))
	}
	with["system"] = compactSystemStatus(signalObservation{version: strings.Repeat("v", 40), commit: strings.Repeat("a", 64), checkedAt: now})
	out := assembleSession(t.Context(), sessionRequest{playbook: fixturePlaybookReader(strings.Repeat("<🦉\n", 5000), nil, ""),
		health: func(context.Context) approval.Object { return with }}, approval.Object{}, sessionMachineFixture(t), []string{"agent.run"}, func() bool { return false })
	if size := sessionSize(out); size > sessionLimit {
		t.Fatalf("session was %d bytes, want at most %d", size, sessionLimit)
	}
}
