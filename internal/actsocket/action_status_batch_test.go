package actsocket

import (
	"fmt"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
)

func statusBatch(timeout int64, entries ...object) object {
	list := make([]any, len(entries))
	for i, e := range entries {
		list[i] = e
	}
	o := object{"op": "action-status", "proposals": list}
	if timeout != 0 {
		o["timeout"] = timeout
	}
	return o
}

func statusEntry(id string, after int64) object { return object{"id": id, "after": after} }

func wantEntries(t *testing.T, got object, entries ...object) {
	t.Helper()
	want := make([]any, len(entries))
	for i, e := range entries {
		want[i] = e
	}
	if !reflect.DeepEqual(got, object{"proposals": want}) {
		t.Fatalf("got %v; want %v", got, object{"proposals": want})
	}
}

func singleStatus(w *wire, id string) object { return w.call(object{"op": "action-status", "id": id}) }

func TestActionStatusBatchReturnsFirstChangeAndListsAll(t *testing.T) {
	dir, s := fixture(t, Options{Enabled: []approval.Action{approval.Merge}}, socketLimits, false)
	w, other := connect(t, dir), connect(t, dir)
	a, b := proposalID(t, w.call(merge(1))), proposalID(t, w.call(merge(2)))
	foreign, err := s.journal.Add(approval.Request{Type: approval.Merge, Agent: "fixture", Reason: "fixture", Params: object{
		"repo": "CrossTerra/signal", "number": int64(3), "base": "main", "head": strings.Repeat("a", 40), "method": "squash",
	}}, approval.PeerLabel{RunID: runA}, s.opts.Now())
	check(t, err)
	if singleStatus(w, foreign.ID)["error"] != "not_found" {
		t.Fatal("fixture proposal is visible to the unattributed peer")
	}

	// Without a timeout, every entry is the single-call reply, in the order given.
	wantEntries(t, w.call(statusBatch(0, statusEntry(b, 0), statusEntry(foreign.ID, 0), statusEntry(a, 0))),
		singleStatus(w, b), failure("not_found"), singleStatus(w, a))

	// An entry newer than its after returns at once, without a wait slot.
	wantEntries(t, w.call(statusBatch(40, statusEntry(a, 1), statusEntry(b, 0))), singleStatus(w, a), singleStatus(w, b))
	waitSlots(t, s, 0)

	// An unchanged set waits; the error entry does not end the wait. The first change returns all entries.
	w.send(statusBatch(40, statusEntry(a, 1), statusEntry(foreign.ID, 0), statusEntry(b, 1)))
	waitSlots(t, s, 1)
	if got := other.call(object{"op": "withdraw", "id": b}); got["status"] != "withdrawn" {
		t.Fatal(got)
	}
	got := w.receive()
	waitSlots(t, s, 0)
	wantEntries(t, got, singleStatus(w, a), failure("not_found"), singleStatus(w, b))
	if singleStatus(w, b)["version"] != int64(2) {
		t.Fatal("withdrawal did not advance the version")
	}

	// The single-proposal form is unchanged.
	want(t, w.call(object{"op": "action-status", "id": a, "after": int64(1), "timeout": int64(1)}), singleStatus(w, a))
}

func TestActionStatusBatchTimesOutWithCurrentEntries(t *testing.T) {
	dir, s := fixture(t, Options{Enabled: []approval.Action{approval.Merge}}, socketLimits, false)
	w := connect(t, dir)
	a := proposalID(t, w.call(merge(1)))
	missing := "apr_01m6a6ft00e81840g2081040g9"
	start := time.Now()
	got := w.call(statusBatch(1, statusEntry(missing, 0), statusEntry(a, 1)))
	if elapsed := time.Since(start); elapsed < time.Second {
		t.Fatalf("an unchanged batch returned after %s", elapsed)
	}
	wantEntries(t, got, failure("not_found"), singleStatus(w, a))
	waitSlots(t, s, 0)
	// A batch whose entries are all errors still waits for its deadline.
	start = time.Now()
	wantEntries(t, w.call(statusBatch(1, statusEntry(missing, 0))), failure("not_found"))
	if time.Since(start) < time.Second {
		t.Fatal("an error entry ended the wait")
	}
}

func TestActionStatusBatchReturnsChangeDuringFirstRead(t *testing.T) {
	var (
		armed atomic.Bool
		a     atomic.Value
		s     *Server
	)
	start := time.Now()
	now := func() time.Time {
		// The batch's first read takes the time and then samples the journal: a changes in between.
		if armed.CompareAndSwap(true, false) {
			if _, err := s.journal.Withdraw(a.Load().(string), "", start); err != nil {
				t.Error(err)
			}
		}
		return start
	}
	dir, server := fixture(t, Options{Enabled: []approval.Action{approval.Merge}, Now: now}, socketLimits, false)
	s = server
	w := connect(t, dir)
	idA, idB := proposalID(t, w.call(merge(1))), proposalID(t, w.call(merge(2)))
	a.Store(idA)
	armed.Store(true)
	begin := time.Now()
	got := w.call(statusBatch(40, statusEntry(idA, 1), statusEntry(idB, 1)))
	if time.Since(begin) > 10*time.Second {
		t.Fatal("the change during the first read was missed until another wake")
	}
	wantEntries(t, got, singleStatus(w, idA), singleStatus(w, idB))
	if singleStatus(w, idA)["status"] != "withdrawn" {
		t.Fatal("fixture did not withdraw the proposal")
	}
}

func TestActionStatusBatchKeepsSupervisedScope(t *testing.T) {
	dir, s := fixture(t, Options{Attribute: func(int) (string, error) { return runA, nil }}, socketLimits, false)
	w := connect(t, dir)
	rules, err := s.journal.Add(approval.Request{Type: approval.Rules, Agent: "fixture", Reason: "fixture", Params: object{
		"base": strings.Repeat("a", 64), "rules": "rules: []\n", "private": "{}",
	}}, approval.PeerLabel{RunID: runA}, s.opts.Now())
	check(t, err)
	run, err := s.journal.Add(approval.Request{Type: approval.Run, Agent: "fixture", Reason: "fixture", Params: object{
		"checkout": "repo", "model": "fixture/model", "prompt": "private prompt",
	}}, approval.PeerLabel{RunID: runA}, s.opts.Now())
	check(t, err)
	shared, err := s.journal.Add(approval.Request{Type: approval.Run, Agent: "fixture", Reason: "fixture", Params: object{
		"checkout": "repo", "model": "fixture/model", "prompt": "private prompt",
	}}, approval.PeerLabel{}, s.opts.Now())
	check(t, err)
	want(t, singleStatus(w, rules.ID), failure("forbidden"))
	want(t, singleStatus(w, shared.ID), failure("not_found"))
	start := time.Now()
	got := w.call(statusBatch(1, statusEntry(rules.ID, 0), statusEntry(shared.ID, 0), statusEntry(run.ID, run.Version)))
	if time.Since(start) < time.Second {
		t.Fatal("a forbidden or not_found entry ended the wait")
	}
	wantEntries(t, got, failure("forbidden"), failure("not_found"), singleStatus(w, run.ID))
}

func TestActionStatusBatchRefusesMalformedRequests(t *testing.T) {
	lim := socketLimits
	lim.waits = 1
	dir, s := fixture(t, Options{Enabled: []approval.Action{approval.Merge}}, lim, false)
	w, other := connect(t, dir), connect(t, dir)
	a := proposalID(t, w.call(merge(1)))
	many := make([]object, MaxStatusBatch+1)
	for i := range many {
		many[i] = statusEntry(fmt.Sprintf("apr_01m6a6ft00e81840g2081040%02d", i), 0)
	}
	for _, tc := range []struct {
		request object
		field   string
	}{
		{statusBatch(0), "/proposals"},
		{statusBatch(0, many...), "/proposals"},
		{object{"op": "action-status", "proposals": "apr"}, "/proposals"},
		{statusBatch(0, statusEntry(a, 0), statusEntry(a, 1)), "/proposals/1/id"},
		{statusBatch(0, object{"id": a}), "/proposals/0/after"},
		{statusBatch(0, statusEntry(a, -1)), "/proposals/0/after"},
		{statusBatch(0, object{"id": a, "after": int64(0), "wait": int64(1)}), "/proposals/0/wait"},
		{statusBatch(0, object{"proposal_id": a, "after": int64(0)}), "/proposals/0/proposal_id"},
		{statusBatch(0, statusEntry("wrong", 0)), "/proposals/0/id"},
		{object{"op": "action-status", "proposals": []any{"apr"}}, "/proposals/0"},
		{object{"op": "action-status", "proposals": []any{statusEntry(a, 0)}, "timeout": int64(0)}, "/timeout"},
		{object{"op": "action-status", "proposals": []any{statusEntry(a, 0)}, "timeout": int64(MaxStatusBatchWait + 1)}, "/timeout"},
		{object{"op": "action-status", "proposals": []any{statusEntry(a, 0)}, "timeout": int64(MaxWait)}, "/timeout"},
		{object{"op": "action-status", "proposals": []any{statusEntry(a, 0)}, "id": a}, "/id"},
	} {
		want(t, w.call(tc.request), invalid(tc.field))
	}
	wantEntries(t, w.call(statusBatch(0, many[:MaxStatusBatch]...)), func() []object {
		out := make([]object, MaxStatusBatch)
		for i := range out {
			out[i] = failure("not_found")
		}
		return out
	}()...)
	// The single-proposal form keeps its own limit.
	want(t, w.call(object{"op": "action-status", "id": a, "after": int64(0), "timeout": int64(MaxWait)}), singleStatus(w, a))
	// A batch takes one existing wait slot.
	other.send(waitRequest(a, 1, 300))
	waitSlots(t, s, 1)
	want(t, w.call(statusBatch(40, statusEntry(a, 1))), failure("busy"))
	wantEntries(t, w.call(statusBatch(40, statusEntry(a, 0))), singleStatus(w, a))
}

// A advances after its sample and B is already newer than its after, so the
// reply is immediate. Both entries must come from the same journal state.
func TestActionStatusBatchReadsOneSnapshot(t *testing.T) {
	var (
		armed atomic.Bool
		calls atomic.Int32
		a     atomic.Value
		s     *Server
	)
	start := time.Now()
	now := func() time.Time {
		// Every journal sample takes the time first; the second sample in one batch advances A.
		if armed.Load() && calls.Add(1) == 2 {
			if _, err := s.journal.Withdraw(a.Load().(string), "", start); err != nil {
				t.Error(err)
			}
		}
		return start
	}
	dir, server := fixture(t, Options{Enabled: []approval.Action{approval.Merge}, Now: now}, socketLimits, false)
	s = server
	w := connect(t, dir)
	idA, idB := proposalID(t, w.call(merge(1))), proposalID(t, w.call(merge(2)))
	a.Store(idA)
	if got := w.call(object{"op": "withdraw", "id": idB}); got["version"] != int64(2) {
		t.Fatal(got)
	}
	armed.Store(true)
	got := w.call(statusBatch(40, statusEntry(idA, 1), statusEntry(idB, 1)))
	armed.Store(false)
	entries := got["proposals"].([]any)
	for i, id := range []string{idA, idB} {
		p, _, err := s.journal.Get(id, start)
		check(t, err)
		if entry := entries[i].(object); entry["version"] != p.Version || entry["status"] != p.Status {
			t.Fatalf("entry %d is %v, but the journal holds version %d (%s) and nothing changed after the reply", i, entry, p.Version, p.Status)
		}
	}
}
