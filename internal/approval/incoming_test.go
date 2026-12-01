package approval

import (
	"reflect"
	"testing"
	"time"
)

func TestIncomingProjectsEveryActionTransition(t *testing.T) {
	dir := scratch(t)
	j := open(t, dir, t0)
	old, err := j.Add(mergeRequest(), PeerLabel{}, t0.Add(-Lifetime))
	must(t, err)
	executed := put(t, j, mergeRequest())
	failed := put(t, j, mergeRequest())
	declined := put(t, j, mergeRequest())
	withdrawn := put(t, j, mergeRequest())
	pending := put(t, j, mergeRequest())

	expected := map[string][]IncomingStep{}
	for _, p := range []Proposal{old, executed, failed, declined, withdrawn, pending} {
		expected[p.ID] = []IncomingStep{{"pending", p.ProposedAt}}
	}
	check := func(at time.Time) IncomingSnapshot {
		t.Helper()
		got, err := j.Incoming(at)
		must(t, err)
		seen := make(map[string]bool)
		for _, item := range got.Items {
			steps := expected[item.ID]
			if seen[item.ID] || len(steps) == 0 || !reflect.DeepEqual(item.Steps, steps) || item.Changed != steps[len(steps)-1] {
				t.Fatalf("unexpected lifecycle for %s: %+v, want %v", item.ID, item, steps)
			}
			seen[item.ID] = true
		}
		if len(seen) != len(expected) {
			t.Fatalf("got %d items, want %d", len(seen), len(expected))
		}
		return got
	}
	step := func(p Proposal, state string, at time.Time) {
		t.Helper()
		expected[p.ID] = append(expected[p.ID], IncomingStep{state, at})
		check(at)
	}
	at := t0.Add(time.Millisecond)
	step(old, "expired", at) // Incoming sweeps; use the frame time, not the deadline.
	at = at.Add(time.Millisecond)
	must(t, j.Approve(freeze(t, executed, ""), at))
	step(executed, "approved", at)
	at = at.Add(time.Millisecond)
	_, err = j.Start(executed.ID, at)
	must(t, err)
	step(executed, "started", at)
	at = at.Add(time.Millisecond)
	must(t, j.Unknown(executed.ID, "lost_reply", at))
	step(executed, "outcome_unknown", at)
	at = at.Add(time.Millisecond)
	must(t, j.SetResult(executed.ID, Result{ConfirmedBy: "read_back", Native: "github:merge:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}, at))
	step(executed, "executed", at)
	at = at.Add(time.Millisecond)
	must(t, j.Approve(freeze(t, failed, ""), at))
	step(failed, "approved", at)
	at = at.Add(time.Millisecond)
	_, err = j.Start(failed.ID, at)
	must(t, err)
	step(failed, "started", at)
	at = at.Add(time.Millisecond)
	must(t, j.SetResult(failed.ID, Result{ConfirmedBy: "reply", Error: "write_failed"}, at))
	step(failed, "failed", at)
	at = at.Add(time.Millisecond)
	must(t, j.Decline(declined.ID, "private note", at))
	step(declined, "declined", at)
	at = at.Add(time.Millisecond)
	_, err = j.Withdraw(withdrawn.ID, "", at)
	must(t, err)
	step(withdrawn, "withdrawn", at)

	snapshot := check(at)
	snapshot.Items[0].Steps[0].State = "not a journal state"
	before := check(at) // callers cannot change journal state through a snapshot
	must(t, j.Close())
	j = open(t, dir, at.Add(time.Second))
	if after := check(at.Add(time.Second)); !reflect.DeepEqual(before, after) {
		t.Fatal("replay changed the projection of committed transitions")
	}
}
