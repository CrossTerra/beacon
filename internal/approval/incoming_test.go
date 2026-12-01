package approval

import (
	"crypto/sha256"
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

func TestIncomingProjectsApproveAllWithoutWindowItems(t *testing.T) {
	dir := scratch(t)
	j := open(t, dir, t0)
	const vault = "fixture vault"
	must(t, EnrollPasskey(dir, 0, t0, []byte(vault), func([]byte) error { return nil }, func() error { return nil }))
	merge := put(t, j, mergeRequest())
	run := put(t, j, runRequest())
	at := t0.Add(1250 * time.Millisecond)
	items := []Frozen{freeze(t, merge, ""), freeze(t, run, "")}
	must(t, j.ApproveWindow(items, []byte("cred"), make([]byte, 32), at, NewWindowGrant(at), nil,
		WindowGuard{VaultHash: sha256.Sum256([]byte(vault)), Changed: func() WindowEnd { return "" }}))
	endAt := at.Add(time.Second)
	must(t, j.LockWindows(endAt))
	assert := func(s IncomingSnapshot, state string, stateAt time.Time, seq int64) {
		t.Helper()
		if len(s.Items) != 2 || s.LastSeq != seq {
			t.Fatalf("got %d feed items at sequence %d", len(s.Items), s.LastSeq)
		}
		for i, item := range s.Items {
			steps := []IncomingStep{{"pending", t0}, {"approved", at}}
			if state != "approved" {
				steps = append(steps, IncomingStep{state, stateAt})
			}
			if item.ID != items[i].ID || item.Changed != steps[len(steps)-1] || !reflect.DeepEqual(item.Steps, steps) || item.Run != nil {
				t.Fatalf("wrong lifecycle for item %d: %+v", i, item)
			}
		}
	}
	snapshot, err := j.Incoming(endAt)
	must(t, err)
	assert(snapshot, "approved", at, 6) // two proposals, opening, two approvals, end; commit marker is not a record
	for i, item := range snapshot.Items {
		if item.Seq != int64(4+i) {
			t.Fatalf("window end changed the proposal sequence: %+v", item)
		}
	}
	must(t, j.Close())
	restartAt := endAt.Add(time.Second)
	j = open(t, dir, restartAt)
	snapshot, err = j.Incoming(restartAt)
	must(t, err)
	assert(snapshot, "expired", restartAt, 8) // replay retains the approval step, then expires the unstarted approvals
}
