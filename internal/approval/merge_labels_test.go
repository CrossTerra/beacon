package approval

import (
	"bytes"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

func TestMergeLabelSidecarDoesNotChangeJournalOrRecords(t *testing.T) {
	dir := scratch(t)
	j := open(t, dir, t0)
	p := put(t, j, mergeRequest())
	path := filepath.Join(dir, "journal.log")
	journalBefore, err := os.ReadFile(path)
	must(t, err)
	freezeBefore := freeze(t, p, "")
	e := j.queue[len(j.queue)-1]
	who := SignalIdentity{Person: "act_01m6a6ft00e81840g2081040g3", Handle: "fixture"}
	recordBefore, err := record(j.ID(), e, j.states[p.ID], who)
	must(t, err)
	store := j.OpenMergeLabels()
	if len(store.Snapshot().Entries) != 0 {
		t.Fatal("missing sidecar showed labels")
	}
	l := MergeLabel{Head: text(p.Params, "head"), State: MergeLabelReady,
		MergeDisplay: MergeDisplay{Title: "outside every record", Author: "octo-cat"}}
	store.Save(&MergeLabelSnapshot{Entries: map[string]MergeLabel{p.ID: l, "not-in-journal": l}}, t0)
	if entries := store.Snapshot().Entries; len(entries) != 1 || entries[p.ID] != l {
		t.Fatalf("sidecar did not prune unrelated IDs: %+v", entries)
	}
	view, _, err := j.Get(p.ID, t0)
	must(t, err)
	if !reflect.DeepEqual(freezeBefore, freeze(t, view.Proposal, "")) || view.MergeLabel != nil || view.Version != p.Version {
		t.Fatal("label entered the proposal or changed the frozen approval")
	}
	journalAfter, err := os.ReadFile(path)
	must(t, err)
	recordAfter, err := record(j.ID(), e, j.states[p.ID], who)
	must(t, err)
	if !bytes.Equal(journalBefore, journalAfter) || !bytes.Equal(recordBefore, recordAfter) {
		t.Fatal("label changed frame bytes or the Signal record")
	}
	labelPath := filepath.Join(dir, mergeLabelsFile)
	_, err = CheckPrivate(labelPath, 0o600)
	must(t, err)
	must(t, j.Close())
	j = open(t, dir, t0.Add(time.Second))
	loaded := j.OpenMergeLabels().Snapshot()
	if loaded.Entries[p.ID] != l || len(j.MergeLabelCandidates(t0.Add(time.Second))) != 1 {
		t.Fatal("restart lost the sidecar or pending proposal")
	}
	assertLabel := func(want string) {
		t.Helper()
		snap, err := j.Incoming(t0.Add(time.Second))
		must(t, err)
		loaded.Apply(&snap.Items[0], t0.Add(time.Second))
		if snap.Items[0].Merge.Title != want {
			t.Fatalf("unexpected joined title: %q", snap.Items[0].Merge.Title)
		}
	}
	assertLabel(l.Title)
	l.Head = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	loaded.Entries = map[string]MergeLabel{p.ID: l}
	assertLabel("")
	must(t, j.Close())
	must(t, os.WriteFile(labelPath, []byte(`{broken`), 0o600))
	j = open(t, dir, t0.Add(time.Second))
	if len(j.OpenMergeLabels().Snapshot().Entries) != 0 {
		t.Fatal("corrupt sidecar showed labels")
	}
	must(t, j.Approve(freezeBefore, t0.Add(time.Second)))
	must(t, os.Remove(labelPath))
	must(t, os.Symlink(path, labelPath))
	if len(j.OpenMergeLabels().Snapshot().Entries) != 0 {
		t.Fatal("unreadable sidecar showed labels")
	}
	_, _, err = j.Get(p.ID, t0.Add(time.Second))
	must(t, err)
}

func TestMergeLabelSidecarCapKeepsPendingAndRecentHistory(t *testing.T) {
	// Use committed-state fixtures rather than synchronizing a thousand frames.
	j := &Journal{dir: t.TempDir(), states: make(map[string]*proposalState)}
	store := j.OpenMergeLabels()
	data := MergeLabelSnapshot{Entries: make(map[string]MergeLabel)}
	for i := range maxMergeLabels + 20 {
		id := time.Unix(int64(i), 0).UTC().Format(time.RFC3339)
		p := Proposal{Request: mergeRequest(), ID: id, ExpiresAt: t0.Add(time.Hour)}
		if i == 0 {
			p.Status = "pending"
		}
		j.states[id] = &proposalState{View: View{Proposal: p}, order: i}
		data.Entries[id] = MergeLabel{Head: text(p.Params, "head"), State: MergeLabelMoved}
	}
	store.Save(&data, t0)
	entries := store.Snapshot().Entries
	if len(entries) != maxMergeLabels || entries[time.Unix(0, 0).UTC().Format(time.RFC3339)].State != MergeLabelMoved ||
		entries[time.Unix(1, 0).UTC().Format(time.RFC3339)].State != "" {
		t.Fatal("sidecar cap did not prioritize pending and newer history")
	}
}
