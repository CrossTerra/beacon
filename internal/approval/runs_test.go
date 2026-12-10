package approval

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash/crc32"
	"math"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestRunSpendValidationOnRecordAndReplay(t *testing.T) {
	for _, tc := range []struct {
		name, diskCost string
		kind           RunnerKind
		cost           float64
	}{
		{"negative", "-1", RunnerFinished, -1},
		{"NaN", "NaN", RunnerFinished, math.NaN()},
		{"infinite", "1e309", RunnerFinished, math.Inf(1)},
		{"over ceiling", "1000001", RunnerFailed, MaxRunSpendUSD + 1},
		{"not terminal", "1", RunnerWorking, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := scratch(t)
			j := open(t, dir, t0)
			p := put(t, j, runRequest())
			must(t, j.ApproveAll([]Frozen{freeze(t, p, "")}, []byte("fixture-assertion"), nil, t0))
			_, err := j.StartAsserted(p.ID, t0)
			must(t, err)
			_, err = j.ClaimRunDispatch(p.ID, 42, t0)
			must(t, err)
			must(t, j.SetResult(p.ID, Result{ConfirmedBy: "reply"}, t0))
			event := RunnerEvent{Kind: tc.kind, SpendUSD: tc.cost}
			switch event.Kind {
			case RunnerFinished:
				event.Text = "fixture report"
			case RunnerFailed:
				event.Error = "interrupted"
			}
			if err := j.RecordRunner(p.ID, event, t0); err != Invalid("/runner/spend_usd") {
				t.Fatalf("recording spend: got %v", err)
			}

			// Write a checksummed frame without json.Marshal, which cannot encode NaN or infinity.
			body := fmt.Appendf(nil, `{"kind":%q,"id":%q,"seq":%d,"nonce":%q,"at":%d,"runner":{"kind":%q,"text":%q,"error":%q,"spend_usd":%s}}`,
				event.Kind, p.ID, j.lastSeq+1, nonce(), t0.UnixMilli(), event.Kind, event.Text, event.Error, tc.diskCost)
			n := uint32(len(body))
			entry := binary.BigEndian.AppendUint32([]byte(magic), n)
			entry = binary.BigEndian.AppendUint32(entry, ^n)
			entry = append(entry, body...)
			entry = binary.BigEndian.AppendUint32(entry, crc32.ChecksumIEEE(body))
			_, err = j.file.Write(entry)
			must(t, err)
			must(t, j.Close())
			replayed, err := OpenJournal(dir, t0, "")
			if err == nil {
				must(t, replayed.Close())
			}
			if !errors.Is(err, ErrCorrupt) {
				t.Fatalf("replaying spend: got %v, want %v", err, ErrCorrupt)
			}
		})
	}
}

func TestRunPermitAndLifecycleReplay(t *testing.T) {
	dir := scratch(t)
	j, err := OpenJournal(dir, t0, "")
	must(t, err)
	t.Cleanup(func() { j.Close() })
	start := func() string {
		p, err := j.Add(Request{Type: Run, Agent: "fixture", Reason: "fixture", Params: Object{
			"checkout": "repo", "prompt": "fixture", "model": "test/model",
		}}, PeerLabel{}, t0)
		must(t, err)
		f, err := Freeze(p, Binding{Account: "linux:user:fixture", Destination: Object{"checkout_id": "vol:1/inode:2", "branch": "main"}}, "")
		must(t, err)
		must(t, j.ApproveAll([]Frozen{f}, []byte("fixture-asserted"), nil, t0))
		_, err = j.StartAsserted(p.ID, t0)
		must(t, err)
		return p.ID
	}
	unreleased, uncertain, launched, lostReply := start(), start(), start(), start()
	if j.ClaimDispatch(uncertain) {
		t.Fatal("a run used the provider's non-durable claim")
	}
	for _, id := range []string{uncertain, launched, lostReply} {
		permit, err := j.ClaimRunDispatch(id, 42, t0)
		must(t, err)
		if _, err := j.ClaimRunDispatch(id, 43, t0); !errors.Is(err, ErrTransition) {
			t.Fatalf("second permit: %v", err)
		}
		journal, err := os.ReadFile(filepath.Join(dir, journalName))
		must(t, err)
		if bytes.Contains(journal, []byte(permit)) {
			t.Fatal("the unreleased receipt preimage entered the journal")
		}
		if id == lostReply || id == uncertain {
			v, _, err := j.Get(id, t0)
			must(t, err)
			must(t, os.MkdirAll(filepath.Join(dir, "runs", v.RunnerID), 0o700))
			if id == uncertain {
				// Public commitment bytes are not a receipt for this run.
				permit = hex.EncodeToString(j.states[id].runCommitment[:16])
			}
			must(t, PersistRunExec(dir, v.RunnerID, 42, permit))
		}
	}
	if err := j.RecordRunner(uncertain, RunnerEvent{Kind: RunnerFinished, Text: "report"}, t0); !errors.Is(err, ErrTransition) {
		t.Fatalf("report before confirmed launch: %v", err)
	}
	must(t, j.SetResult(launched, Result{ConfirmedBy: "reply"}, t0))
	if err := j.RecordRunner(launched, RunnerEvent{Kind: RunnerClosed}, t0); !errors.Is(err, ErrTransition) {
		t.Fatalf("closed without outcome: %v", err)
	}
	must(t, j.RecordRunner(launched, RunnerEvent{Kind: RunnerWorking}, t0))
	must(t, j.Close())
	at := t0.Add(time.Second)
	j, err = OpenJournal(dir, at, "")
	must(t, err)
	must(t, j.RecoverRuns(at, nil))
	for id, want := range map[string]string{unreleased: "failed", uncertain: "outcome_unknown", launched: "executed", lostReply: "executed"} {
		v, _, err := j.Get(id, at)
		must(t, err)
		if v.Status != want || j.MayDispatch(id) {
			t.Fatalf("recovered %s, want %s and no dispatch", v.Status, want)
		}
		if (id == launched || id == lostReply) && (v.RunnerState != RunnerClosed || v.RunOutcome.Error != "interrupted") {
			t.Fatalf("recovered runner: %+v", v.RunOutcome)
		}
		if id == lostReply && (v.Outcome == nil || v.Outcome.ConfirmedBy != "read_back") {
			t.Fatal("the durable receipt did not settle the lost reply by read-back")
		}
	}
	if err := j.RecordRunner(launched, RunnerEvent{Kind: RunnerWorking}, at); !errors.Is(err, ErrTransition) {
		t.Fatalf("changed a closed run: %v", err)
	}
	snapshot, err := j.Incoming(at)
	must(t, err)
	for _, item := range snapshot.Items {
		if item.ID == lostReply {
			if row := item.Run; row == nil || row.Running() || !row.LaunchedAt.Equal(t0) || !row.At.Equal(at) {
				t.Fatalf("incorrect recovered run summary: %+v", row)
			}
			return
		}
	}
	t.Fatal("missing recovered run in Incoming")
}

func TestIncomingRunSummariesUseRecordedLifecycle(t *testing.T) {
	dir := scratch(t)
	j := open(t, dir, t0)
	at := func(ms int) time.Time { return t0.Add(time.Duration(ms) * time.Millisecond) }
	check := func(wantActive, wantPast []RunSummary) {
		t.Helper()
		snapshot, err := j.Incoming(t0)
		must(t, err)
		got := make(map[string]RunSummary)
		for _, item := range snapshot.Items {
			if item.Run != nil {
				got[item.ID] = *item.Run
			}
		}
		if len(got) != len(wantActive)+len(wantPast) {
			t.Fatalf("got %+v, want active %+v and past %+v", got, wantActive, wantPast)
		}
		for i, rows := range [][]RunSummary{wantActive, wantPast} {
			for _, want := range rows {
				row, ok := got[want.ID]
				if !ok || row.Running() != (i == 0) {
					t.Fatalf("missing or misclassified run %s: %+v", want.ID, row)
				}
				row.seq, row.order = 0, 0 // Sequence orders the homepage, not this lifecycle check.
				if row != want {
					t.Fatalf("got %+v, want %+v", row, want)
				}
			}
		}
	}
	check(nil, nil)
	propose := func(checkout string) Proposal {
		r := runRequest()
		r.Params["checkout"] = checkout
		return put(t, j, r)
	}
	approve := func(p Proposal) {
		t.Helper()
		must(t, j.ApproveAll([]Frozen{freeze(t, p, "chosen/model")}, []byte("fixture-assertion"), nil, t0))
	}
	begin := func(checkout string) Proposal {
		t.Helper()
		p := propose(checkout)
		approve(p)
		_, err := j.StartAsserted(p.ID, t0)
		must(t, err)
		return p
	}
	permit := func(p Proposal) {
		t.Helper()
		_, err := j.ClaimRunDispatch(p.ID, 42, t0)
		must(t, err)
	}
	summary := func(p Proposal, state string, ms, launchMS int) RunSummary {
		row := RunSummary{ID: p.ID, RunnerID: p.RunnerID, Checkout: text(p.Params, "checkout"), Model: "chosen/model", State: state, At: at(ms)}
		if launchMS >= 0 {
			row.LaunchedAt = at(launchMS)
		}
		return row
	}

	propose("pending")
	approve(propose("only-approved"))
	must(t, j.Decline(propose("declined").ID, "", t0))
	noReply := begin("no-reply")
	permit(noReply)
	unknown := begin("unknown")
	permit(unknown)
	finished, failed, launchFailed, running := begin("finished"), begin("failed"), begin("launch-failed"), begin("active")
	for _, p := range []Proposal{finished, failed, running} {
		permit(p)
	}
	merge := put(t, j, mergeRequest())
	must(t, j.Approve(freeze(t, merge, ""), t0))
	_, err := j.Start(merge.ID, t0)
	must(t, err)
	must(t, j.Unknown(merge.ID, "fixture", t0))
	check(nil, nil) // not even a durable permit counts as a confirmed launch

	confirmed := Result{ConfirmedBy: "reply"}
	must(t, j.SetResult(running.ID, confirmed, at(1)))
	check([]RunSummary{summary(running, "executed", 1, 1)}, nil)
	for i, event := range []RunnerEvent{{Kind: RunnerWorking}, {Kind: RunnerWaiting, Text: "question"}, {Kind: RunnerStalled, Text: "detail"}} {
		ms := i + 2
		must(t, j.RecordRunner(running.ID, event, at(ms)))
		check([]RunSummary{summary(running, string(event.Kind), ms, 1)}, nil)
	}
	active := []RunSummary{summary(running, string(RunnerStalled), 4, 1)}

	for _, p := range []Proposal{finished, failed} {
		must(t, j.SetResult(p.ID, confirmed, at(5)))
	}
	must(t, j.RecordRunner(failed.ID, RunnerEvent{Kind: RunnerFailed, Error: "exit_failed", Text: "private error"}, at(6)))
	must(t, j.RecordRunner(finished.ID, RunnerEvent{Kind: RunnerFinished, Text: "private report", SpendUSD: 0.125}, at(6)))
	must(t, j.Unknown(unknown.ID, "launch_unconfirmed", at(8)))
	must(t, j.FailUnclaimed(launchFailed.ID, Result{ConfirmedBy: "pre_dispatch", Error: "checkout_changed"}, at(7)))
	past := []RunSummary{
		summary(unknown, "outcome_unknown", 8, -1), summary(launchFailed, "failed", 7, -1),
		summary(finished, string(RunnerFinished), 6, 5), summary(failed, string(RunnerFailed), 6, 5),
	}
	past[2].SpendUSD = 0.125
	check(active, past)
	must(t, j.RecordRunner(finished.ID, RunnerEvent{Kind: RunnerClosed}, at(9)))
	must(t, j.RecordRunner(failed.ID, RunnerEvent{Kind: RunnerClosed}, at(10)))
	check(active, past)

	must(t, j.Close())
	j = open(t, dir, at(11))
	must(t, j.RecoverRuns(at(11), nil)) // a fixture sweep has no processes to clean up
	check(nil, append([]RunSummary{summary(running, string(RunnerFailed), 11, 1), summary(noReply, "outcome_unknown", 11, -1)}, past...))
}
