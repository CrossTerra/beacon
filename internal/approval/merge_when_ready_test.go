package approval

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

var passMergeGates = MergeGates{"head_verified", "checks_passed_or_skipped", "no_changes_requested", "bugbot_check_successful", "no_unresolved_bugbot_threads", "clean"}

func waitingMergeRequest() Request {
	r := mergeRequest()
	r.Params["when_ready"] = true
	return r
}

func TestMergeDeadlineAndApprovalBinding(t *testing.T) {
	j := open(t, scratch(t), t0)
	for _, tc := range []struct {
		name     string
		deadline any
		want     time.Duration
	}{
		{"default", nil, 6 * time.Hour}, {"at maximum", timestamp(t0.Add(Lifetime)), Lifetime},
		{"whole seconds", t0.Add(time.Hour).Format(time.RFC3339), time.Hour},
		{"over", timestamp(t0.Add(Lifetime + time.Millisecond)), 0}, {"past", timestamp(t0), 0},
		{"non UTC", "2026-11-20T17:00:00-01:00", 0}, {"not a date", true, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := waitingMergeRequest()
			if tc.deadline != nil {
				r.Params["deadline"] = tc.deadline
			}
			p, err := j.Add(r, PeerLabel{}, t0)
			if tc.want == 0 {
				if !errors.Is(err, Invalid("/params/deadline")) {
					t.Fatalf("accepted invalid deadline: %v", err)
				}
				return
			}
			must(t, err)
			if p.ExpiresAt.Sub(t0) != tc.want || !p.ExpiresAt.Equal(p.MergeDeadline()) || p.BatchEligible() || !p.WindowEligible() {
				t.Fatal("default or eligibility changed", p)
			}
			f := freeze(t, p, "")
			if want := timestamp(t0.Add(tc.want)); p.Params["deadline"] != want || f.Params["deadline"] != want {
				t.Fatalf("deadline was not normalized before hashing: proposal %q, frozen %q", p.Params["deadline"], f.Params["deadline"])
			}
			mutated := f
			mutated.Params = cloneParams(f.Params)
			mutated.Params["deadline"] = timestamp(t0.Add(30 * time.Minute))
			if j.ApproveAll([]Frozen{mutated}, []byte("credential"), nil, t0) == nil || j.Approve(f, t0) == nil {
				t.Fatal("authorized mutated parameters or no assertion")
			}
		})
	}
}

func TestReplayDeferredMergeDeadline(t *testing.T) {
	at := iso(t, "2026-12-06T12:00:00.000Z")
	expires := at.Add(6 * time.Hour)
	for _, tc := range []struct {
		name, deadline string
		wantErr        error
	}{
		{"milliseconds", "2026-12-06T18:00:00.000Z", nil},
		{"whole seconds", "2026-12-06T18:00:00Z", ErrCorrupt},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := scratch(t)
			j := open(t, dir, at)
			r := waitingMergeRequest()
			r.Params["repo"], r.Params["deadline"] = "example/beacon", tc.deadline
			p := Proposal{Request: r, ID: "apr_01m7wyd4m0f858m2ga1850m2ga", Salt: nonce(),
				ProposedAt: at, ExpiresAt: expires, Status: "pending", Version: 1, SignalLocalOnly: true}
			hash, err := paramsDigest(p.Type, p.Params, p.Salt)
			must(t, err)
			p.ParamsHash = hash
			// Write a complete frame with a matching hash, bypassing normalization at intake.
			must(t, appendFrame(j.file, frame{Kind: "proposed", ID: p.ID, At: at.UnixMilli(), Seq: 1, Nonce: nonce(), Proposal: &p}))
			must(t, j.Close())

			path := filepath.Join(dir, journalName)
			before, err := os.ReadFile(path)
			must(t, err)
			reopened, err := OpenJournal(dir, at, "")
			if reopened != nil {
				t.Cleanup(func() { reopened.Close() })
			}
			if !errors.Is(err, tc.wantErr) || (reopened != nil) != (tc.wantErr == nil) {
				t.Fatalf("journal reopened: %t, error: %v, want error: %v", reopened != nil, err, tc.wantErr)
			}
			if reopened != nil {
				v := status(t, reopened, p.ID, at, "pending")
				if v.Params["deadline"] != tc.deadline || v.ParamsHash != hash {
					t.Fatal("replay changed the stored deadline or hash")
				}
			}
			after, err := os.ReadFile(path)
			must(t, err)
			if !bytes.Equal(before, after) {
				t.Fatal("replay rewrote the journal")
			}
		})
	}
}

func TestMergeWhenReadyWindowCoverage(t *testing.T) {
	j, seq := testWindowDispatchJournal(t)
	at := t0.Add(time.Second)
	for _, tc := range []struct {
		name          string
		optOut, valid bool
	}{
		{"eligible", false, true}, {"individual", true, false}, {"no peer evidence", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := waitingMergeRequest()
			r.ApprovalRequired = tc.optOut
			var peer PeerLabel
			if tc.name != "no peer evidence" {
				peer.Window = testProof(seq)
			}
			p, err := j.Add(r, peer, at)
			must(t, err)
			f := freeze(t, p, "")
			v, err := j.BeginWindowDispatch(f, at, func() bool { return true })
			if !tc.valid {
				if err == nil {
					t.Fatal("ineligible proposal acquired a grant")
				}
				return
			}
			must(t, err)
			if v.Status != "waiting" || v.WindowSequence != seq || j.ClaimDispatch(p.ID) {
				t.Fatal("window approval bypassed readiness")
			}
			must(t, j.ClaimReadyMerge(p.ID, f.Version, passMergeGates, at))
			if j.ClaimReadyMerge(p.ID, f.Version, passMergeGates, at) == nil || j.ClaimDispatch(p.ID) {
				t.Fatal("claim was reusable")
			}
		})
	}
}

func TestNeutralBugbotOnlyRecognizedInRecordedStarts(t *testing.T) {
	gates := passMergeGates
	gates[3] = legacyBugbotCheckNeutral
	for _, mode := range []MergeEvidence{"", MergeEvidenceBugbotRollup} {
		if gates.ReadyFor(mode) || !gates.readyRecordedStart(mode) {
			t.Fatalf("neutral evidence changed authorization or replay for %q", mode)
		}
	}
}

func TestWriteTokenBugbotEvidenceIsLocalStrictAndWhenReadyOnly(t *testing.T) {
	dir := scratch(t)
	j := open(t, dir, t0)
	j.SetSignalRecordActions([]Action{MergeWhenReadyRecords})
	ordinary := put(t, j, mergeRequest())
	binding := freeze(t, ordinary, "").Binding
	if _, err := (Resolved{Binding: binding, MergeEvidence: MergeEvidenceWriteTokenCheckRuns}).Freeze(ordinary, ""); err != Invalid("/merge_evidence") {
		t.Fatalf("an immediate merge accepted write-token evidence: %v", err)
	}
	p := put(t, j, waitingMergeRequest())
	normal := freeze(t, p, "")
	f, err := (Resolved{Binding: binding, MergeEvidence: MergeEvidenceWriteTokenCheckRuns}).Freeze(p, "")
	must(t, err)
	if f.Hash != normal.Hash || f.ParamsHash != normal.ParamsHash {
		t.Fatal("local evidence changed the Signal hashes")
	}
	for _, bugbot := range []string{BugbotCheckReview, BugbotCheckDelegated, BugbotResultNotReadable, "bugbot_check_pending", "bugbot_check_missing", "bugbot_check_not_successful", legacyBugbotCheckNeutral} {
		gates := passMergeGates
		gates[3] = bugbot
		if gates.ReadyFor(MergeEvidenceWriteTokenCheckRuns) || bugbot != legacyBugbotCheckNeutral && gates.readyRecordedStart(MergeEvidenceWriteTokenCheckRuns) {
			t.Fatalf("%s satisfied write-token evidence", bugbot)
		}
	}
	if !passMergeGates.ReadyFor(MergeEvidenceWriteTokenCheckRuns) {
		t.Fatal("a direct success did not satisfy write-token evidence")
	}
	var decoded Frozen
	b, err := json.Marshal(f)
	must(t, err)
	must(t, json.Unmarshal(b, &decoded))
	if decoded.MergeEvidence != MergeEvidenceWriteTokenCheckRuns || json.Unmarshal([]byte(`{"merge_evidence":"write_token_other"}`), &decoded) != Invalid("/merge_evidence") {
		t.Fatal("the mode did not round-trip, or an unknown mode loaded")
	}

	must(t, j.ApproveAll([]Frozen{f}, []byte("credential"), nil, t0))
	v := status(t, j, p.ID, t0, "waiting")
	if !WaitingOnWriteTokenBugbot(v) {
		t.Fatal("a wait with no Bugbot read is not shown as pending on Bugbot")
	}
	pending := passMergeGates
	pending[3] = "bugbot_check_missing"
	must(t, j.ObserveMerge(p.ID, f.Version, pending, "", t0.Add(time.Second)))
	if v = status(t, j, p.ID, t0, "waiting"); !WaitingOnWriteTokenBugbot(v) {
		t.Fatal("absent Bugbot run is not shown as pending")
	}
	// Opted-in delivery accepts the write token's direct success at the barrier.
	must(t, j.ClaimReadyMerge(p.ID, f.Version, passMergeGates, t0.Add(2*time.Second)))
	must(t, j.SetResult(p.ID, Result{ConfirmedBy: "reply", Native: "github:merge:" + strings.Repeat("e", 40)}, t0.Add(3*time.Second)))

	stopped := put(t, j, waitingMergeRequest())
	sf, err := (Resolved{Binding: binding, MergeEvidence: MergeEvidenceWriteTokenCheckRuns}).Freeze(stopped, "")
	must(t, err)
	must(t, j.ApproveAll([]Frozen{sf}, []byte("credential"), nil, t0))
	failed := passMergeGates
	failed[3] = "bugbot_check_not_successful"
	must(t, j.ObserveMerge(stopped.ID, sf.Version, failed, BugbotNotSuccessful, t0.Add(4*time.Second)))
	if v := status(t, j, stopped.ID, t0, "blocked"); v.MergeReason != BugbotNotSuccessful || WaitingOnWriteTokenBugbot(v) {
		t.Fatal("the stop reason was not recorded", v.MergeReason)
	}

	var schema recordShape
	raw, err := os.ReadFile(contractDir + "records.schema.json")
	must(t, err)
	must(t, json.Unmarshal(raw, &schema))
	var blocked, executed bool
	for _, e := range j.queue {
		wire, err := record(j.ID(), e, j.states[e.ID], who)
		must(t, err)
		obj, err := ParseObject(wire)
		must(t, err)
		if !schema.accepts(obj) {
			t.Fatalf("record does not match schema: %s", wire)
		}
		if bytes.Contains(wire, []byte(BugbotNotSuccessful)) || bytes.Contains(wire, []byte(MergeEvidenceWriteTokenCheckRuns)) {
			t.Fatalf("a local code reached Signal: %s", wire)
		}
		switch e.Kind {
		case "blocked":
			blocked = obj["metadata"].(Object)["reason"] == "gates_blocked"
		case "executed":
			note, _ := obj["sealed"].(Object)["metadata"].(Object)["evidence"].(string)
			executed = strings.Contains(note, "read with the write token")
		}
	}
	if !blocked || !executed {
		t.Fatalf("blocked reason mapped: %t; evidence note names the mode: %t", blocked, executed)
	}
	must(t, j.Close())
	j = open(t, dir, t0.Add(5*time.Second))
	if v := status(t, j, stopped.ID, t0.Add(5*time.Second), "blocked"); v.Frozen.MergeEvidence != MergeEvidenceWriteTokenCheckRuns || v.MergeReason != BugbotNotSuccessful {
		t.Fatal("replay lost the mode or reason")
	}
}

func TestProtocolMergeWhenReadyWire(t *testing.T) {
	at := iso(t, "2026-12-06T12:00:00.000Z")
	dir := scratch(t)
	hooks := journalHooks{func(prefix string, at time.Time) (string, error) {
		return "jrn_01m6a6ft00e81840g2081040g2", nil
	}, func() string { return strings.Repeat("0", 32) }, syncJournal}
	j, err := openJournal(dir, at, "", hooks)
	must(t, err)
	t.Cleanup(func() { j.Close() })
	j.SetSignalRecordActions([]Action{MergeWhenReadyRecords})
	r := waitingMergeRequest()
	r.Params["deadline"] = timestamp(at.Add(6 * time.Hour))
	p := Proposal{Request: r, ID: "apr_01m7wyd4m0f858m2ga1850m2ga", Salt: strings.Repeat("1", 32),
		ProposedAt: at, ExpiresAt: at.Add(6 * time.Hour), Status: "pending", Version: 1}
	p.ParamsHash, err = paramsDigest(Merge, p.Params, p.Salt)
	must(t, err)
	p, err = j.add(p)
	must(t, err)
	f := freeze(t, p, "")
	approve := func(f Frozen, at time.Time) {
		t.Helper()
		must(t, j.ApproveAll([]Frozen{f}, []byte("credential"), nil, at))
	}
	approve(f, at)
	gates := passMergeGates
	gates[1] = "checks_pending"
	must(t, j.ObserveMerge(p.ID, f.Version, gates, "", at.Add(time.Second)))
	// Unclean restart: the durable wait is never treated as a provider write.
	must(t, j.Close())
	j, err = openJournal(dir, at.Add(2*time.Second), "", hooks)
	must(t, err)
	v, _, err := j.Get(p.ID, at.Add(2*time.Second))
	must(t, err)
	if v.Status != "needs_reapproval" || len(j.Unknowns()) != 0 || j.ClaimDispatch(p.ID) {
		t.Fatal("replay restored dispatch authority", v.Status)
	}
	f2 := freeze(t, v.Proposal, "")
	approve(f2, at.Add(3*time.Second))
	if j.ClaimReadyMerge(p.ID, f.Version, passMergeGates, at.Add(4*time.Second)) == nil {
		t.Fatal("old grant worked after reapproval")
	}
	must(t, j.ClaimReadyMerge(p.ID, f2.Version, passMergeGates, at.Add(5*time.Second)))
	must(t, j.SetResult(p.ID, Result{ConfirmedBy: "reply", Native: "github:merge:" + strings.Repeat("e", 40)}, at.Add(6*time.Second)))
	blocked := p
	blocked.ID = "apr_01m7wyd4m0f858m2ga1850m2gb"
	blocked.ProposedAt = at.Add(7 * time.Second)
	j.SetSignalRecordActions([]Action{MergeWhenReadyRecords})
	_, err = j.add(blocked)
	must(t, err)
	f3 := freeze(t, blocked, "")
	approve(f3, blocked.ProposedAt)
	gates[1] = "check_run_failed"
	must(t, j.ObserveMerge(blocked.ID, f3.Version, gates, "gates_blocked", at.Add(8*time.Second)))

	// Append the window-backed scenario after the published format-2 rows.
	windowAt := at.Add(9 * time.Second)
	const vault = "fixture vault"
	must(t, EnrollPasskey(dir, 0, windowAt, []byte(vault), func([]byte) error { return nil }, func() error { return nil }))
	must(t, j.ApproveWindow(nil, []byte("credential"), make([]byte, 32), windowAt, NewWindowGrant(windowAt), nil,
		WindowGuard{VaultHash: sha256.Sum256([]byte(vault)), Changed: func() WindowEnd { return "" }, Bindings: map[Action]bool{Merge: true}}))
	w, err := j.Window(windowAt)
	must(t, err)
	const windowDeadline = "2026-12-06T18:00:00.123Z"
	windowed := p
	windowed.ID = "apr_01m7wyd4m0f858m2ga1850m2gc"
	windowed.ProposedAt, windowed.ExpiresAt = windowAt, iso(t, windowDeadline)
	windowed.Peer.Window = testProof(w.Sequence)
	windowed.Params = cloneParams(p.Params)
	windowed.Params["deadline"] = timestamp(windowed.ExpiresAt)
	windowed.ParamsHash, err = paramsDigest(Merge, windowed.Params, windowed.Salt)
	must(t, err)
	windowed, err = j.add(windowed)
	must(t, err)
	f4 := freeze(t, windowed, "")
	_, err = j.BeginWindowDispatch(f4, windowAt, func() bool { return true })
	must(t, err)
	must(t, j.ObserveMerge(windowed.ID, f4.Version, gates, "gates_blocked", at.Add(10*time.Second)))

	var schema recordShape
	b, err := os.ReadFile(contractDir + "records.schema.json")
	must(t, err)
	must(t, json.Unmarshal(b, &schema))
	var rows []protocolVector
	for _, e := range j.queue {
		if e.Kind == "window_opened" {
			continue // This is a window record, not a deferred merge record.
		}
		wire, err := record(j.ID(), e, j.states[e.ID], who)
		must(t, err)
		if !slices.Contains(recordFeatures(wire), "merge_when_ready_records") {
			t.Fatalf("%s omitted capability check", e.Kind)
		}
		obj, err := ParseObject(wire)
		must(t, err)
		if !schema.accepts(obj) {
			t.Fatalf("record does not match schema: %s", wire)
		}
		if e.Kind == "approved" {
			meta := obj["metadata"].(Object)
			want := "2026-12-06T18:00:00.000Z"
			if e.ID == windowed.ID {
				want = windowDeadline
				if meta["via"] != "window" || meta["window"] != recordKey(j.ID(), w.Sequence) {
					t.Fatal("window approval omitted its basis")
				}
			}
			plain := meta["deadline"]
			sealed := obj["sealed"].(Object)["metadata"].(Object)["params"].(Object)["deadline"]
			if plain != want || sealed != plain {
				t.Fatalf("wrong approval deadline: plain %q, sealed %q", plain, sealed)
			}
		}
		rows = append(rows, protocolVector{Name: e.Kind + "-" + text(obj, "key"), Input: nil, Expected: obj})
	}
	if len(rows) != 13 {
		t.Fatalf("got %d when-ready records", len(rows))
	}
	checkVectors(t, "merge-when-ready-records", rows...)
}
