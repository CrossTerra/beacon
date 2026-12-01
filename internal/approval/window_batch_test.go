package approval

import (
	"bytes"
	"crypto/sha256"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func windowTestBytes(t *testing.T, j *Journal) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(j.dir, journalName))
	must(t, err)
	return b
}

func windowTestRun(t *testing.T, j *Journal, at time.Time, checkout string) (Proposal, Frozen) {
	t.Helper()
	p, err := j.Add(Request{Type: Run, Agent: "fixture", Reason: "fixture", Params: Object{
		"checkout": "fixture", "prompt": "fixture", "model": "provider/model",
	}}, PeerLabel{}, at)
	must(t, err)
	f, err := Freeze(p, Binding{Account: "local:fixture", Destination: Object{"checkout_id": checkout, "branch": "main"}}, "")
	must(t, err)
	return p, f
}

func TestApproveWindowRejectsWithoutWriting(t *testing.T) {
	for _, name := range []string{"inactive enrollment", "no credential", "bad challenge", "empty checkout", "duplicate checkout",
		"edited model", "wrong evidence", "stale version", "bad proposal id", "missing proposal", "decided proposal", "future proposal",
		"expired proposal", "duplicate proposal", "over cap", "wrong scope", "malformed deadline", "elapsed deadline", "overlong deadline", "bad frame nonce"} {
		t.Run(name, func(t *testing.T) {
			j := open(t, scratch(t), t0)
			const vault = "fixture vault"
			if name != "inactive enrollment" {
				must(t, EnrollPasskey(j.dir, 0, t0, []byte(vault), func([]byte) error { return nil }, func() error { return nil }))
			}
			proposed := t0
			if name == "future proposal" {
				proposed = t0.Add(time.Second)
			} else if name == "expired proposal" {
				proposed = t0.Add(-Lifetime)
			}
			p, f := windowTestRun(t, j, proposed, "checkout-a")
			cred, challenge := []byte("cred"), make([]byte, 32)
			g := NewWindowGrant(t0)
			items := []Frozen{f}
			switch name {
			case "no credential":
				cred = nil
			case "bad challenge":
				challenge = challenge[:31]
			case "empty checkout":
				f.Destination["checkout_id"] = ""
			case "duplicate checkout":
				_, second := windowTestRun(t, j, t0, "checkout-a")
				items = append(items, second)
			case "edited model":
				var err error
				items[0], err = Freeze(p, f.Binding, "provider/other")
				must(t, err)
			case "wrong evidence":
				items[0].MergeEvidence = MergeEvidenceJobs
			case "stale version":
				items[0].Version++
			case "bad proposal id":
				items[0].ID = "invalid"
			case "missing proposal":
				ids, err := newID("apr", t0)
				must(t, err)
				items[0].ID = ids
			case "decided proposal":
				must(t, j.Decline(p.ID, "", t0))
			case "duplicate proposal":
				items = append(items, f)
			case "over cap":
				items = make([]Frozen, ApproveAllLimit+1)
			case "wrong scope":
				g.Scope = "type"
			case "malformed deadline":
				g.NotAfter = "invalid"
			case "elapsed deadline":
				g.NotAfter = timestamp(t0)
			case "overlong deadline":
				g.NotAfter = timestamp(t0.Add(WindowLifetime + time.Millisecond))
			case "bad frame nonce":
				j.hooks.nonce = func() string { return "invalid" }
			}
			before := windowTestBytes(t, j)
			err := j.ApproveWindow(items, cred, challenge, t0, g, nil,
				WindowGuard{VaultHash: sha256.Sum256([]byte(vault)), Changed: func() WindowEnd { return "" }})
			if err == nil || name == "empty checkout" && err != ErrStale || !j.healthy() || j.window != nil || !bytes.Equal(before, windowTestBytes(t, j)) {
				t.Fatalf("invalid approval was not refused without writing: %v", err)
			}
		})
	}
}

func TestWindowBatchWriterAndReplayRejectMalformedFrames(t *testing.T) {
	j := open(t, scratch(t), t0)
	destroyed := false
	openFixtureWindow(t, j, t0, func() { destroyed = true })
	_, a := windowTestRun(t, j, t0, "checkout-a")
	_, b := windowTestRun(t, j, t0, "checkout-b")
	window := j.window
	before := windowTestBytes(t, j)
	type batch struct {
		marker frame
		parts  []frame
	}
	for _, tc := range []struct {
		name   string
		mutate func(*batch)
	}{
		{"marker kind", func(b *batch) { b.marker.Kind = "approved_commit" }},
		{"marker sequence", func(b *batch) { b.marker.Seq++ }},
		{"missing parts", func(b *batch) { b.parts = nil }},
		{"too many parts", func(b *batch) { b.parts = make([]frame, maxWindowParts+1) }},
		{"unmarked part", func(b *batch) { b.parts[2].WindowPart = false }},
		{"part sequence", func(b *batch) { b.parts[2].Seq++ }},
		{"part time", func(b *batch) { b.parts[2].At++ }},
		{"part nonce", func(b *batch) { b.parts[2].Nonce = "invalid" }},
		{"replacement kind", func(b *batch) { b.parts[0].Kind = "approved" }},
		{"replacement id", func(b *batch) { b.parts[0].ID = b.parts[2].ID }},
		{"replacement payload", func(b *batch) { b.parts[0].Window = b.parts[1].Window }},
		{"replacement target", func(b *batch) { b.parts[0].WindowSeq++ }},
		{"replacement reason", func(b *batch) { b.parts[0].Reason = string(WindowLocked) }},
		{"replacement without opening", func(b *batch) { b.parts = b.parts[:1]; b.marker.Seq = b.parts[0].Seq }},
		{"opening kind", func(b *batch) { b.parts[1].Kind = "window_ended" }},
		{"opening id", func(b *batch) { b.parts[1].ID = b.parts[2].ID }},
		{"opening target", func(b *batch) { b.parts[1].WindowSeq = 1 }},
		{"opening payload", func(b *batch) { b.parts[1].Window = nil }},
		{"opening salt", func(b *batch) { b.parts[1].Window.Salt = "invalid" }},
		{"opening list absent", func(b *batch) { b.parts[1].Window.Approved = nil }},
		{"opening count", func(b *batch) { b.parts[1].Window.Approved = b.parts[1].Window.Approved[:1] }},
		{"approval kind", func(b *batch) { b.parts[2].Kind = "declined" }},
		{"approval window payload", func(b *batch) { b.parts[2].Window = b.parts[1].Window }},
		{"approval window target", func(b *batch) { b.parts[2].WindowSeq = 1 }},
		{"approval runner event", func(b *batch) { b.parts[2].Runner = &RunnerEvent{} }},
		{"missing frozen approval", func(b *batch) { b.parts[2].Frozen = nil }},
		{"mismatched frozen id", func(b *batch) { b.parts[2].Frozen.ID = b.parts[3].ID }},
		{"mismatched credential", func(b *batch) { b.parts[2].CredentialID = []byte("other") }},
		{"unexpected batch challenge", func(b *batch) { b.parts[2].BatchChallenge = []byte("other") }},
		{"mismatched listed hash", func(b *batch) { b.parts[1].Window.Approved[0].Hash = b.parts[3].Frozen.Hash }},
		{"mismatched list order", func(b *batch) { list := b.parts[1].Window.Approved; list[0], list[1] = list[1], list[0] }},
		{"run original model", func(b *batch) { b.parts[2].Frozen.OriginalModel = "provider/model" }},
		{"run changed model", func(b *batch) { b.parts[2].Frozen.Params = Object{"model": "provider/other"} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cred := []byte("cred")
			approvals, err := j.approvalFrames([]Frozen{a, b}, cred, nil, t0, true)
			must(t, err)
			opening := windowOpening{WindowGrant: NewWindowGrant(t0), Salt: nonce(), Approved: []windowApproval{{a.ID, a.Hash}, {b.ID, b.Hash}}}
			parts := append([]frame{j.windowEnd(WindowReplaced), {Kind: "window_opened", Window: &opening, CredentialID: cred, BatchChallenge: make([]byte, 32)}}, approvals...)
			for i := range parts {
				parts[i].WindowPart = true
			}
			j.stampBatch(parts, t0)
			marker := frame{Kind: "window_commit", Seq: j.lastSeq + int64(len(parts))}
			if _, ok := j.validateWindowBatch(parts, marker); !ok {
				t.Fatal("invalid fixture")
			}
			bat := batch{marker, parts}
			tc.mutate(&bat)
			if err := j.writeWindowBatch(bat.parts, bat.marker); err != ErrStale || !bytes.Equal(before, windowTestBytes(t, j)) || !j.healthy() {
				t.Fatalf("writer did not reject before append: %v", err)
			}
			if j.foldWindowBatch(bat.parts, bat.marker) || destroyed || j.window != window || j.states[a.ID].Status != "pending" || j.states[b.ID].Status != "pending" {
				t.Fatal("replay applied invalid batch")
			}
		})
	}
}

func TestWindowRecordBodyLimit(t *testing.T) {
	for _, e := range []frame{
		{Kind: "window_opened", Seq: 1, Nonce: nonce(), Window: &windowOpening{WindowGrant: NewWindowGrant(t0), Salt: strings.Repeat("a", maxRecord)}},
		{Kind: "window_ended", Seq: 2, WindowSeq: 1, Reason: strings.Repeat("a", maxRecord)},
	} {
		id, err := newID("jrn", t0)
		must(t, err)
		if b, err := record(id, &e, nil, who); b != nil || err != Invalid("/body") {
			t.Fatalf("%s: got %d bytes, %v", e.Kind, len(b), err)
		}
	}
}
