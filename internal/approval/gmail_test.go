package approval

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func newGmailParams() Object {
	return Object{"to": []any{"alice@example.test"}, "subject": "Hello", "body": "Draft <plain>"}
}

func TestGmailParams(t *testing.T) {
	for _, tc := range []struct {
		name, code string
		edit       func(Object)
	}{
		{"empty to", "invalid", func(p Object) { p["to"] = []any{} }},
		{"scalar to", "invalid", func(p Object) { p["to"] = "a@example.test" }},
		{"null cc", "invalid", func(p Object) { p["cc"] = nil }},
		{"list element", "invalid", func(p Object) { p["bcc"] = []any{int64(1)} }},
		{"display name", "invalid", func(p Object) { p["to"] = []any{"A <a@example.test>"} }},
		{"unicode address", "invalid", func(p Object) { p["to"] = []any{"é@example.test"} }},
		{"duplicate", "invalid", func(p Object) { p["bcc"] = []any{"Alice@EXAMPLE.TEST"} }},
		{"combined limit", "recipient_limit", func(p Object) { p["cc"] = make([]any, 20) }},
		{"long subject", "too_long", func(p Object) { p["subject"] = strings.Repeat("é", 251) }},
		{"long body", "too_long", func(p Object) { p["body"] = strings.Repeat("🌍", 20001) }},
		{"header injection", "invalid", func(p Object) { p["subject"] = "Hello\r\nBcc: injected@example.test" }},
		{"body NUL", "invalid", func(p Object) { p["body"] = "abc\x00def" }},
		{"reply subject", "invalid", func(p Object) { p["thread_id"] = "fa" }},
		{"reply ID without thread", "invalid", func(p Object) { p["in_reply_to"] = "fa" }},
		{"unsafe thread path", "invalid", func(p Object) { delete(p, "subject"); p["thread_id"] = "../me" }},
		{"missing subject", "invalid", func(p Object) { delete(p, "subject") }},
		{"attachment", "invalid", func(p Object) { p["attachments"] = []any{} }},
		{"override sender", "invalid", func(p Object) { p["from"] = "wrong@example.test" }},
		{"HTML", "html_not_supported", func(p Object) { p["html"] = "<b>HTML</b>" }},
		{"new", "", func(Object) {}},
		{"reply", "", func(p Object) { delete(p, "subject"); p["thread_id"] = "fa" }},
		{"bounds", "", func(p Object) { p["subject"] = strings.Repeat("é", 250); p["body"] = strings.Repeat("🌍", 20000) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := newGmailParams()
			tc.edit(p)
			err := GmailSend.CheckParams(p)
			var r Refusal
			var i Invalid
			got := ""
			switch {
			case errors.As(err, &r):
				got = r.Code
			case errors.As(err, &i):
				got = "invalid"
			case err != nil:
				t.Fatal(err)
			}
			if got != tc.code {
				t.Fatalf("got %q, want %q", got, tc.code)
			}
		})
	}
}

func TestGmailCapPersistsAndApprovalIsIndividual(t *testing.T) {
	dir := t.TempDir()
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	j, err := OpenJournal(dir, at, "")
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	check(err)
	r := Request{Type: GmailSend, Agent: "fixture", Reason: "fixture", Params: newGmailParams()}
	place := GmailPlacement{Account: "owner@example.test"}
	p, err := j.AddGmail(r, PeerLabel{}, at, place)
	check(err)
	// Array params are detached just like scalar params, both into and out of the journal.
	r.Params["to"].([]any)[0] = "mutated@example.test"
	p.Params["to"].([]any)[0] = "also-mutated@example.test"
	v, _, err := j.Get(p.ID, at)
	check(err)
	if v.Params["to"].([]any)[0] != "alice@example.test" {
		t.Fatal("proposal array aliases journal")
	}
	f, err := Freeze(v.Proposal, Binding{Origin: GmailOrigin, Account: place.Account, Destination: Object{}}, "")
	check(err)
	if err := j.ApproveAll([]Frozen{f}, []byte{1}, nil, at); !errors.Is(err, ErrTransition) {
		t.Fatal("approval without a reservation succeeded")
	}
	check(j.ReserveGmailSend(f, at, 1))
	if err := j.ApproveAll([]Frozen{f}, nil, nil, at); !errors.Is(err, ErrTransition) {
		t.Fatal("approval without an assertion succeeded")
	}
	if err := j.ApproveAll([]Frozen{f, f}, []byte{1}, []byte{2}, at); !errors.Is(err, ErrTransition) {
		t.Fatal("Gmail joined batch")
	}
	if GmailSend.WindowEligible() {
		t.Fatal("Gmail eligible for window")
	}
	check(j.Close())
	j, err = OpenJournal(dir, at.Add(time.Minute), "")
	check(err)
	defer j.Close()
	if err := j.ReserveGmailSend(f, at.Add(time.Minute), 1); err != (Refusal{Code: "rate_limited"}) {
		t.Fatalf("cap after restart: %v", err)
	}
	check(j.ReserveGmailSend(f, at.Add(time.Hour), 1))
}

func TestGmailRecordProjection(t *testing.T) {
	person, err := newID("act", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	who := SignalIdentity{Person: person, Handle: "fixture"}
	for _, reply := range []bool{false, true} {
		p := newGmailParams()
		placement := &GmailPlacement{Account: "owner@example.test", Owner: reply}
		wantSubject, level := "signal:actor:"+who.Person, "owner+agents"
		if reply {
			delete(p, "subject")
			p["thread_id"] = "ab"
			placement.Parent, placement.Latest = "a1", "a1"
			wantSubject, level = "gmail:fixture:thread:ab", "owner"
		}
		s := &proposalState{View: View{Proposal: Proposal{Request: Request{Type: GmailSend, Params: p, Agent: "fixture", Reason: "fixture"}, Gmail: placement}}}
		for _, e := range []frame{
			{Kind: "proposed"}, {Kind: "approved", Frozen: &Frozen{Params: p, Binding: Binding{Origin: GmailOrigin, Account: placement.Account, Destination: placement.Destination(p)}}},
			{Kind: "executed", Result: &Result{Text: "Sent through Gmail.", Native: "gmail:message:a3", ConfirmedBy: "read_back"}},
		} {
			e.GmailDispatch = &GmailDispatch{"12345", "<opaque@example.test>"}
			b, err := record("fixture", &e, s, who)
			if err != nil {
				t.Fatal(err)
			}
			o, err := ParseObject(b)
			if err != nil {
				t.Fatal(err)
			}
			if o["subject"] != wantSubject || o["sealed"].(Object)["level"] != level || o["metadata"].(Object)["params"] != nil || strings.Contains(string(b), "opaque@example.test") || strings.Contains(string(b), "12345") {
				t.Fatal("incorrect projection or local operation marker leaked")
			}
		}
	}
}
