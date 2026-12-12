package approval

import (
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"
)

func hubParams() Object {
	return Object{"template_id": int64(42), "name": "Weekly", "subject": "Weekly notes", "replacements": []any{Object{"find": "[HOOK]", "text": "Hello"}}}
}

func TestHubSpotParameterBounds(t *testing.T) {
	for k, values := range map[string][]any{
		"template_id":  {int64(0), int64(-1), int64(1 << 53), "123", "../123", nil},
		"name":         {"", "bad\r", "bad\x7f", strings.Repeat("🌱", 201), nil},
		"subject":      {"", "bad\n", "bad\u0085", strings.Repeat("🌱", 251), nil},
		"replacements": {nil, "text", make([]any, 11), []any{"text"}},
	} {
		for _, v := range values {
			p := hubParams()
			p[k] = v
			if HubSpotDraft.CheckParams(p) == nil {
				t.Errorf("accepted invalid %s", k)
			}
		}
		p := hubParams()
		delete(p, k)
		if HubSpotDraft.CheckParams(p) == nil {
			t.Errorf("accepted missing %s", k)
		}
	}
	for _, k := range []string{"html", "from", "to", "recipients", "lists", "send_time", "preview_text", "extra"} {
		p := hubParams()
		p[k] = "value"
		if HubSpotDraft.CheckParams(p) == nil {
			t.Errorf("accepted unexpected %s", k)
		}
	}
	for _, row := range []Object{
		{"find": "[]", "text": "x"}, {"find": "[x\ny]", "text": "x"}, {"find": "[x\ry]", "text": "x"},
		{"find": "[x]y]", "text": "x"}, {"find": "x", "text": "x"}, {"find": "[" + strings.Repeat("é", 201) + "]", "text": "x"},
		{"find": "[x]", "text": ""}, {"find": "[x]", "text": strings.Repeat("🌱", 2001)}, {"find": "[x]"}, {"text": "hello"},
		{"find": "[x]", "text": "x", "extra": true},
	} {
		p := hubParams()
		p["replacements"] = []any{row}
		if HubSpotDraft.CheckParams(p) == nil {
			t.Fatal("accepted invalid replacement")
		}
	}
	p := hubParams()
	p["replacements"] = []any{Object{"find": "[a]", "text": "A"}, Object{"find": "[a]", "text": "B"}}
	if HubSpotDraft.CheckParams(p) == nil {
		t.Fatal("accepted duplicate find")
	}
	rows := make([]any, 10)
	for i := range rows {
		rows[i] = Object{"find": "[" + strings.Repeat("é", 199) + strconv.Itoa(i) + "]", "text": strings.Repeat("🌱", 2000)}
	}
	p["replacements"], p["name"], p["subject"], p["template_id"] = rows, strings.Repeat("🌱", 200), strings.Repeat("🌱", 250), int64(maxSafeInteger)
	must(t, HubSpotDraft.CheckParams(p))
	p["replacements"], p["name"], p["subject"], p["template_id"] = []any{}, "x", "y", int64(1)
	must(t, HubSpotDraft.CheckParams(p))
}

func TestHubSpotLocalJournalCapAndRestart(t *testing.T) {
	at := time.Date(2026, 9, 1, 0, 0, 0, 0, time.UTC)
	dir := scratch(t)
	j, err := OpenJournal(dir, at, "")
	must(t, err)
	t.Cleanup(func() { _ = j.Close() })
	j.SetSignalRecordActions([]Action{HubSpotDraft}) // even internal misconfiguration must not queue records
	r := Request{Type: HubSpotDraft, Agent: "fixture", Reason: "fixture", Params: hubParams()}
	place := HubSpotPlacement{Account: "owner@example.test", Portal: 123, UpdatedAt: at.Format(time.RFC3339Nano), UIDomain: "app.hubspot.com"}
	if _, err := j.AddHubSpotDraft(r, PeerLabel{RunID: "run_01m6a6ft00e81840g2081040g3"}, at, place); err == nil {
		t.Fatal("accepted supervised run")
	}
	if _, err := j.Add(r, PeerLabel{}, at); err == nil {
		t.Fatal("accepted unpinned draft")
	}
	p, err := j.AddHubSpotDraft(r, PeerLabel{}, at, place)
	must(t, err)
	if !p.ApprovalRequired || p.BatchEligible() || p.WindowEligible() || !p.SignalLocalOnly {
		t.Fatal("unsafe eligibility")
	}
	stored := r.Params["replacements"].([]any)[0].(Object)
	stored["text"] = "mutation"
	p.Params["replacements"].([]any)[0].(Object)["text"] = "another mutation"
	v, _, err := j.Get(p.ID, at)
	must(t, err)
	if v.Params["replacements"].([]any)[0].(Object)["text"] != "Hello" {
		t.Fatal("nested journal data aliases the caller")
	}
	f, err := Freeze(v.Proposal, Binding{Origin: HubSpotOrigin, Account: place.Account, Destination: place.Destination(v.Params)}, "")
	must(t, err)
	if !errors.Is(j.ApproveAll([]Frozen{f}, []byte{1}, nil, at), ErrTransition) {
		t.Fatal("missing reservation accepted")
	}
	must(t, j.ReserveHubSpotDraft(f, at, 1))
	if !errors.Is(j.ApproveAll([]Frozen{f}, []byte{1}, make([]byte, 32), at), ErrTransition) {
		t.Fatal("batch challenge accepted")
	}
	must(t, j.ApproveAll([]Frozen{f}, []byte{1}, nil, at))
	_, err = j.StartAsserted(p.ID, at)
	must(t, err)
	if j.ClaimDispatch(p.ID) {
		t.Fatal("generic dispatch bypassed the marker")
	}
	pending, err := j.AddHubSpotDraft(r, PeerLabel{}, at, place)
	must(t, err)
	next, err := Freeze(pending, Binding{Origin: HubSpotOrigin, Account: place.Account, Destination: place.Destination(pending.Params)}, "")
	must(t, err)
	must(t, j.Close())
	j, err = OpenJournal(dir, at.Add(time.Minute), "")
	must(t, err)
	v, _, err = j.Get(p.ID, at.Add(time.Minute))
	must(t, err)
	if v.Status != "failed" || v.Outcome == nil || v.Outcome.Error != "restart_before_dispatch" {
		t.Fatalf("unexpected outcome: %v", v.Status)
	}
	if err := j.ReserveHubSpotDraft(next, at.Add(time.Minute), 1); err != (Refusal{Code: "rate_limited"}) {
		t.Fatal("rolling cap did not survive reopening", err)
	}
	must(t, j.ReserveHubSpotDraft(next, at.Add(time.Hour), 1))
	if len(j.queue) != 0 {
		t.Fatal("draft queued a Signal record")
	}
}
