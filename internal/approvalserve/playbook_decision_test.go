package approvalserve

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/egress/egresstest"
	"github.com/CrossTerra/beacon/internal/vault"
)

func TestPlaybookDecisionService(t *testing.T) {
	const person = "act_01m6a6ft00e40r2081040g2081"
	const app = "act_01m6a6ft00e40r2081040g2082"
	const agent = "act_01m6a6ft00e40r2081040g2083"
	const publicReason = "Révisé 🧭 <check>"
	const badText = "UNTRUSTED ERROR TEXT"
	const appToken = "sig_fixture_playbook_decisions"
	const decline = "/playbook/decline/prepare"
	const withdraw = "/playbook/withdraw/prepare"
	opts := options(t)
	key, _ := registerFixturePasskey(t, opts.StateDir)
	must(t, os.Remove(filepath.Join(opts.StateDir, "write-vault.json")))
	var asks, own []approval.Object
	details := make(map[string]approval.Object)
	var selected, ownRefs []string
	var single string
	for i := 1; i <= 53; i++ {
		id := fmt.Sprintf("evt_01m0000000e0080000000000%02d", i)
		scope := approval.PlaybookOrg
		if i > 50 {
			scope = approval.PlaybookEngineering
		}
		author := agent
		if i == 51 {
			author = person
		}
		item := approval.Object{"title": "<exact draft>", "name": "fixture", "text": "Draft text"}
		change := approval.Object{"item": item, "op": "set", "why": "fixture", "outside_derived": true, "base_version": int64(3),
			"evidence": []any{approval.Object{"object": "fixture"}}}
		diff := approval.Object{"before": nil, "after": item}
		statement, err := approval.Canonical(approval.Object{"subject": approval.PlaybookSubject(scope), "proposal": id, "change": change, "diff": diff})
		must(t, err)
		ref := fmt.Sprintf("sha256:%x", sha256.Sum256(statement))
		switch i {
		case 51, 52: // neither is in an owner inbox
			own = append(own, approval.Object{"id": id, "scope": scope, "proposer": author, "author": author,
				"title": "<script>draft()</script>\u202e", "status": "proposed, not a rule", "proposal_sha256": ref})
			ownRefs = append(ownRefs, id+"/"+ref)
		default:
			asks = append(asks, approval.Object{"id": id, "scope": scope, "proposer": author, "title": "<summary>", "status": "proposed, not a rule"})
			if i == 53 {
				single = id + "/" + ref
			} else {
				selected = append([]string{id + "/" + ref}, selected...) // out of order
			}
		}
		details[id] = approval.Object{"id": id, "scope": scope, "proposer": author, "proposal_sha256": ref, "change": change, "diff": diff, "disposition": nil}
	}
	type posted struct{ event approval.Object }
	events := make(chan posted, 32)
	var reply atomic.Int32
	var code atomic.Value
	code.Store("")
	var replaceRead atomic.Int32
	fake := egresstest.NewSignalServer(t, egresstest.Bearer("approval_app", appToken), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method + " " + r.URL.Path {
		case "GET " + approval.SignalCapabilitiesPath:
			io.WriteString(w, egresstest.CapabilitiesReply(t))
		case "GET /api/questions":
			io.WriteString(w, `{"questions":[]}`)
		case "GET /api/queue":
			_ = json.NewEncoder(w).Encode(approval.Object{"person": approval.Object{"id": person}, "playbook_asks": asks,
				"playbook_fyis": []any{}, "playbook_drafts": own})
		case "GET /api/playbook":
			d := details[r.URL.Query().Get("proposal")]
			if d == nil || d["scope"] != r.URL.Query().Get("scope") {
				t.Error("unexpected draft read")
				http.NotFound(w, r)
				return
			}
			switch replaceRead.Load() {
			case 1:
				w.WriteHeader(201) // a read cannot confirm an unsent decision
			case 2:
				changed := make(approval.Object)
				for k, v := range d {
					changed[k] = v
				}
				change := make(approval.Object)
				for k, v := range d["change"].(approval.Object) {
					change[k] = v
				}
				change["base_version"] = int64(4)
				statement, _ := approval.Canonical(approval.Object{"subject": approval.PlaybookSubject("org"), "proposal": d["id"], "change": change, "diff": d["diff"]})
				changed["change"], changed["proposal_sha256"] = change, fmt.Sprintf("sha256:%x", sha256.Sum256(statement))
				d = changed
			}
			_ = json.NewEncoder(w).Encode(d)
		case "POST /api/events":
			b, err := io.ReadAll(r.Body)
			e, parseErr := approval.ParseObject(b)
			journal, journalErr := os.ReadFile(filepath.Join(opts.StateDir, "journal.log"))
			if err != nil || parseErr != nil || journalErr != nil || !strings.Contains(string(journal), `"kind":"decision_asserted"`) ||
				strings.Contains(string(journal), publicReason) || strings.Contains(string(journal), selected[0]) || strings.Contains(string(journal), "<exact draft>") {
				t.Error("decision must have a durable content-free marker before sending")
			}
			events <- posted{e}
			if status := reply.Load(); status != 0 {
				w.WriteHeader(int(status))
				_ = json.NewEncoder(w).Encode(approval.Object{"error": approval.Object{"code": code.Load(), "message": badText}})
			} else if conn, _, err := http.NewResponseController(w).Hijack(); err == nil {
				conn.Close()
			} else {
				t.Error("could not simulate a lost reply")
			}
		default:
			t.Errorf("unexpected route %s %s", r.Method, r.URL.Path)
			http.NotFound(w, r)
		}
	}), "capability_discovery", "playbook_dispositions", "questions")
	t.Cleanup(fake.Close)
	must(t, os.WriteFile(filepath.Join(opts.StateDir, "action-providers.json"), []byte(fmt.Sprintf(`{"signal":{"origin":%q,"actor_id":%q,"person_id":%q,"handle":"fixture"}}`, fake.URL, app, person)), 0600))
	seedFastVault(t, opts.StateDir)
	must(t, vault.Put(opts.StateDir, vault.SignalRecordBinding(fake.URL, app), appToken))
	open, stop := launchBrowser(t, opts)
	defer stop()
	for deadline := time.Now().Add(15 * time.Second); ; {
		_, page := open.request("GET", "/", nil, 200)
		if strings.Contains(page, "/playbook/mine") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("own drafts did not load")
		}
		time.Sleep(10 * time.Millisecond)
	}
	web := browserPasskey(t, open, key)
	_, page := web.request("GET", "/playbook/org", nil, 200)
	web.csrf = capture(t, page, `name="csrf" value="([a-zA-Z0-9_-]+)"`)
	for _, text := range []string{"Review publish", "Review decline", "Public reason", "I read the source"} {
		if !strings.Contains(page, text) {
			t.Fatalf("scope review missing %q", text)
		}
	}
	_, page = web.request("GET", "/playbook/mine", nil, 200)
	if !strings.Contains(page, "&lt;script&gt;draft()&lt;/script&gt;") || strings.Contains(page, "<script>draft()") {
		t.Fatal("own draft title was not escaped")
	}
	prepare := func(path, scope string, refs []string, reason string, status int) (map[string]string, string) {
		t.Helper()
		form := url.Values{"csrf": {web.csrf}, "scope": {scope}, "selected": refs}
		if path == decline {
			form.Set("reason", reason)
		}
		_, page := web.request("POST", path, form, status)
		var opts map[string]string
		if status == 200 {
			var o struct{ Nonce, RPID, Challenge string }
			must(t, json.Unmarshal([]byte(capture(t, page, `id="playbook-options">([^<]+)</script>`)), &o))
			opts = map[string]string{"nonce": o.Nonce, "rpId": o.RPID, "challenge": o.Challenge}
		}
		return opts, page
	}
	finish := func(o map[string]string, status int, expected string) {
		t.Helper()
		proof := browserAssertion(t, key, o, true)
		proof.Set("csrf", web.csrf)
		_, page := web.request("POST", "/playbook/confirm", proof, status)
		if !strings.Contains(page, expected) || strings.Contains(page, badText) {
			t.Fatalf("missing safe result %q: %s", expected, page)
		}
		web.request("POST", "/playbook/confirm", proof, 409)
	}
	checkWire := func(o map[string]string, path, scope, reason string, count int) {
		t.Helper()
		select {
		case wire := <-events:
			e := wire.event
			m := e["metadata"].(approval.Object)
			a := m["assertion"].(approval.Object)
			stmt := approval.Object{"v": int64(1), "subject": approval.PlaybookSubject(scope), "kind": "playbook.decline", "proposals": m["proposals"], "reason": m["reason"]}
			kind := "instruction.declined"
			if path == withdraw {
				stmt = approval.Object{"v": int64(1), "subject": approval.PlaybookSubject(scope), "kind": "playbook.withdraw", "proposal": m["proposal"], "proposal_sha256": m["proposal_sha256"]}
				kind = "instruction.withdrawn"
				if len(m) != 4 || details[m["proposal"].(string)]["proposal_sha256"] != m["proposal_sha256"] {
					t.Fatal("bad withdrawal fields")
				}
			} else {
				refs := m["proposals"].([]any)
				if len(m) != 4 || len(refs) != count || reason == "" && m["reason"] != nil || reason != "" && m["reason"] != reason {
					t.Fatal("bad decline fields")
				}
				last := ""
				for _, row := range refs {
					ref := row.(approval.Object)
					id := ref["proposal"].(string)
					if id <= last || details[id]["proposal_sha256"] != ref["proposal_sha256"] {
						t.Fatal("wrong reference or order")
					}
					last = id
				}
			}
			b, err := approval.Canonical(stmt)
			must(t, err)
			if len(e) != 4 || e["type"] != kind || e["subject"] != stmt["subject"] || e["key"] != "beacon:review:"+o["nonce"] || m["via"] != "approval_app" ||
				len(a) != 3 || a["decision_sha256"] != fmt.Sprintf("sha256:%x", sha256.Sum256(b)) || a["credential_sha256"] != fmt.Sprintf("%x", sha256.Sum256(key.ID)) ||
				a["at"] != proposedAt.UTC().Format("2006-01-02T15:04:05.000Z") {
				t.Fatal("wrong decision binding on the wire")
			}
		default:
			t.Fatal("missing outbound event")
		}
	}
	for _, mode := range []int32{1, 2} {
		web.row = mode == 2
		o, _ := prepare(decline, approval.PlaybookOrg, selected[:1], "", 200)
		replaceRead.Store(mode)
		finish(o, 409, "No decision sent")
		prepare(decline, approval.PlaybookOrg, selected[:1], "", 409)
		replaceRead.Store(0)
		if len(events) != 0 {
			t.Fatal("changed or misleading draft read caused a write")
		}
	}
	web.row = false
	for _, tc := range []struct {
		remote, local int
		code, message string
	}{
		{409, 409, "proposal_not_open", "no longer open"},
		{409, 409, "", "draft state changed"},
		{422, 502, "proposal_hash_mismatch", "exact review"},
		{422, 502, "decision_hash_mismatch", "exact review"},
		{422, 502, "assertion_time", "Check your clock"},
		{403, 502, "forbidden", "Check your pairing"},
		{404, 502, "not_found", "could not find"},
		{400, 502, badText, "server refused"},
		{200, 502, "", "server refused"},
		{429, 503, "", "may already have recorded"},
		{500, 503, "", "may already have recorded"},
		{0, 503, "", "may already have recorded"},
	} {
		reply.Store(int32(tc.remote))
		code.Store(tc.code)
		o, _ := prepare(decline, approval.PlaybookOrg, selected, " \uFEFF"+publicReason+" ", 200)
		finish(o, tc.local, tc.message)
		checkWire(o, decline, approval.PlaybookOrg, publicReason, 50)
	}
	reply.Store(201)
	for _, ref := range ownRefs {
		o, _ := prepare(withdraw, approval.PlaybookEngineering, []string{ref}, "", 200)
		finish(o, 200, "server withdrew the draft")
		checkWire(o, withdraw, approval.PlaybookEngineering, "", 1)
	}
	o, _ := prepare(decline, approval.PlaybookEngineering, []string{single}, "", 200)
	finish(o, 200, "server declined the selected drafts")
	checkWire(o, decline, approval.PlaybookEngineering, "", 1)
	o, _ = prepare(decline, approval.PlaybookOrg, selected, publicReason, 200)
	finish(o, 200, "server declined the selected drafts")
	checkWire(o, decline, approval.PlaybookOrg, publicReason, 50)
	_, page = web.request("GET", "/playbook/mine", nil, 200)
	if !strings.Contains(page, "You have no open playbook drafts.") {
		t.Fatal("withdrawn drafts stayed in the snapshot")
	}
}

func TestPlaybookOwnDraftPollDropsFailedSnapshot(t *testing.T) {
	const person = "act_01m6a6ft00e40r2081040g2081"
	var queue atomic.Value
	queue.Store(`{"person":{"id":"` + person + `"},"playbook_asks":[],"playbook_fyis":[],"playbook_drafts":[]}`)
	fake := egresstest.NewSignalServer(t, egresstest.Bearer("approval_app", egresstest.ApprovalAppToken), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, queue.Load().(string))
	}), "playbook_dispositions")
	defer fake.Close()
	c, err := approval.NewSignalPlaybook(fake.URL, person, egresstest.ApprovalApp)
	must(t, err)
	defer c.Close()
	p := playbookPoller{peer: &signalPeer{caps: approval.SignalCapabilities{
		Status: approval.SignalCapabilitiesKnown, Contracts: &approval.PeerContracts{Formats: []int{2}},
		Names: []string{"playbook.dispositions", "playbook.owner_queue"},
	}}, connect: func(_ context.Context, use func(*approval.SignalPlaybook) error) error { return use(c) }}
	must(t, p.refresh(t.Context()))
	if got, ok := p.inbox(); !ok || got.OwnDrafts == nil {
		t.Fatal("valid empty array unavailable")
	}
	queue.Store(`{"person":{"id":"act_01m6a6ft00e40r2081040g2082"},"playbook_asks":[],"playbook_fyis":[],"playbook_drafts":[]}`)
	if err := p.refresh(t.Context()); err == nil {
		t.Fatal("accepted another person's inbox")
	}
	if _, ok := p.inbox(); ok {
		t.Fatal("stale snapshot survived refusal")
	}
	queue.Store(`{"person":{"id":"` + person + `"},"playbook_asks":[],"playbook_fyis":[]}`)
	if err := p.refresh(t.Context()); err == nil {
		t.Fatal("accepted missing array while advertised")
	}
	if _, ok := p.inbox(); ok {
		t.Fatal("failure was shown as empty")
	}
}
