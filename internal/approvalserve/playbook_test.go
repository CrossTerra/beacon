package approvalserve

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/egress/egresstest"
	"github.com/CrossTerra/beacon/internal/passkey"
	"github.com/CrossTerra/beacon/internal/vault"
	"github.com/CrossTerra/beacon/internal/webauthn"
)

func TestPlaybookInboxLogsOnlyOutcomeChanges(t *testing.T) {
	const person = "act_01m0000000e008000000000003"
	var mode atomic.Int32
	fake := egresstest.NewSignalServer(t, egresstest.Bearer("approval_app", egresstest.ApprovalAppToken), http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		switch mode.Load() {
		case 0:
			io.WriteString(w, `{"person":{"id":"`+person+`"},"playbook_asks":[],"playbook_fyis":[]}`)
		case 1:
			http.Error(w, "PRIVATE BODY", http.StatusServiceUnavailable)
		case 2:
			io.WriteString(w, `{"person":{"id":"`+person+`"},"playbook_asks":[],"title":"PRIVATE TITLE"}`)
		}
	}))
	defer fake.Close()
	c, err := approval.NewSignalPlaybook(fake.URL, person, egresstest.ApprovalApp)
	must(t, err)
	defer c.Close()
	var log bytes.Buffer
	p := playbookPoller{diagnostics: &log, connect: func(_ context.Context, use func(*approval.SignalPlaybook) error) error { return use(c) }}
	for _, state := range []int32{0, 1, 1, 2, 2, 0, 0, 1} {
		mode.Store(state)
		if err := p.refresh(t.Context()); (err != nil) != (state != 0) {
			t.Fatalf("wrong outcome for fixture state %d: %v", state, err)
		}
	}
	got := regexp.MustCompile(`ms=[0-9]+`).ReplaceAllString(log.String(), "ms=N")
	want := "playbook_inbox outcome=failed stage=http status=503 ms=N field=- next_s=300\n" +
		"playbook_inbox outcome=failed stage=arrays status=200 ms=N field=playbook_fyis next_s=1200\n" +
		"playbook_inbox outcome=recovered stage=- status=0 ms=N field=- next_s=60\n" +
		"playbook_inbox outcome=failed stage=http status=503 ms=N field=- next_s=300\n"
	if got != want {
		t.Fatalf("unexpected diagnostics: %q", got)
	}
}

func TestPlaybookPreviewCachesSignalErrorsButNotCancelledFetch(t *testing.T) {
	const id = "evt_01m0000000e008000000000001"
	const person = "act_01m6a6ft00e40r2081040g2081"
	var reads atomic.Int32
	firstRead := make(chan struct{})
	fake := egresstest.NewSignalServer(t, egresstest.Bearer("approval_app", egresstest.ApprovalAppToken), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if reads.Add(1) == 1 {
			close(firstRead)
			<-r.Context().Done()
			return
		}
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer fake.Close()
	client, err := approval.NewSignalPlaybook(fake.URL, person, egresstest.ApprovalApp)
	must(t, err)
	defer client.Close()
	p := playbookPoller{
		latest: &approval.PlaybookInbox{Asks: []approval.PlaybookAsk{{ID: id, Scope: approval.PlaybookOrg}}},
		connect: func(_ context.Context, use func(*approval.SignalPlaybook) error) error {
			return use(client)
		},
	}
	preview := p.settings(t.Context(), nil).Preview
	ids := []string{id}
	work, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := p.preview(t.Context(), work, approval.PlaybookOrg, ids)
		done <- err
	}()
	select {
	case <-firstRead:
	case err := <-done:
		t.Fatalf("fetch returned before contacting Signal: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("fetch did not contact Signal")
	}
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("first fetch should be cancelled, got %v", err)
	}
	load := func() error {
		_, err := preview(t.Context(), approval.PlaybookOrg, ids)
		return err
	}
	before := time.Now()
	got := load()
	if got == nil || errors.Is(got, context.Canceled) || reads.Load() != 2 {
		t.Fatalf("cancelled fetch prevented a retry: err=%v reads=%d", got, reads.Load())
	}
	if err := load(); err != got || reads.Load() != 2 {
		t.Fatal("real Signal failure was not cached")
	}
	p.mu.Lock()
	entry := p.previews[approval.PlaybookOrg]
	expires := entry.until
	entry.until = time.Now() // expire without a wall-clock sleep
	p.mu.Unlock()
	if expires.Before(before.Add(playbookErrorTTL)) || expires.After(time.Now().Add(playbookErrorTTL)) {
		t.Fatalf("wrong error TTL: expires at %v", expires)
	}
	if err := load(); err == nil || reads.Load() != 3 {
		t.Fatal("expired Signal error prevented a retry")
	}
}

func TestPlaybookConfirmationHasIndependentCapacityAndBudgets(t *testing.T) {
	const person = "act_01m6a6ft00e40r2081040g2081"
	const id = "evt_01m0000000e008000000000001"
	item := approval.Object{"text": "Fixture draft"}
	change := approval.Object{"op": "set", "item": item, "why": "Fixture", "outside_derived": false,
		"evidence": []any{approval.Object{"object": "fixture"}}}
	diff := approval.Object{"before": nil, "after": item}
	subject := approval.PlaybookSubject(approval.PlaybookOrg)
	raw, err := approval.Canonical(approval.Object{"subject": subject, "proposal": id, "change": change, "diff": diff})
	must(t, err)
	hash := fmt.Sprintf("sha256:%x", sha256.Sum256(raw))
	var reads, posts atomic.Int32
	fake := egresstest.NewSignalServer(t, egresstest.Bearer("approval_app", egresstest.ApprovalAppToken), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.RequestURI() == "/api/playbook?proposal="+id+"&scope=org":
			reads.Add(1)
			if err := json.NewEncoder(w).Encode(approval.Object{"id": id, "scope": "org", "proposer": person,
				"change": change, "diff": diff, "proposal_sha256": hash}); err != nil {
				t.Error(err)
			}
		case r.Method == http.MethodPost && r.URL.RequestURI() == "/api/events":
			posts.Add(1)
			var body struct {
				Type, Subject string
				Metadata      struct{ Proposals []approval.PlaybookRef }
			}
			if json.NewDecoder(r.Body).Decode(&body) != nil || body.Type != "instruction.set" || body.Subject != subject ||
				len(body.Metadata.Proposals) != 1 || body.Metadata.Proposals[0] != (approval.PlaybookRef{ID: id, Hash: hash}) || reads.Load() != 1 {
				t.Error("claim did not follow the recheck of the frozen draft")
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			w.WriteHeader(http.StatusCreated)
		default:
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.RequestURI())
			http.NotFound(w, r)
		}
	}))
	defer fake.Close()
	var read, send context.Context
	p := playbookPoller{connect: func(ctx context.Context, use func(*approval.SignalPlaybook) error) error {
		if read == nil {
			read = ctx
		} else if send == nil {
			send = ctx
		} else {
			t.Error("confirmation opened more than two connections")
		}
		client, err := approval.NewSignalPlaybook(fake.URL, person, egresstest.ApprovalApp)
		if err != nil {
			return err
		}
		defer client.Close()
		return use(client)
	}}
	settings := p.settings(t.Context(), nil)
	for range cap(p.batches) {
		p.batches <- struct{}{}
	}
	for range cap(p.draftSlots) {
		p.draftSlots <- struct{}{}
	}
	batch, err := approval.FreezePlaybookBatch(approval.PlaybookOrg, []approval.PlaybookDraft{{ID: id, Hash: hash, Scope: approval.PlaybookOrg}}, map[string]bool{id: true})
	must(t, err)
	started := time.Now()
	if got := settings.Confirm(batch, []byte("fixture"), proposedAt); got != approval.PlaybookPublished || reads.Load() != 1 || posts.Load() != 1 {
		t.Fatalf("confirmation with fully occupied review capacity returned %v, reads=%d, posts=%d", got, reads.Load(), posts.Load())
	}
	if len(p.batches) != cap(p.batches) || len(p.draftSlots) != cap(p.draftSlots) {
		t.Fatal("confirmation disturbed review capacity")
	}
	if read == nil || send == nil {
		t.Fatal("expected separate read and send contexts")
	}
	readBy, _ := read.Deadline()
	sendBy, _ := send.Deadline()
	if readBy.Before(started.Add(approval.PlaybookDraftTimeout)) || sendBy.Before(started.Add(approval.PlaybookClaimTimeout)) ||
		readBy.Equal(sendBy) || !errors.Is(read.Err(), context.Canceled) {
		t.Fatalf("expected separate recheck and send budgets, got %v and %v", readBy.Sub(started), sendBy.Sub(started))
	}
}

func TestServiceReviewAndConfirmPlaybook(t *testing.T) {
	const person = "act_01m6a6ft00e40r2081040g2081"
	const app = "act_01m6a6ft00e40r2081040g2082"
	const author = "act_01m6a6ft00e40r2081040g2083"
	const token = "sig_fixture_playbook_app"
	const first = "evt_01m0000000e008000000000001"
	const second = "evt_01m0000000e008000000000002"
	const role = "evt_01m0000000e008000000000003"
	const fyi = "evt_01m0000000e008000000000004"
	const evidence = "evt_01m0000000e008000000000005"
	const draftText = "<script>untrusted()</script>\u202e\u200b"
	const outside = "https://fixture.invalid/source"
	opts := options(t)
	var diagnostics bytes.Buffer
	opts.Diagnostics = &diagnostics
	key, _ := registerFixturePasskey(t, opts.StateDir)
	must(t, os.Remove(filepath.Join(opts.StateDir, "write-vault.json")))
	rp := webauthn.RelyingParty{ID: "localhost", Origin: approval.LocalOrigin}
	credHash := fmt.Sprintf("%x", sha256.Sum256(key.ID))
	var posts, response, countAtSend, draftReads, inboxReads atomic.Int32
	var mismatched, updated, createdOnRead atomic.Bool
	response.Store(409)
	fixture := func(scope, id, name, text string, derived bool) (approval.Object, string) {
		t.Helper()
		after := approval.Object{"name": name, "title": name, "summary": "Sample summary", "text": text, "where": nil}
		var before any
		var itemID, version any
		if derived {
			itemID, version = evidence, int64(3)
			before = approval.Object{"name": name, "title": name, "summary": "Sample summary", "text": "Original text", "where": nil,
				"id": itemID, "version": version, "sha256": "sha256:" + strings.Repeat("0", 64), "supersedes": nil}
		}
		diff := approval.Object{"before": before, "after": after}
		sources := []any{}
		if derived {
			sources = append(sources, approval.Object{"url": outside})
		}
		change := approval.Object{"op": "set", "id": itemID, "base_version": version, "item": after, "why": "Fixture rationale", "session": "fixture-session",
			"evidence": []any{approval.Object{"event": evidence}}, "sources": sources, "outside_derived": derived}
		canonical, err := approval.Canonical(approval.Object{"subject": approval.PlaybookSubject(scope), "proposal": id, "change": change, "diff": diff})
		must(t, err)
		digest := fmt.Sprintf("sha256:%x", sha256.Sum256(canonical))
		return approval.Object{"id": id, "scope": scope, "proposer": author, "proposal_sha256": digest, "change": change, "diff": diff, "disposition": nil}, digest
	}
	a, hashA := fixture("org", first, "one", draftText, true)
	updatedDraft, _ := fixture("org", first, "one", "Different after preparation", true)
	importHash := strings.Repeat("a", 64)
	// The stored proposal hash was already computed without this server field.
	a["provenance"] = approval.Object{"via": "cli:playbook-propose", "path": "routines/<fixture>\u202e.md", "content_sha256": importHash}
	b, hashB := fixture("org", second, "two", "Second", false)
	// Dates reported with draft data cannot become the timestamp of a local claim.
	a["assertion"] = approval.Object{"at": "2000-01-01T00:00:00.000Z"}
	b["assertion"] = approval.Object{"at": "2099-01-01T00:00:00.000Z"}
	c, hashC := fixture("role:engineering", role, "eng", "Engineering text", false)
	drafts := map[string]approval.Object{first: a, second: b, role: c}
	bad, _ := fixture("org", first, "one", draftText, true)
	badChange := bad["change"].(approval.Object)
	badChange["item"] = approval.Object{"name": "other", "text": "Not shown in the diff"}
	canonical, err := approval.Canonical(approval.Object{"subject": approval.PlaybookSubject("org"), "proposal": first, "change": badChange, "diff": bad["diff"]})
	must(t, err)
	badHash := fmt.Sprintf("sha256:%x", sha256.Sum256(canonical))
	bad["proposal_sha256"] = badHash
	wantBatchHash := fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(fmt.Sprintf(
		`[{"proposal":%q,"proposal_sha256":%q},{"proposal":%q,"proposal_sha256":%q}]`, first, hashA, second, hashB))))
	fake := egresstest.NewSignalServer(t, egresstest.Bearer("approval_app", token), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+token {
			t.Error("playbook did not use the bound app")
			http.Error(w, "fixture", http.StatusUnauthorized)
			return
		}
		switch {
		case r.Method == "GET" && r.URL.RequestURI() == "/api/questions":
			io.WriteString(w, `{"questions":[]}`)
		case r.Method == "GET" && r.URL.RequestURI() == "/api/queue?limit=1&text=false&person="+person:
			inboxReads.Add(1)
			ask := func(id, scope, title string) approval.Object {
				return approval.Object{"id": id, "scope": scope, "title": title, "proposer": author, "status": "proposed, not a rule"}
			}
			asks := []any{ask(role, "role:engineering", "Engineering"), ask(second, "org", "Two"), ask(first, "org", "<One>\u202e")}
			fmt.Fprintf(w, `{"person":{"id":%q},"playbook_asks":`, person)
			if raw, err := json.Marshal(asks); err != nil {
				t.Error("bad inbox fixture")
			} else {
				w.Write(raw)
			}
			fmt.Fprintf(w, `,"playbook_fyis":[{"id":%q,"scope":"org","release":7,"released_at":"2026-12-02T11:00:00Z"}],"data":[{"title":"not inbox content"}]}`, fyi)
		case r.Method == "GET" && r.URL.Path == "/api/playbook":
			draftReads.Add(1)
			q := r.URL.Query()
			d := drafts[q.Get("proposal")]
			if len(q) != 2 || d == nil || q.Get("scope") != d["scope"] {
				t.Error("cross-scope or otherwise unexpected draft read")
				http.NotFound(w, r)
				return
			}
			if q.Get("proposal") == first && mismatched.Load() {
				d = bad
			}
			if q.Get("proposal") == first && updated.Load() {
				d = updatedDraft
			}
			if q.Get("proposal") == first && createdOnRead.Load() {
				// Keep the valid draft body: only the misleading status changes.
				w.WriteHeader(http.StatusCreated)
			}
			if err := json.NewEncoder(w).Encode(d); err != nil {
				t.Error("could not write fixture draft")
			}
		case r.Method == "POST" && r.URL.RequestURI() == "/api/events":
			posts.Add(1)
			cred, err := passkey.SignInCredential(opts.StateDir, rp)
			journal, journalErr := os.ReadFile(filepath.Join(opts.StateDir, "journal.log"))
			if err != nil || journalErr != nil || cred.SignCount != uint32(countAtSend.Load()) ||
				bytes.Count(journal, []byte(`"kind":"playbook_confirm_asserted"`)) != int(countAtSend.Load())-1 || bytes.Contains(journal, []byte(first)) {
				t.Error("missing durable, content-free marker or counter at send")
			}
			body, err := io.ReadAll(r.Body)
			e, parseErr := approval.ParseObject(body)
			if err != nil || parseErr != nil {
				t.Error("invalid event body")
				w.WriteHeader(422)
				return
			}
			m, _ := e["metadata"].(approval.Object)
			a, _ := m["assertion"].(approval.Object)
			idempotency, _ := e["key"].(string)
			refs, _ := approval.Canonical(m["proposals"])
			if len(e) != 4 || e["type"] != "instruction.set" || e["subject"] != "signal:organization" || !strings.HasPrefix(idempotency, "beacon:playbook:") ||
				len(m) != 3 || m["via"] != "approval_app" || len(a) != 4 || a["batch_sha256"] != wantBatchHash ||
				fmt.Sprintf("sha256:%x", sha256.Sum256(refs)) != wantBatchHash || a["sources_read"] != true || a["credential_sha256"] != credHash ||
				a["at"] != proposedAt.UTC().Format("2006-01-02T15:04:05.000Z") {
				t.Error("wrong playbook event or passkey claim")
				w.WriteHeader(422)
				return
			}
			status := int(response.Load())
			if status == 0 {
				conn, _, err := http.NewResponseController(w).Hijack()
				if err != nil {
					t.Error("fixture could not drop connection")
					return
				}
				conn.Close()
				return
			}
			w.WriteHeader(status)
			if status == http.StatusOK {
				io.WriteString(w, `{"replayed":true,"message":"private upstream text"}`)
			} else {
				io.WriteString(w, `{"message":"private upstream text"}`)
			}
		case r.Method == http.MethodGet && r.URL.Path == approval.SignalCapabilitiesPath:
			io.WriteString(w, egresstest.CapabilitiesReply(t, "playbook.dispositions"))
		default:
			t.Error("unexpected playbook or ordered delivery endpoint")
			http.NotFound(w, r)
		}
	}), "capability_discovery", "playbook_batch", "playbook_provenance", "questions")
	t.Cleanup(fake.Close)
	must(t, os.WriteFile(filepath.Join(opts.StateDir, "action-providers.json"),
		[]byte(fmt.Sprintf(`{"signal":{"origin":%q,"actor_id":%q,"person_id":%q,"handle":"fixture"}}`, fake.URL, app, person)), 0o600))
	seedFastVault(t, opts.StateDir)
	must(t, vault.Put(opts.StateDir, vault.SignalRecordBinding(fake.URL, app), token))
	open, stop := launchBrowser(t, opts)
	defer stop()
	for deadline := time.Now().Add(15 * time.Second); ; {
		_, home := open.request("GET", "/", nil, 200)
		if strings.Contains(home, fyi) {
			for _, want := range []string{"/playbook/org#" + first, "/playbook/role:engineering#" + role, approval.ReleaseFYIPath, "&lt;One&gt;⟨U&#43;202E⟩", "org · release 7", "Already released"} {
				if !strings.Contains(home, want) {
					t.Errorf("missing owner inbox value %q", want)
				}
			}
			if strings.Contains(home, "not inbox content") || strings.Contains(home, draftText) {
				t.Fatal("full proposal or unrelated queue data in the inbox")
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("owner inbox did not load")
		}
		time.Sleep(10 * time.Millisecond)
	}
	_, fyiPage := open.request("GET", approval.ReleaseFYIPath, nil, 200)
	if !strings.Contains(fyiPage, `id="`+fyi+`"`) || !strings.Contains(fyiPage, "org release 7") || strings.Contains(fyiPage, first) || inboxReads.Load() != 1 {
		t.Fatal("FYI page did not reuse the owner snapshot, or exposed a draft")
	}
	_, page := open.request("GET", "/playbook/org", nil, 200)
	if strings.Contains(page, "Review publish") || strings.Contains(page, "Review decline") {
		t.Fatal("socket-minted session can prepare a claim")
	}
	open.request("POST", "/playbook/prepare", url.Values{"csrf": {open.csrf}}, 403)
	web := browserPasskey(t, open, key)
	_, page = web.request("GET", "/playbook/org", nil, 200)
	if got := draftReads.Load(); got != 2 {
		t.Fatalf("preview should share the two cached drafts across browsers; got %d Signal reads", got)
	}
	web.csrf = capture(t, page, `name="csrf" value="([a-zA-Z0-9_-]+)"`)
	const visibleDraft = "&lt;script&gt;untrusted()&lt;/script&gt;⟨U&#43;202E⟩⟨U&#43;200B⟩"
	for _, want := range []string{"Original text", visibleDraft, `&#34;text&#34;:&#34;` + visibleDraft, "Raw before/after diff", "Fixture rationale", author, evidence, outside, "I read the source",
		"Via import tool", "routines/&lt;fixture&gt;⟨U&#43;202E⟩.md", importHash} {
		if !strings.Contains(page, want) {
			t.Errorf("missing review detail: %q", want)
		}
	}
	if strings.Count(page, "Via import tool") != 1 {
		t.Fatal("API draft should not have CLI provenance")
	}
	for _, forbidden := range []string{role, "\u202e", "\u200b", draftText, "/static/refresh.js"} {
		if strings.Contains(page, forbidden) {
			t.Error("review included other scope, raw markup or auto-refresh")
		}
	}
	selectForm := url.Values{"csrf": {web.csrf}, "scope": {"org"}, "selected": {second + "/" + hashB, first + "/" + hashA}}
	web.request("POST", "/playbook/prepare", selectForm, 400) // missing source acknowledgement
	selectForm.Set("read", first)
	selectForm["selected"] = append(selectForm["selected"], role+"/"+hashC)
	web.request("POST", "/playbook/prepare", selectForm, 400)
	selectForm["selected"] = selectForm["selected"][:2]
	selectForm["selected"][1] = first + "/" + hashB
	web.request("POST", "/playbook/prepare", selectForm, 409)
	selectForm["selected"][1] = first + "/" + hashA
	selectForm.Set("csrf", open.csrf)
	web.request("POST", "/playbook/prepare", selectForm, 403)
	selectForm.Set("csrf", web.csrf)
	mismatched.Store(true)
	selectForm["selected"][1] = first + "/" + badHash
	_, result := web.request("POST", "/playbook/prepare", selectForm, 409)
	if !strings.Contains(result, "change.item does not match diff.after") {
		t.Fatal("review did not explain the mismatched item refusal")
	}
	mismatched.Store(false)
	selectForm["selected"][1] = first + "/" + hashA
	if posts.Load() != 0 {
		t.Fatal("selection sent a claim without an assertion")
	}
	// This server advertises every capability. Neither a socket session nor a
	// signed-in browser can use that advertisement in place of a fresh assertion.
	web.request("POST", "/playbook/confirm", url.Values{"csrf": {web.csrf}}, 400)
	if posts.Load() != 0 {
		t.Fatal("claims-all let an unsigned confirmation through")
	}
	proofForSelection := func() url.Values {
		t.Helper()
		_, page := web.request("POST", "/playbook/prepare", selectForm, 200)
		var opts struct {
			Nonce     string `json:"nonce"`
			RPID      string `json:"rpId"`
			Challenge string `json:"challenge"`
		}
		must(t, json.Unmarshal([]byte(capture(t, page, `id="playbook-options">([^<]+)</script>`)), &opts))
		proof := browserAssertion(t, key, map[string]string{"nonce": opts.Nonce, "rpId": opts.RPID, "challenge": opts.Challenge}, true)
		proof.Set("csrf", web.csrf)
		return proof
	}
	proof := proofForSelection()
	db := filepath.Join(opts.StateDir, "unattended.kdbx")
	must(t, os.Rename(db, db+".test"))
	_, result = web.request("POST", "/playbook/confirm", proof, 503)
	must(t, os.Rename(db+".test", db))
	if !strings.Contains(result, "No claim sent") || strings.Contains(result, "may already have published") || posts.Load() != 0 {
		t.Fatal("key-read failure not distinguished from an uncertain publish")
	}
	web.request("POST", "/playbook/confirm", proof, 409)
	t.Run("HostileSignalDraftChangedAfterPrepare", func(t *testing.T) {
		proof := proofForSelection()
		updated.Store(true)
		defer updated.Store(false)
		b := web
		b.t = t
		_, page := b.request("POST", "/playbook/confirm", proof, 409)
		if posts.Load() != 0 || !strings.Contains(page, "A draft changed after preparation. No claim sent.") {
			t.Fatal("a changed draft reached the claim sender")
		}
		b.request("POST", "/playbook/confirm", proof, 409)
	})
	t.Run("HostileSignalUnsentBatch201", func(t *testing.T) {
		proof := proofForSelection()
		before := draftReads.Load()
		createdOnRead.Store(true)
		defer createdOnRead.Store(false)
		b := web
		b.t = t
		_, page := b.request("POST", "/playbook/confirm", proof, http.StatusServiceUnavailable)
		if posts.Load() != 0 || draftReads.Load() != before+2 || !strings.Contains(page, "No claim sent") || strings.Contains(page, "published the selected drafts") {
			t.Fatal("a 201 during draft recheck was treated as a receipt for an unsent claim")
		}
		b.request("POST", "/playbook/confirm", proof, 409)
	})
	for i, attempt := range []struct {
		name             string
		response, status int
		message          string
	}{
		{"Conflict", 409, 409, "Signal refused the batch"},
		{"LostReply", 0, 503, "may already have published"},
		{"HostileSignalReplayedResponse", 200, 502, "Signal refused this batch"},
		{"CreatedWithForeignTimestamps", 201, 200, "published the selected drafts in one release"},
	} {
		t.Run(attempt.name, func(t *testing.T) {
			b := web
			b.t = t
			response.Store(int32(attempt.response))
			proof := proofForSelection()
			countAtSend.Store(int32(key.SignCount))
			_, result := b.request("POST", "/playbook/confirm", proof, attempt.status)
			if !strings.Contains(result, attempt.message) || strings.Contains(result, "private upstream text") {
				t.Fatal("wrong or unsanitized result")
			}
			b.request("POST", "/playbook/confirm", proof, 409)
			cred, err := passkey.SignInCredential(opts.StateDir, rp)
			must(t, err)
			if posts.Load() != int32(i+1) || cred.SignCount != uint32(countAtSend.Load()) {
				t.Fatal("Beacon retried a write or accepted a replayed assertion")
			}
		})
	}
	_, home := web.request("GET", "/", nil, 200)
	if strings.Contains(home, first) || strings.Contains(home, second) || !strings.Contains(home, role) || !strings.Contains(home, fyi) {
		t.Fatal("published batch not cleared independently of other asks and FYIs")
	}
	stop()
	if diagnostics.Len() != 0 {
		t.Fatal("playbook flow logged diagnostics")
	}
}
