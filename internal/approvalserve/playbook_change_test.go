package approvalserve

import (
	"bytes"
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

func TestServiceReleaseFYIRestoreAndOwnerClaims(t *testing.T) {
	const (
		person    = "act_01m6a6ft00e40r2081040g2081"
		app       = "act_01m6a6ft00e40r2081040g2082"
		other     = "act_01m6a6ft00e40r2081040g2083"
		author    = "act_01m6a6ft00e40r2081040g2084"
		token     = "sig_fixture_playbook_change"
		item      = "evt_01m0000000e008000000000001"
		older     = "evt_01m0000000e008000000000002"
		current   = "evt_01m0000000e008000000000003"
		later     = "evt_01m0000000e008000000000004"
		ownerBase = "evt_01m0000000e008000000000005"
		ownerNext = "evt_01m0000000e008000000000006"
		otherFYI  = "evt_01m0000000e008000000000007"
		subject   = "signal:organization"
		readAt    = "2026-12-02T12:30:11Z"
		newText   = "New <script>\u202e\u200b"
		oldText   = "Original released text"
		source    = "https://fixture.invalid/original-source"
	)
	canon := func(v any) string {
		raw, err := approval.Canonical(v)
		must(t, err)
		return string(raw)
	}
	hash := func(raw string) string { return fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(raw))) }
	version := func(v int64, text string) (approval.Object, approval.Object) {
		digest := hash(canon(approval.Object{"subject": subject, "id": item, "version": v, "name": "core", "text": text, "where": nil}))
		entry := approval.Object{"id": item, "version": v, "name": "core", "title": "Fixture", "summary": "Summary", "text": text, "where": nil, "sha256": digest, "supersedes": nil}
		return entry, approval.Object{"id": item, "version": v, "sha256": digest}
	}
	v1, ref1 := version(1, oldText)
	v2, ref2 := version(2, newText)
	manifest := func(n int64, id any, refs ...any) approval.Object {
		if refs == nil {
			refs = []any{}
		}
		return approval.Object{"release": n, "release_event": id, "manifest_sha256": hash(canon(refs)), "items": refs}
	}
	one, two, three := manifest(1, older, ref1), manifest(2, current, ref2), manifest(3, later, ref2)
	zero := manifest(0, nil)
	summary := approval.Object{"id": current, "scope": "org", "release": int64(2), "released_at": "2026-12-02T11:00:00Z"}
	why := "Fixture rationale for release"
	evidence, sources := []any{approval.Object{"event": item}}, []any{approval.Object{"url": source}}
	change := func(derived bool) approval.Object {
		return approval.Object{"why": why, "outside_derived": derived, "evidence": evidence, "sources": sources}
	}
	history := approval.Object{"id": item, "versions": []any{
		approval.Object{"type": "instruction.set", "scope": "org", "proposer": author, "item": v1, "change": change(true)},
		approval.Object{"type": "instruction.set", "scope": "org", "proposer": other, "item": v2, "change": change(false)},
	}}
	routine := approval.Object{"scope": "org"}
	for k, v := range v1 {
		routine[k] = v
	}
	delta := change(false)
	delta["author"], delta["diff"] = other, approval.Object{"before": v1, "after": v2}
	imported := change(false)
	imported["author"], imported["diff"] = author, approval.Object{"before": nil, "after": v1}
	importHash := strings.Repeat("b", 64)
	imported["provenance"] = approval.Object{"via": "cli:playbook-propose", "path": "folder/<core>\u200b.md", "content_sha256": importHash}
	fyi := approval.Object{"read_at": readAt, "approved_by": other, "restored_from": nil, "changes": []any{delta, imported}, "restore": approval.Object{
		"subject": subject, "type": "playbook.restored", "metadata": approval.Object{"op": "restore", "target": older, "base": current},
		"restore_sha256": hash(fmt.Sprintf(`{"base":%q,"op":"restore","subject":%q,"target":%q}`, current, subject, older)),
	}}
	for k, v := range summary {
		fyi[k] = v
	}
	var opens, reads, posts atomic.Int32
	var actorMode atomic.Int32
	var read, cool, moved, ownerMoved, added, needsServerConflict atomic.Bool
	fyiOpened, fyiReply := make(chan struct{}), make(chan struct{})
	postBodies := make(chan approval.Object, 8)
	opts := options(t)
	key, _ := registerFixturePasskey(t, opts.StateDir)
	fake := egresstest.NewSignalServer(t, egresstest.Bearer("approval_app", token), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+token {
			t.Error("used a key other than the bound app fixture")
			http.Error(w, "fixture", http.StatusUnauthorized)
			return
		}
		answer := func(obj any) {
			if err := json.NewEncoder(w).Encode(obj); err != nil {
				t.Error(err)
			}
		}
		q := r.URL.Query()
		switch {
		case r.Method == "GET" && r.URL.Path == "/api/questions":
			io.WriteString(w, `{"questions":[]}`)
		case r.Method == "GET" && r.URL.Path == "/api/queue":
			rows := []any{}
			if !read.Load() {
				rows = append(rows, summary)
			}
			answer(approval.Object{"person": approval.Object{"id": person}, "playbook_asks": []any{}, "playbook_fyis": rows, "playbook_drafts": []any{}})
		case r.Method == "POST" && r.URL.Path == "/api/playbook/fyi":
			opens.Add(1)
			body, _ := io.ReadAll(r.Body)
			if len(q) != 1 || len(body) != 0 {
				t.Error("FYI request carried extra authority")
			}
			if q.Get("id") != current {
				http.NotFound(w, r)
				return
			}
			read.Store(true)
			if opens.Load() == 1 {
				close(fyiOpened)
				select {
				case <-fyiReply:
				case <-r.Context().Done():
					return
				}
			}
			answer(fyi)
		case r.Method == "GET" && strings.HasPrefix(r.URL.Path, "/api/actors/"):
			id := strings.TrimPrefix(r.URL.Path, "/api/actors/")
			var a approval.Object
			switch id {
			case person:
				a = approval.Object{"id": id, "name": "Current Owner", "handle": "fixture-owner", "type": "human", "deactivated_at": nil}
			case author:
				a = approval.Object{"id": id, "name": "Candidate", "handle": "fixture-candidate", "type": "human", "deactivated_at": nil}
			case other:
				a = approval.Object{"id": id, "name": "Other <Person>\u202e", "handle": "fixture-other", "type": "human", "deactivated_at": nil}
				switch actorMode.Load() {
				case 1:
					http.NotFound(w, r)
					return
				case 2:
					a["deactivated_at"] = readAt
				case 3:
					a["type"] = "agent"
				case 4:
					a["id"] = person
				}
			default:
				t.Error("unexpected actor selector")
				http.NotFound(w, r)
				return
			}
			if r.URL.RawQuery != "" {
				t.Error("unexpected actor query")
			}
			answer(a)
		case r.Method == "GET" && r.URL.Path == "/api/log":
			if q.Get("type") != "org.owners.set" || q.Get("subject") != subject || q.Get("text") != "false" || q.Get("after") != "log_0" {
				t.Error("unexpected owner-log read")
			}
			id := ownerBase
			if ownerMoved.Load() || added.Load() {
				id = ownerNext
			}
			owners := []string{person}
			if added.Load() {
				owners = append(owners, other)
			}
			cooling := approval.Object{}
			if cool.Load() {
				cooling[person] = proposedAt.Add(24 * time.Hour).UTC().Format(time.RFC3339)
			}
			answer(approval.Object{"data": []any{approval.Object{"event": approval.Object{
				"type": "org.owners.set", "subject": subject, "id": id, "metadata": approval.Object{"owners": owners, "cooling_off": cooling},
			}}}, "next": "log_1"})
		case r.Method == "GET" && r.URL.Path == "/api/playbook" && q.Get("scope") == "org":
			reads.Add(1)
			switch q.Get("release") {
			case "":
				if moved.Load() {
					answer(three)
				} else {
					answer(two)
				}
			case "0":
				answer(zero)
			case "1":
				answer(one)
			default:
				http.NotFound(w, r)
			}
		case r.Method == "GET" && r.URL.Path == "/api/instructions/history" && q.Get("id") == item:
			answer(history)
		case r.Method == "GET" && r.URL.Path == "/api/routine" && q.Get("scope") == "org" && q.Get("release") == "1" && q.Get("name") == "core":
			answer(approval.Object{"scope": "org", "release": int64(1), "manifest_sha256": one["manifest_sha256"], "document": routine})
		case r.Method == "POST" && r.URL.Path == "/api/events":
			posts.Add(1)
			b, err := io.ReadAll(r.Body)
			body, parseErr := approval.ParseObject(b)
			if err != nil || parseErr != nil {
				t.Error("could not read claim")
			}
			journal, err := os.ReadFile(filepath.Join(opts.StateDir, "journal.log"))
			if err != nil || bytes.Count(journal, []byte(`"kind":"playbook_confirm_asserted"`)) != int(posts.Load()) {
				t.Error("verified attempt marker was not durable before Signal POST")
			}
			for _, forbidden := range []string{ownerBase, ownerNext, other, older, current, oldText, why, source} {
				if bytes.Contains(journal, []byte(forbidden)) {
					t.Errorf("private content persisted: %q", forbidden)
				}
			}
			postBodies <- body
			if needsServerConflict.Load() {
				w.WriteHeader(http.StatusConflict)
				io.WriteString(w, `{"error":{"code":"base_moved","message":"private upstream message"}}`)
				return
			}
			w.WriteHeader(http.StatusCreated)
		case r.Method == http.MethodGet && r.URL.Path == approval.SignalCapabilitiesPath:
			http.NotFound(w, r)
		default:
			t.Errorf("unexpected Signal request %s %s", r.Method, r.URL.Path)
			http.NotFound(w, r)
		}
	}), "capability_discovery", "playbook_fyi", "playbook_restore", "playbook_owners", "playbook_provenance", "questions")
	t.Cleanup(fake.Close)
	must(t, os.WriteFile(filepath.Join(opts.StateDir, "action-providers.json"),
		[]byte(fmt.Sprintf(`{"signal":{"origin":%q,"actor_id":%q,"person_id":%q,"handle":"fixture"}}`, fake.URL, app, person)), 0o600))
	seedFastVault(t, opts.StateDir)
	must(t, vault.Put(opts.StateDir, vault.SignalRecordBinding(fake.URL, app), token))
	open, stop := launchBrowser(t, opts)
	defer stop()
	const detail = "/playbook/fyis/detail"
	const restore = "/playbook/restore"
	const owners = "/playbook/owners"
	for deadline := time.Now().Add(15 * time.Second); ; {
		_, page := open.request("GET", "/", nil, 200)
		if strings.Contains(page, detail+"?id="+current) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("could not see the polled FYI summary")
		}
		time.Sleep(10 * time.Millisecond)
	}
	_, page := open.request("GET", "/playbook/fyis", nil, 200)
	if !strings.Contains(page, detail+"?id="+current) || opens.Load() != 0 {
		t.Fatal("FYI listing opened a receipt or omitted its link")
	}
	open.request("GET", detail+"?id="+current, nil, 200)
	open.request("POST", detail, url.Values{"csrf": {open.csrf}, "id": {current}}, 403)
	if opens.Load() != 0 {
		t.Fatal("socket-minted session opened a receipt")
	}
	web := browserPasskey(t, open, key)
	_, page = web.request("GET", detail+"?id="+current, nil, 200)
	web.csrf = capture(t, page, `name="csrf" value="([a-zA-Z0-9_-]+)"`)
	fyiForm := url.Values{"id": {current}, "csrf": {web.csrf}}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	r, err := http.NewRequestWithContext(ctx, "POST", web.address+detail, strings.NewReader(fyiForm.Encode()))
	must(t, err)
	r.Host = approval.LocalHost
	r.AddCookie(web.cookie)
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Origin", approval.LocalOrigin)
	disconnected := make(chan error, 1)
	go func() {
		response, err := web.client.Do(r)
		if response != nil {
			response.Body.Close()
		}
		disconnected <- err
	}()
	select {
	case <-fyiOpened:
	case <-time.After(10 * time.Second):
		t.Fatal("the FYI open did not reach Signal")
	}
	cancel()
	if err := <-disconnected; err == nil {
		t.Fatal("browser saw the FYI before disconnecting")
	}
	close(fyiReply)
	for deadline := time.Now().Add(10 * time.Second); ; {
		_, page = web.request("GET", "/playbook/fyis", nil, 200)
		if strings.Contains(page, "Recently opened") && strings.Contains(page, detail+"?id="+current) && strings.Contains(page, "No unread playbook releases") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("interrupted FYI open did not leave a reopen link")
		}
		time.Sleep(10 * time.Millisecond)
	}
	_, page = open.request("GET", "/playbook/fyis", nil, 200)
	if strings.Contains(page, "Recently opened") || strings.Contains(page, current) {
		t.Fatal("a socket-minted session saw recent FYIs")
	}
	for range 2 {
		_, page = web.request("POST", detail, fyiForm, 200)
		for _, want := range []string{older, other, why, source, oldText, "First read", readAt, "Exact canonical", "&lt;script&gt;⟨U&#43;202E⟩⟨U&#43;200B⟩"} {
			if !strings.Contains(page, want) {
				t.Errorf("FYI missing %q", want)
			}
		}
		if strings.Count(page, "Via import tool") != 1 || !strings.Contains(page, "Author: "+author+" · Via import tool") ||
			!strings.Contains(page, "folder/&lt;core&gt;⟨U&#43;200B⟩.md") || !strings.Contains(page, importHash) {
			t.Fatal("FYI did not display optional import provenance beside the right author")
		}
		if strings.Contains(page, newText) {
			t.Fatal("invisible controls shown verbatim")
		}
	}
	fyiForm.Set("id", otherFYI)
	web.request("POST", detail, fyiForm, 404)
	fyiForm.Set("person", other)
	web.request("POST", detail, fyiForm, 404)
	if opens.Load() != 4 {
		t.Fatal("FYI receipt calls were not explicitly opened or incorrectly retried")
	}
	_, page = web.request("GET", "/playbook/fyis", nil, 200)
	if !strings.Contains(page, "No unread playbook releases") || !strings.Contains(page, "Recently opened") || strings.Contains(page, otherFYI) {
		t.Fatal("read receipt remained unread locally")
	}

	formFrom := func(page string, names ...string) url.Values {
		t.Helper()
		form := url.Values{"csrf": {web.csrf}, "scope": {"org"}}
		for _, name := range names {
			form.Set(name, capture(t, page, `name="`+name+`" value="([^"]+)"`))
		}
		return form
	}
	proofFrom := func(page string) url.Values {
		t.Helper()
		var opts struct{ Nonce, RPID, Challenge string }
		must(t, json.Unmarshal([]byte(capture(t, page, `id="playbook-options">([^<]+)</script>`)), &opts))
		proof := browserAssertion(t, key, map[string]string{"nonce": opts.Nonce, "rpId": opts.RPID, "challenge": opts.Challenge}, true)
		proof.Set("csrf", web.csrf)
		return proof
	}
	check := func(kind, wireHash string, expected approval.Object, count int32) {
		t.Helper()
		if posts.Load() != count {
			t.Fatalf("Signal received %d claims, want %d", posts.Load(), count)
		}
		body := <-postBodies
		m, ok := body["metadata"].(approval.Object)
		if !ok || body["subject"] != subject || body["type"] != kind || len(body) != 4 || !strings.HasPrefix(fmt.Sprint(body["key"]), "beacon:playbook:") {
			t.Fatalf("wrong claim: %v", body)
		}
		a, ok := m["assertion"].(approval.Object)
		if !ok {
			t.Fatal(body)
		}
		if a["credential_sha256"] != fmt.Sprintf("%x", sha256.Sum256(key.ID)) || a["at"] != proposedAt.UTC().Format("2006-01-02T15:04:05.000Z") || a[wireHash] != expected[wireHash] || m["via"] != "approval_app" {
			t.Fatalf("wrong claim assertion: %v", body)
		}
		delete(expected, wireHash)
		delete(m, "assertion")
		delete(m, "via")
		if kind == "playbook.restored" && (len(a) != 4 || a["sources_read"] != true) || kind != "playbook.restored" && len(a) != 3 || canon(m) != canon(expected) {
			t.Fatalf("wrong claim binding: %v", body)
		}
	}
	undo := restore + "?scope=org&release=1&base=" + current + "&target=" + older
	_, page = web.request("GET", undo, nil, 200)
	for _, want := range []string{"Restore release 1 over current release 2", oldText, source, "I read the original sources"} {
		if !strings.Contains(page, want) {
			t.Errorf("restore review missing %q", want)
		}
	}
	form := formFrom(page, "release", "base", "target", "hash")
	web.request("POST", restore+"/prepare", form, 400)
	form.Set("read", "yes")
	cool.Store(true)
	_, page = web.request("GET", undo, nil, 200)
	if !strings.Contains(page, "Read-only: you are cooling off") || !strings.Contains(page, oldText) ||
		!strings.Contains(page, proposedAt.Add(24*time.Hour).UTC().Format("2006-01-02 15:04:05 UTC")) || strings.Contains(page, "/restore/prepare") {
		t.Fatal("cooling owner did not see a read-only restore preview with the deadline")
	}
	_, page = web.request("POST", restore+"/prepare", form, 403)
	if !strings.Contains(page, "cooling off") {
		t.Fatal(page)
	}
	cool.Store(false)
	moved.Store(true)
	web.request("POST", restore+"/prepare", form, 409)
	moved.Store(false)
	_, page = web.request("GET", restore+"?scope=org&release=2", nil, 409)
	if !strings.Contains(page, "already the current release") {
		t.Fatal(page)
	}
	_, page = web.request("GET", restore+"?scope=org&release=0", nil, 200)
	if !strings.Contains(page, "empty starting release") || strings.Contains(page, "I read the original sources") {
		t.Fatal("incorrect restore-to-empty review")
	}
	beforeReads := reads.Load()
	_, page = web.request("POST", restore+"/prepare", form, 200)
	if reads.Load() <= beforeReads {
		t.Fatal("prepare did not re-read the release")
	}
	proof := proofFrom(page)
	web.request("POST", "/playbook/confirm", proof, 200)
	web.request("POST", "/playbook/confirm", proof, 409)
	check("playbook.restored", "restore_sha256", approval.Object{"op": "restore", "base": current, "target": older,
		"restore_sha256": hash(fmt.Sprintf(`{"base":%q,"op":"restore","subject":%q,"target":%q}`, current, subject, older))}, 1)

	web.request("GET", owners+"?scope=org&op=remove&person="+person, nil, 409)
	_, page = web.request("GET", owners+"?scope=org&op=add&person="+other, nil, 200)
	for _, want := range []string{"Before", "After", "24 hours", "Warning: added owners can confirm immediately", "private queue notice", person, other,
		"Current Owner", "@fixture-owner", "Other &lt;Person&gt;⟨U&#43;202E⟩", "@fixture-other"} {
		if !strings.Contains(page, want) {
			t.Errorf("owner-list review missing %q", want)
		}
	}
	form = formFrom(page, "base", "person", "op", "hash")
	cool.Store(true)
	for _, path := range []string{owners + "?scope=org", owners + "?scope=org&op=add&person=" + other} {
		_, page := web.request("GET", path, nil, 200)
		if !strings.Contains(page, "Current Owner") || !strings.Contains(page, "Read-only: you are cooling off") ||
			!strings.Contains(page, proposedAt.Add(24*time.Hour).UTC().Format("2006-01-02 15:04:05 UTC")) || strings.Contains(page, "/owners/prepare") {
			t.Fatal("cooling owner did not see a read-only owner preview with the deadline")
		}
	}
	web.request("POST", owners+"/prepare", form, 403)
	cool.Store(false)
	for _, mode := range []int32{1, 2, 3, 4} {
		actorMode.Store(mode)
		_, page := web.request("POST", owners+"/prepare", form, 409)
		if !strings.Contains(page, "active Signal person") || strings.Contains(page, "playbook-options") || posts.Load() != 1 {
			t.Fatal("an unconfirmed identity reached owner-list preparation")
		}
	}
	actorMode.Store(0)
	ownerMoved.Store(true)
	web.request("POST", owners+"/prepare", form, 409)
	ownerMoved.Store(false)
	_, page = web.request("POST", owners+"/prepare", form, 200)
	if !strings.Contains(page, "@fixture-other") || !strings.Contains(page, "Warning: added owners can confirm immediately") {
		t.Fatal("passkey page dropped the added owner's identity or warning")
	}
	proof = proofFrom(page)
	web.request("POST", "/playbook/confirm", proof, 200)
	web.request("POST", "/playbook/confirm", proof, 409)
	check("org.owners.set", "owners_sha256", approval.Object{"base": ownerBase, "owners": []any{person, other},
		"owners_sha256": hash(fmt.Sprintf(`{"base":%q,"owners":[%q,%q],"subject":%q,"type":"org.owners.set"}`, ownerBase, person, other, subject))}, 2)
	added.Store(true)
	addCandidate := owners + "?scope=org&op=add&person=" + author
	_, page = web.request("GET", addCandidate, nil, 200)
	addForm := formFrom(page, "base", "person", "op", "hash")
	actorMode.Store(2) // the listed owner was deactivated after the preview
	_, page = web.request("GET", owners+"?scope=org", nil, 200)
	if !strings.Contains(page, other+" · Inactive or could not verify") || !strings.Contains(page, "@fixture-other") {
		t.Fatal("owner list hid a deactivated owner")
	}
	_, page = web.request("GET", addCandidate, nil, 200)
	if !strings.Contains(page, "every owner in the resulting list must be an active Signal person") || strings.Contains(page, "/owners/prepare") {
		t.Fatal("add preview offered confirmation while retaining an inactive owner")
	}
	web.request("POST", owners+"/prepare", addForm, 409)
	if posts.Load() != 2 {
		t.Fatal("sent an owner claim that retained an inactive owner")
	}
	_, page = web.request("GET", owners+"?scope=org&op=remove&person="+other, nil, 200)
	if !strings.Contains(page, other+" · Inactive or could not verify") || !strings.Contains(page, "/owners/prepare") {
		t.Fatal("inactive owner could not be reviewed for removal")
	}
	form = formFrom(page, "base", "person", "op", "hash")
	_, page = web.request("POST", owners+"/prepare", form, 200)
	proof = proofFrom(page)
	needsServerConflict.Store(true)
	_, page = web.request("POST", "/playbook/confirm", proof, 409)
	if !strings.Contains(page, "base moved") || strings.Contains(page, "private upstream message") {
		t.Fatal("unsanitized or missing refusal")
	}
	web.request("POST", "/playbook/confirm", proof, 409)
	needsServerConflict.Store(false)
	actorMode.Store(1) // even an unresolvable departing owner can be removed
	_, page = web.request("POST", owners+"/prepare", form, 200)
	if !strings.Contains(page, other+" · Inactive or could not verify") {
		t.Fatal("passkey page hid the unresolvable departing owner's ID")
	}
	proof = proofFrom(page)
	web.request("POST", "/playbook/confirm", proof, 200)
	web.request("POST", "/playbook/confirm", proof, 409)
	for _, count := range []int32{4, 4} {
		check("org.owners.set", "owners_sha256", approval.Object{"base": ownerNext, "owners": []any{person},
			"owners_sha256": hash(fmt.Sprintf(`{"base":%q,"owners":[%q],"subject":%q,"type":"org.owners.set"}`, ownerNext, person, subject))}, count)
	}
}
