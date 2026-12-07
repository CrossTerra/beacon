package approvalserve

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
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
	"github.com/CrossTerra/beacon/internal/passkey"
	"github.com/CrossTerra/beacon/internal/testfixture/webauthntest"
	"github.com/CrossTerra/beacon/internal/vault"
	"github.com/CrossTerra/beacon/internal/webauthn"
)

func browserAssertion(t *testing.T, key *webauthntest.Key, opts map[string]string, bump bool) url.Values {
	t.Helper()
	enc := base64.RawURLEncoding
	challenge, err := enc.DecodeString(opts["challenge"])
	must(t, err)
	a, err := key.Assert(opts["rpId"], approval.LocalOrigin, challenge, bump)
	must(t, err)
	return url.Values{"nonce": {opts["nonce"]}, "credential_id": {enc.EncodeToString(a.CredentialID)},
		"client_data_json": {enc.EncodeToString(a.ClientDataJSON)}, "authenticator_data": {enc.EncodeToString(a.AuthenticatorData)}, "signature": {enc.EncodeToString(a.Signature)}}
}

func browserPasskey(t *testing.T, b browser, key *webauthntest.Key) browser {
	t.Helper()
	b.cookie = nil
	res, page := b.request("GET", "/sign-in", nil, 200)
	var opts map[string]string
	must(t, json.Unmarshal([]byte(capture(t, page, `id="sign-in-options">([^<]+)</script>`)), &opts))
	b.cookie = res.Cookies()[0]
	res, _ = b.request("POST", "/sign-in", browserAssertion(t, key, opts, true), 303)
	for _, cookie := range res.Cookies() {
		if cookie.Name == "beacon_"+approval.ReviewPort {
			b.cookie = cookie
			return b
		}
	}
	t.Fatal("missing passkey session cookie")
	return b
}

func TestServiceAnswersQuestionsWithFreshPasskey(t *testing.T) {
	const person = "act_01m6a6ft00e40r2081040g2081"
	const app = "act_01m6a6ft00e40r2081040g2082"
	const first = "evt_01m0000000e008000000000002"
	const second = "evt_01m0000000e008000000000003"
	const sealed = "evt_01m0000000e008000000000004"
	const sealedText = "sealed-question-fixture-must-not-leave-the-inbox"
	const appKey = "sig_fixture_approval_app"
	const prompt = "<script>questionFixture()</script>\u202e"
	const custom = "Café ☕\nSay \"hi\"."
	const long = 4000
	opts := options(t)
	var diagnostic bytes.Buffer
	opts.Diagnostics = &diagnostic
	key, _ := registerFixturePasskey(t, opts.StateDir)
	must(t, os.Remove(filepath.Join(opts.StateDir, "write-vault.json"))) // no write vault needed
	rp := webauthn.RelyingParty{ID: "localhost", Origin: approval.LocalOrigin}
	credentialHash := fmt.Sprintf("%x", sha256.Sum256(key.ID))
	var posts, lists, countAtSend atomic.Int32
	var reply atomic.Int32
	reply.Store(503)
	notices := make(chan string, 1)
	opts.Notify = func(ctx context.Context, s string) {
		select {
		case notices <- s:
		case <-ctx.Done():
		}
	}
	fake := egresstest.NewSignalServer(t, egresstest.Bearer("approval_app", appKey), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+appKey {
			t.Error("wrong question credential")
			w.WriteHeader(401)
			return
		}
		if r.Method == "GET" && r.URL.RequestURI() == "/api/queue?limit=1&text=false&person="+person {
			http.NotFound(w, r) // this fixture serves the questions API only
			return
		}
		if r.Method == "GET" && r.URL.RequestURI() == approval.SignalCapabilitiesPath {
			http.NotFound(w, r)
			return
		}
		if r.Method == "GET" && r.URL.RequestURI() == "/api/questions" {
			lists.Add(1)
			fmt.Fprintf(w, `{"questions":[
{"id":%q,"type":"question.asked","to":[%q],"created_at":"2026-12-02T11:00:00Z","thread_title":"<Thread>","metadata":{"questions":[{"header":"Résumé","question":%s,"options":[{"label":"Text","description":"Use text"}]},{"header":"Outputs","question":%q,"options":[{"label":"Table","description":"Use a table"},{"label":"Chart","description":"Use a chart"}],"multiple":true}]}},
{"id":%q,"type":"question.asked","to":[%q],"created_at":"2026-12-02T12:00:00Z","metadata":{"questions":[{"header":"Details","question":"Which details?","options":[]}]}},
{"id":%q,"type":"question.asked","to":[%q],"created_at":"2026-12-02T13:00:00Z","sealed":{"level":"owner+agents","opened":true},"metadata":{"questions":[{"header":"Sealed fixture","question":%q,"options":[]}]}}]}`,
				first, person, `"<script>questionFixture()</script>\u202e"`, strings.Repeat("界", long), second, person, sealed, person, sealedText)
			return
		}
		if r.Method != "POST" || r.URL.RequestURI() != "/api/questions/"+first && r.URL.RequestURI() != "/api/questions/"+second {
			t.Error("unexpected Signal request, including ordered record delivery")
			w.WriteHeader(400)
			return
		}
		posts.Add(1)
		// Check ordering at the point the fake receives the write.
		cred, err := passkey.SignInCredential(opts.StateDir, rp)
		journal, journalErr := os.ReadFile(filepath.Join(opts.StateDir, "journal.log"))
		if err != nil || journalErr != nil || cred.SignCount != uint32(countAtSend.Load()) ||
			bytes.Count(journal, []byte(`"kind":"question_answer_asserted"`)) != int(posts.Load()) {
			t.Error("send preceded counter persistence or the local marker")
		}
		var sent struct {
			Via       string
			Answers   []approval.QuestionSelection
			Assertion map[string]string
		}
		d := json.NewDecoder(r.Body)
		d.DisallowUnknownFields()
		err = d.Decode(&sent)
		at, atErr := time.Parse(time.RFC3339, sent.Assertion["at"])
		if err != nil || atErr != nil || !at.Equal(proposedAt) || len(sent.Assertion) != 3 || sent.Via != "approval_app" || sent.Assertion["credential_sha256"] != credentialHash {
			t.Error("wrong approval-app assertion envelope")
			w.WriteHeader(422)
			return
		}
		// Signal computes the hash after adding the stored headers. The first
		// expected digest comes from its vector, not the Beacon hash builder.
		wantHash := "sha256:387e7b0789ac316ba7768236c9ac06937df6fea2072148f43fec9f3503b5e7d8"
		valid := len(sent.Answers) == 2 && sent.Answers[0].Selected != nil && len(sent.Answers[0].Selected) == 0 &&
			sent.Answers[0].Custom == custom && strings.Join(sent.Answers[1].Selected, ",") == "Chart,Table" && sent.Answers[1].Custom == ""
		if r.URL.Path == "/api/questions/"+second {
			wantHash = fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(`{"answers":[{"custom":"More","header":"Details","selected":[]}],"question":"`+second+`"}`)))
			valid = len(sent.Answers) == 1 && sent.Answers[0].Selected != nil && len(sent.Answers[0].Selected) == 0 && sent.Answers[0].Custom == "More"
		}
		if !valid || sent.Assertion["answer_hash"] != wantHash {
			t.Error("submitted answer did not match Signal's normalized answer hash")
			w.WriteHeader(422)
			return
		}
		status := int(reply.Load())
		if status == 0 { // socket lost without a response
			conn, _, err := http.NewResponseController(w).Hijack()
			if err != nil {
				t.Error("fixture could not drop connection")
				return
			}
			conn.Close()
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		if status == 201 {
			io.WriteString(w, `{"event":{"id":"evt_01m0000000e008000000000009","type":"question.answered"},"replayed":false}`)
		} else {
			fmt.Fprintf(w, `{"error":{"message":%q}}`, "untrusted upstream response containing "+custom)
		}
	}), "capability_discovery", "question_answer", "playbook_inbox")
	t.Cleanup(fake.Close)
	must(t, os.WriteFile(filepath.Join(opts.StateDir, "action-providers.json"),
		[]byte(fmt.Sprintf(`{"signal":{"origin":%q,"actor_id":%q,"person_id":%q,"handle":"fixture"}}`, fake.URL, app, person)), 0o600))
	must(t, vault.Create(opts.StateDir))
	must(t, vault.Put(opts.StateDir, vault.SignalRecordBinding(fake.URL, app), appKey))
	open, stop := launchBrowser(t, opts)
	defer stop()
	select {
	case got := <-notices:
		if got != "3 questions waiting" {
			t.Fatal("not a counts-only notice")
		}
	case <-time.After(15 * time.Second):
		t.Fatal("missing notice")
	}
	open.request("POST", "/questions/prepare", url.Values{"csrf": {open.csrf}, "question": {first}}, 403)
	b := browserPasskey(t, open, key)
	other := browserPasskey(t, open, key)
	csrf := func(b browser) string {
		_, page := b.request("GET", "/", nil, 200)
		return capture(t, page, `name="csrf" value="([a-zA-Z0-9_-]+)"`)
	}
	b.csrf, other.csrf = csrf(b), csrf(other)
	_, home := b.request("GET", "/", nil, 200)
	for _, want := range []string{`type="radio" name="option-0"`, `type="checkbox" name="option-1"`, `name="custom-1"`, "Answer with passkey", "&lt;Thread&gt;", "questionFixture()&lt;/script&gt;⟨U&#43;202E⟩", strings.Repeat("界", long)} {
		if !strings.Contains(home, want) {
			t.Error("missing safe answer form or display")
		}
	}
	if strings.Contains(home, prompt) || strings.Contains(home, "\u202e") {
		t.Error("unescaped question text")
	}
	// Even an incorrect upstream response containing opened text must not
	// render that text or let a passkey session prepare an answer for the card.
	if !strings.Contains(home, "Sealed — answer in Signal") || strings.Contains(home, sealedText) || strings.Contains(home, `name="question" value="`+sealed+`"`) {
		t.Fatal("sealed question was not link-only")
	}
	_, declined := b.request("POST", "/questions/prepare", url.Values{"csrf": {b.csrf}, "question": {sealed}, "custom-0": {"fixture"}}, 409)
	if posts.Load() != 0 || strings.Contains(declined, "answer-options") || strings.Contains(declined, sealedText) {
		t.Fatal("sealed question reached the answer flow")
	}
	prepare := func(id, text string) map[string]string {
		t.Helper()
		form := url.Values{"csrf": {b.csrf}, "question": {id}, "custom-0": {text}}
		if id == first {
			form.Set("option-0", "")
			form["option-1"] = []string{"1", "0"}
			form.Set("custom-1", "\ufeff ")
		}
		_, page := b.request("POST", "/questions/prepare", form, 200)
		var data map[string]string
		must(t, json.Unmarshal([]byte(capture(t, page, `id="answer-options">([^<]+)</script>`)), &data))
		if strings.Contains(page, "prf_output") || !strings.Contains(page, "Review your answer") {
			t.Fatal("wrong ceremony")
		}
		return data
	}
	submit := func(who browser, data url.Values, status int) string {
		t.Helper()
		data.Set("csrf", who.csrf)
		_, page := who.request("POST", "/questions/answer", data, status)
		return page
	}
	correct := "\ufeff " + strings.ReplaceAll(custom, "\n", "\r\n") + "\u2029"
	old := prepare(first, "different answer text")
	proof := browserAssertion(t, key, old, true)
	newHold := prepare(first, correct)
	submit(b, url.Values{"nonce": {newHold["nonce"]}}, 400)
	proof.Set("nonce", newHold["nonce"])
	submit(b, proof, 401)
	newHold = prepare(first, correct)
	key.Flags(true, false)
	submit(b, browserAssertion(t, key, newHold, true), 401)
	key.Flags(true, true)
	newHold = prepare(first, correct)
	proof = browserAssertion(t, key, newHold, true)
	submit(open, proof, 403)
	submit(other, proof, 409)
	if posts.Load() != 0 {
		t.Fatal("sent without a matching fresh user-verified assertion")
	}
	countAtSend.Store(int32(key.SignCount))
	if page := submit(b, proof, 503); !strings.Contains(page, "Not sent, try again") || strings.Contains(page, "untrusted upstream") {
		t.Fatal("5xx outcome disclosed upstream content or omitted retry guidance")
	}
	submit(b, proof, 409)
	if posts.Load() != 1 {
		t.Fatal("replayed the assertion or retried the write")
	}
	// A newly signed but non-increasing counter is not fresh enough.
	newHold = prepare(first, correct)
	key.SignCount--
	submit(b, browserAssertion(t, key, newHold, true), 401)
	reply.Store(0)
	proof = browserAssertion(t, key, prepare(first, correct), true)
	countAtSend.Store(int32(key.SignCount))
	if page := submit(b, proof, 503); !strings.Contains(page, "Not sent, try again") {
		t.Fatal("lost response omitted retry guidance")
	}
	reply.Store(201)
	newHold = prepare(first, correct)
	proof = browserAssertion(t, key, newHold, true)
	countAtSend.Store(int32(key.SignCount))
	if page := submit(b, proof, 200); !strings.Contains(page, "Answered.") {
		t.Fatal("success not shown")
	}
	_, home = b.request("GET", "/", nil, 200)
	if strings.Contains(home, first) || !strings.Contains(home, second) {
		t.Fatal("answered card did not disappear")
	}
	reply.Store(409)
	proof = browserAssertion(t, key, prepare(second, "More"), true)
	countAtSend.Store(int32(key.SignCount))
	if page := submit(b, proof, 409); !strings.Contains(page, "already answered, dismissed or withdrawn") {
		t.Fatal("conflict not shown")
	}
	if posts.Load() != 4 || lists.Load() != 1 {
		t.Fatal("unexpected egress")
	}
	stop()
	journal, err := os.ReadFile(filepath.Join(opts.StateDir, "journal.log"))
	must(t, err)
	for _, forbidden := range []string{first, second, sealedText, "questionFixture", custom, "different answer text", "387e7b0789", "\"seq\"", appKey} {
		if bytes.Contains(journal, []byte(forbidden)) || strings.Contains(diagnostic.String(), forbidden) {
			t.Fatal("content or sequence in journal or diagnostics")
		}
	}
	j, err := approval.OpenJournal(opts.StateDir, proposedAt, "")
	must(t, err)
	defer j.Close()
	if got := j.DeliveryStatus(); got != (approval.DeliveryStatus{}) {
		t.Fatal("question markers entered ordered delivery")
	}
}
