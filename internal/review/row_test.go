package review

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/egress/egresstest"
	"github.com/CrossTerra/beacon/internal/personal"
)

func rowPost(s *Site, cookie *http.Cookie, path string, values url.Values, fragment bool) *httptest.ResponseRecorder {
	values.Set("csrf", csrfToken(cookie.Value))
	r := s.request(http.MethodPost, path, strings.NewReader(values.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Origin", s.origin.URL())
	r.AddCookie(cookie)
	if fragment {
		r.Header.Set("Beacon-Fragment", "row")
	}
	return request(s, r)
}

// Used only around synchronous fixture handlers, never enrollment or signing.
func withRowFixtureNonce(run func() *httptest.ResponseRecorder) *httptest.ResponseRecorder {
	real := rand.Reader
	rand.Reader = bytes.NewReader(bytes.Repeat([]byte{0x59}, 1024))
	defer func() { rand.Reader = real }()
	return run()
}

func TestRowAndPageProduceIdenticalCeremonies(t *testing.T) {
	s, _, key, prf := registeredPreview(t)
	cookie := softSignIn(t, s, key)
	p := addPost(t, s)
	const id = "evt_01m0000000e008000000000001"
	const person = "act_01m0000000e008000000000001"
	draft := approval.PlaybookDraft{ID: id, Hash: "sha256:" + strings.Repeat("a", 64), Proposer: person, Scope: "org"}
	read := func(context.Context, string, []string) ([]approval.PlaybookDraft, error) {
		return []approval.PlaybookDraft{draft}, nil
	}
	s.SetPlaybook(Playbook{
		Inbox: func() (approval.PlaybookInbox, bool) {
			return approval.PlaybookInbox{Asks: []approval.PlaybookAsk{{ID: id, Scope: "org", Proposer: person}},
				OwnDrafts: []approval.PlaybookOwnDraft{{ID: id, Scope: "org", Hash: draft.Hash, Author: person}}}, true
		},
		Preview: read, Drafts: read, Capability: func(string) string { return "" },
		Confirm: func(approval.FrozenPlaybookBatch, []byte, time.Time) approval.PlaybookSendResult {
			return approval.PlaybookPublished
		},
		Decide: func(approval.FrozenPlaybookDecision, string, []byte, time.Time) approval.PlaybookDecisionResult {
			return approval.PlaybookDecisionResult{Result: approval.PlaybookDecided}
		},
	})
	store := personal.Store{Dir: s.state, Binding: personal.Binding{Origin: "https://example.test", Person: person, Handle: "fixture"}}
	must(t, store.Observe(personal.NewRestrictions([]string{"gmail:*"}), slices.Values([]string{"gmail:fixture:thread:one"})))
	s.SetPersonalRestrictions(store)
	fake := egresstest.NewSignalServer(t, egresstest.Bearer("approval_app", egresstest.ApprovalAppToken), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.RequestURI() != "/api/questions" {
			t.Error("unexpected request to question fixture")
		}
		_, _ = w.Write([]byte(`{"questions":[{"id":"` + id + `","type":"question.asked","to":["` + person + `"],"created_at":"2026-12-02T11:00:00Z","metadata":{"questions":[{"header":"Format","question":"Which format?","options":[]}]}}]}`))
	}))
	t.Cleanup(fake.Close)
	questions, err := approval.ReadOpenQuestions(t.Context(), fake.URL, person, egresstest.ApprovalApp)
	must(t, err)
	s.SetQuestions(func() ([]approval.OpenQuestion, bool) { return questions, true })
	s.SetQuestionAnswers(func(context.Context, approval.FrozenQuestionAnswer, []byte, time.Time) approval.QuestionSendResult {
		return approval.QuestionAnswered
	}, nil)

	// Each surface starts from the same journal bytes, with the same journal
	// ID, proposal version, browser session, credential, clock and nonce.
	baseline, err := os.ReadFile(filepath.Join(s.state, "journal.log"))
	must(t, err)
	for _, tc := range []struct {
		prepare, finish, options string
		form                     url.Values
		pageResult               int
	}{
		{"/freeze", "/approve", "ceremony", url.Values{"id": {p.ID}, "version": {strconv.FormatInt(p.Version, 10)}}, 200},
		{"/playbook/prepare", "/playbook/confirm", "playbook-options", url.Values{"scope": {"org"}, "selected": {id + "/" + draft.Hash}, "read": {id}}, 200},
		{playbookDeclinePath, "/playbook/confirm", "playbook-options", url.Values{"scope": {"org"}, "selected": {id + "/" + draft.Hash}, "reason": {"Not ready"}}, 200},
		{playbookWithdrawPath, "/playbook/confirm", "playbook-options", url.Values{"scope": {"org"}, "selected": {id + "/" + draft.Hash}}, 200},
		{"/questions/prepare", "/questions/answer", "answer-options", url.Values{"question": {id}, "version": {questionVersion(questions[0])}, "custom-0": {"Plain text"}}, 303},
		{personalPrepare, personalConfirm, "personal-options", url.Values{"stem": {"gmail:"}, "op": {"confirm"}}, 303},
	} {
		t.Run(tc.prepare, func(t *testing.T) {
			options := regexp.MustCompile(`id="` + tc.options + `">([^<]+)</script>`)
			var pageOptions string
			var pageFrames []byte
			for _, fragment := range []bool{false, true} {
				dir := privateTempDir(t)
				path := filepath.Join(dir, "journal.log")
				must(t, os.WriteFile(path, baseline, 0o600))
				j, err := approval.OpenJournal(dir, start, "")
				must(t, err)
				t.Cleanup(func() { _ = j.Close() })
				s.journal = j
				if tc.finish == personalConfirm {
					must(t, store.SetConfirmed("gmail:", false))
				}
				prepared := withRowFixtureNonce(func() *httptest.ResponseRecorder {
					return rowPost(s, cookie, tc.prepare, tc.form, fragment)
				})
				expectStatus(t, prepared, 200)
				body := prepared.Body.String()
				match := options.FindStringSubmatch(body)
				if len(match) != 2 {
					t.Fatalf("no challenge options: %s", body)
				}
				if fragment {
					assertContains(t, body, "data-row-fragment", "data-review-heading")
					assertOutputOmits(t, body, "<!doctype", "src=\"/static/")
					if prepared.Header().Get("Beacon-Review-Milliseconds") == "" || match[1] != pageOptions {
						t.Fatal("fragment and page have different challenge options for the same hold and nonce")
					}
				} else {
					assertContains(t, body, "<!doctype")
					pageOptions = match[1]
				}
				want := tc.pageResult
				if fragment {
					want = 200
				}
				var proof url.Values
				if tc.options == "ceremony" {
					o := ceremonyOptions(t, body)
					proof = signInValues(t, key, rpID(s.origin.Host()), s.origin.URL(), o.Nonce, o.Challenge, true)
					proof.Set("prf_output", base64.RawURLEncoding.EncodeToString(prf))
				} else {
					var o playbookOptions
					must(t, json.Unmarshal([]byte(match[1]), &o))
					proof = signInValues(t, key, o.RPID, s.origin.URL(), o.Nonce, o.Challenge, true)
				}
				result := withRowFixtureNonce(func() *httptest.ResponseRecorder {
					return rowPost(s, cookie, tc.finish, proof, fragment)
				})
				expectStatus(t, result, want)
				if fragment {
					assertContains(t, result.Body.String(), `role="status"`)
					assertOutputOmits(t, result.Body.String(), "executed")
				}
				expectStatus(t, rowPost(s, cookie, tc.finish, proof, fragment), 409)
				frames, err := os.ReadFile(path)
				must(t, err)
				if fragment && !bytes.Equal(pageFrames, frames) {
					t.Fatal("fragment and page wrote different journal frames")
				}
				pageFrames = frames
			}
		})
	}
}

func TestRowReviewRefusesStaleAndReplacedHolds(t *testing.T) {
	at := start
	s, cookie, key, prf := registeredPreviewAt(t, makeOrigin(t, approval.LocalOrigin, ""), func() time.Time { return at })
	j := s.journal.(*approval.Journal)
	p, other := addPost(t, s), addPost(t, s)
	version := strconv.FormatInt(p.Version, 10)
	prepare := func(id string, fragment bool) ceremonyOpts {
		w := rowPost(s, cookie, "/freeze", url.Values{"id": {id}, "version": {version}}, fragment)
		expectStatus(t, w, 200)
		return ceremonyOptions(t, w.Body.String())
	}
	proof := func(o ceremonyOpts, challenge string) url.Values {
		v := signInValues(t, key, rpID(s.origin.Host()), s.origin.URL(), o.Nonce, challenge, true)
		v.Set("prf_output", base64.RawURLEncoding.EncodeToString(prf))
		return v
	}
	for _, path := range []string{"/freeze", "/decline"} {
		w := rowPost(s, cookie, path, url.Values{"id": {p.ID}, "version": {strconv.FormatInt(p.Version+1, 10)}}, true)
		expectStatus(t, w, 409)
		assertContains(t, w.Body.String(), "changed")
		assertOutputOmits(t, w.Body.String(), "ceremony-go")
	}
	o := prepare(p.ID, true)
	prepare(other.ID, true) // another row
	expectStatus(t, rowPost(s, cookie, "/approve", proof(o, o.Challenge), true), 409)
	o = prepare(p.ID, true)
	prepare(other.ID, false) // another tab with the same cookie
	expectStatus(t, rowPost(s, cookie, "/approve", proof(o, o.Challenge), true), 409)
	o = prepare(p.ID, true)
	at = at.Add(2 * time.Minute)
	expectStatus(t, rowPost(s, cookie, "/approve", proof(o, o.Challenge), true), 409)
	o = prepare(p.ID, true)
	basis := prepare(p.ID, true)
	expectStatus(t, rowPost(s, cookie, "/approve", proof(basis, o.Challenge), true), 401)
	expectStatus(t, rowPost(s, cookie, "/approve", proof(basis, basis.Challenge), true), 409)
	o = prepare(p.ID, true)
	must(t, j.Decline(p.ID, "Already decided", at))
	w := rowPost(s, cookie, "/approve", proof(o, o.Challenge), true)
	expectStatus(t, w, 409)
	assertContains(t, w.Body.String(), `role="alert"`)
	assertOutputOmits(t, w.Body.String(), "ceremony-go")
}

func TestRowHeaderDoesNotChangeRequestGuards(t *testing.T) {
	s, cookie, _, _ := registeredPreview(t)
	p := addPost(t, s)
	for _, failure := range []string{"origin", "csrf", "session", "host"} {
		var page *httptest.ResponseRecorder
		for _, fragment := range []bool{false, true} {
			form := url.Values{"id": {p.ID}, "csrf": {csrfToken(cookie.Value)}}
			if failure == "csrf" {
				form.Set("csrf", "wrong")
			}
			r := s.request("POST", "/freeze", strings.NewReader(form.Encode()))
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			r.Header.Set("Origin", s.origin.URL())
			if failure == "origin" {
				r.Header.Set("Origin", "https://example.test")
			}
			if failure == "host" {
				r.Host = "example.test"
			}
			if failure != "session" {
				r.AddCookie(cookie)
			}
			if fragment {
				r.Header.Set("Beacon-Fragment", "row")
			}
			w := request(s, r)
			expectStatus(t, w, 403)
			if fragment && w.Body.String() != page.Body.String() {
				t.Fatalf("%s guard changed with the header", failure)
			}
			page = w
		}
	}
}
