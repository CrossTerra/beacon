package review

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"html"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/passkey"
	"github.com/CrossTerra/beacon/internal/testfixture/webauthntest"
	"github.com/CrossTerra/beacon/internal/webauthn"
)

// A trusted binding with no execution wiring is still recorded-only.
func (s *Site) SetResolver(fn func(approval.Proposal) (approval.Binding, error)) {
	s.SetActions(Actions{Resolve: func(_ context.Context, p approval.Proposal) (approval.Resolved, error) {
		b, err := fn(p)
		return approval.Resolved{Binding: b}, err
	}})
}

func TestAssertionApprovesTheFrozenBatchAndDoesNotStart(t *testing.T) {
	dir := filepath.Join(privateTempDir(t), "state")
	code, err := passkey.Issue(dir, start)
	must(t, err)
	rp := webauthn.RelyingParty{ID: "localhost", Origin: approval.LocalOrigin}
	createCh, assertCh, _, err := passkey.Begin(dir, rp, code, start)
	must(t, err)
	key, err := webauthntest.Generate(webauthntest.AlgES256)
	must(t, err)
	created, err := key.Register("localhost", approval.LocalOrigin, createCh)
	must(t, err)
	wrapped, err := key.Assert("localhost", approval.LocalOrigin, assertCh, false)
	must(t, err)
	prf := bytes32()
	j, err := approval.OpenJournal(dir, start, "")
	must(t, err)
	t.Cleanup(func() { j.Close() })
	must(t, passkey.Finish(dir, rp, passkey.Ceremony{
		ClientDataJSON: created.ClientDataJSON, AttestationObject: created.AttestationObject, PRFEnabled: true,
	}, passkey.Ceremony{
		ClientDataJSON: wrapped.ClientDataJSON, AuthenticatorData: wrapped.AuthenticatorData,
		Signature: wrapped.Signature, CredentialID: wrapped.CredentialID, PRFOutput: append([]byte(nil), prf...),
	}, start))
	s := New(makeOrigin(t, approval.LocalOrigin, ""), j, func() time.Time { return start })
	s.SetState(dir)
	s.SetResolver(func(p approval.Proposal) (approval.Binding, error) {
		return approval.Binding{Origin: "https://slack.com", Account: "slack:user:U1", Destination: approval.Object{
			"workspace": p.Params["workspace"], "channel": p.Params["channel"], "thread_ts": p.Params["thread_ts"],
		}}, nil
	})
	var ids []string
	for range 2 {
		p, err := j.Add(approval.Request{Type: approval.Post, Agent: "bosun", Reason: "Because.", Params: approval.Object{
			"workspace": "T1", "channel": "C1", "thread_ts": nil, "text": "Fixture.",
		}}, approval.PeerLabel{}, start)
		must(t, err)
		ids = append(ids, p.ID)
	}
	cookie := signIn(t, s)
	home := s.request("GET", "/", nil)
	home.AddCookie(cookie)
	landing := request(s, home)
	expectStatus(t, landing, http.StatusOK)
	strip, _, _ := strings.Cut(landing.Body.String(), `<div id="incoming"`)
	wantFirst := `type="checkbox" name="id" value="` + ids[0] + `"`
	wantSecond := `type="checkbox" name="id" value="` + ids[1] + `"`
	if i, k := strings.Index(strip, wantFirst), strings.Index(strip, wantSecond); i < 0 || k <= i ||
		!strings.Contains(strip, `action="/freeze"`) || !strings.Contains(strip, `name="csrf" value="`+csrfToken(cookie.Value)+`"`) ||
		!strings.Contains(strip, "Review selected (up to 10)") {
		t.Fatal("homepage does not offer the existing batch form in proposal order")
	}
	form := url.Values{"csrf": {csrfToken(cookie.Value)}}
	form["id"] = []string{ids[1], ids[0]} // Form order cannot change the order shown on the desk.
	r := s.request("POST", "/freeze", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Origin", s.origin.URL())
	r.AddCookie(cookie)
	w := request(s, r)
	expectStatus(t, w, http.StatusOK)
	page := w.Body.String()
	assertOutputOmits(t, page, refreshScript, `http-equiv="refresh"`)
	if i, k := strings.Index(page, ids[0]), strings.Index(page, ids[1]); i < 0 || k <= i {
		t.Fatal("freeze did not keep the pending list's order")
	}
	if strings.Count(page, declineFormAction) != len(ids) ||
		strings.Count(page, "Declining this ends this review; the others stay pending.") != len(ids) {
		t.Fatal("batch review did not explain each Decline control")
	}
	opts := ceremonyOptions(t, page)
	item := s.held[opts.Nonce]
	if len(item.items) != 2 || item.items[0].ID != ids[0] || item.items[1].ID != ids[1] {
		t.Fatal("assertion order differed from display order")
	}
	challenge, err := base64.RawURLEncoding.DecodeString(opts.Challenge)
	must(t, err)
	asserted, err := key.Assert("localhost", approval.LocalOrigin, challenge, false)
	must(t, err)
	post := url.Values{
		"csrf":               {csrfToken(cookie.Value)},
		"nonce":              {opts.Nonce},
		"credential_id":      {base64.RawURLEncoding.EncodeToString(asserted.CredentialID)},
		"client_data_json":   {base64.RawURLEncoding.EncodeToString(asserted.ClientDataJSON)},
		"authenticator_data": {base64.RawURLEncoding.EncodeToString(asserted.AuthenticatorData)},
		"signature":          {base64.RawURLEncoding.EncodeToString(asserted.Signature)},
		"prf_output":         {base64.RawURLEncoding.EncodeToString(prf)},
	}
	r = s.request("POST", "/approve", strings.NewReader(post.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Origin", s.origin.URL())
	r.AddCookie(cookie)
	w = request(s, r)
	expectStatus(t, w, http.StatusOK)
	assertOutputOmits(t, w.Body.String(), refreshScript, `http-equiv="refresh"`)
	for _, id := range ids {
		view, _, err := j.Get(id, start)
		must(t, err)
		if view.Status != "approved" {
			t.Fatalf("status %s", view.Status)
		}
		if _, err := j.Start(id, start); err != nil {
			t.Fatal(err)
		}
	}
}

func TestRunCannotJoinABatch(t *testing.T) {
	s, j := site(t, false, nil)
	s.SetResolver(func(approval.Proposal) (approval.Binding, error) {
		return approval.Binding{}, nil
	})
	run, err := j.Add(approval.Request{Type: approval.Run, Agent: "bosun", Reason: "Because.", Params: approval.Object{
		"checkout": "signal", "prompt": "Read it.", "model": "a/b",
	}}, approval.PeerLabel{}, start)
	must(t, err)
	post, err := j.Add(approval.Request{Type: approval.Post, Agent: "bosun", Reason: "Because.", Params: approval.Object{
		"workspace": "T1", "channel": "C1", "thread_ts": nil, "text": "Fixture.",
	}}, approval.PeerLabel{}, start)
	must(t, err)
	cookie := signIn(t, s)
	form := url.Values{"csrf": {csrfToken(cookie.Value)}}
	form.Add("id", run.ID)
	form.Add("id", post.ID)
	r := s.request("POST", "/freeze", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Origin", s.origin.URL())
	r.AddCookie(cookie)
	w := request(s, r)
	expectStatus(t, w, http.StatusBadRequest)
}

func TestFreezeNonceIsBoundToTheSessionAndANewFreezeCancelsTheOld(t *testing.T) {
	s, cookie, key, prf := registeredPreview(t)
	p := addPost(t, s)
	first := freezeNonce(t, s, cookie, p.ID)
	second := freezeNonce(t, s, cookie, p.ID)
	postApproval(t, s, cookie, key, prf, first.Nonce, first.Challenge, http.StatusConflict)
	other := signIn(t, s)
	postApproval(t, s, other, key, prf, second.Nonce, second.Challenge, http.StatusConflict)
	postApproval(t, s, cookie, key, prf, second.Nonce, second.Challenge, http.StatusOK)
}

func TestRefreezeAndFinalApprovalCommitAreSerialized(t *testing.T) {
	s, cookie, _, prf := registeredPreview(t)
	defer clear(prf)
	p := addPost(t, s)
	first := freezeNonce(t, s, cookie, p.ID)
	old := s.held[first.Nonce] // model an assertion already being verified
	second := freezeNonce(t, s, cookie, p.ID)
	current := s.held[second.Nonce]
	commits := 0
	s.actions.Approve = func(Claim, []approval.Frozen, []byte, []byte, []byte, io.Closer) error {
		commits++
		if s.sessions.mu.TryLock() {
			s.sessions.mu.Unlock()
			t.Fatal("refreeze could change the revision before the approval commits")
		}
		return nil
	}
	if err := s.commitApproval(noClaim{}, old, nil); !errors.Is(err, approval.ErrStale) || commits != 0 {
		t.Fatalf("a refrozen selection reached the commit: %v", err)
	}
	must(t, s.commitApproval(noClaim{}, current, nil))
	if commits != 1 {
		t.Fatal("current selection was not committed")
	}
}

type fixturePin struct{ closed int }

func (p *fixturePin) Close() error { p.closed++; return nil }

func TestFreezePinsAreClosedWhenSupersededExpiredOrShutDown(t *testing.T) {
	s, cookie, _, prf := registeredPreview(t)
	defer clear(prf)
	j := s.journal.(*approval.Journal)
	p, err := j.Add(approval.Request{Type: approval.Run, Agent: "fixture", Reason: "fixture", Params: approval.Object{
		"checkout": "test", "model": "test/model", "prompt": "fixture",
	}}, approval.PeerLabel{}, s.now())
	must(t, err)
	var pins []*fixturePin
	s.SetActions(Actions{Resolve: func(_ context.Context, p approval.Proposal) (approval.Resolved, error) {
		pin := new(fixturePin)
		pins = append(pins, pin)
		return approval.Resolved{Binding: approval.Binding{Account: "macos:user:fixture", Destination: approval.Object{
			"checkout_id": "vol:1/inode:2", "branch": "main",
		}}, Pin: pin}, nil
	}})
	freezeNonce(t, s, cookie, p.ID)
	if pins[0].closed != 0 {
		t.Fatal("checkout was unpinned before approval")
	}
	freezeNonce(t, s, cookie, p.ID)
	if pins[0].closed != 1 || pins[1].closed != 0 {
		t.Fatal("refreeze did not release exactly the old pin")
	}
	s.ExpireChallenges(s.now().Add(2 * time.Minute))
	if pins[1].closed != 1 {
		t.Fatal("expired challenge still owns a checkout pin")
	}
	freezeNonce(t, s, cookie, p.ID)
	s.CloseChallenges()
	if pins[2].closed != 1 {
		t.Fatal("shutdown did not release the checkout pin")
	}
}

func TestNoNonceIsHeldWhenTheCeremonyCannotBeBuilt(t *testing.T) {
	s, j := site(t, false, nil)
	s.SetResolver(func(p approval.Proposal) (approval.Binding, error) {
		return approval.Binding{Origin: "https://slack.com", Account: "slack:user:U1", Destination: approval.Object{
			"workspace": p.Params["workspace"], "channel": p.Params["channel"], "thread_ts": p.Params["thread_ts"],
		}}, nil
	})
	p := addPost(t, s)
	cookie := signIn(t, s)
	form := url.Values{"csrf": {csrfToken(cookie.Value)}, "id": {p.ID}}
	r := s.request("POST", "/freeze", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Origin", s.origin.URL())
	r.AddCookie(cookie)
	w := request(s, r)
	expectStatus(t, w, http.StatusConflict)
	if len(s.held) != 0 {
		t.Fatal("nonce held before the ceremony existed")
	}
	_ = j
}

func TestApprovalStoresANonZeroSignCount(t *testing.T) {
	s, cookie, key, prf := registeredPreview(t)
	key.SignCount = 0
	p := addPost(t, s)
	opts := freezeNonce(t, s, cookie, p.ID)
	challenge, err := base64.RawURLEncoding.DecodeString(opts.Challenge)
	must(t, err)
	asserted, err := key.Assert("localhost", approval.LocalOrigin, challenge, true)
	must(t, err)
	post := url.Values{
		"csrf":               {csrfToken(cookie.Value)},
		"nonce":              {opts.Nonce},
		"credential_id":      {base64.RawURLEncoding.EncodeToString(asserted.CredentialID)},
		"client_data_json":   {base64.RawURLEncoding.EncodeToString(asserted.ClientDataJSON)},
		"authenticator_data": {base64.RawURLEncoding.EncodeToString(asserted.AuthenticatorData)},
		"signature":          {base64.RawURLEncoding.EncodeToString(asserted.Signature)},
		"prf_output":         {base64.RawURLEncoding.EncodeToString(prf)},
	}
	r := s.request("POST", "/approve", strings.NewReader(post.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Origin", s.origin.URL())
	r.AddCookie(cookie)
	w := request(s, r)
	expectStatus(t, w, http.StatusOK)
	creds, err := passkey.List(s.state)
	must(t, err)
	if creds[0].SignCount == 0 {
		t.Fatal("sign count was not stored")
	}
	r = s.request("POST", "/approve", strings.NewReader(post.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Origin", s.origin.URL())
	r.AddCookie(cookie)
	w = request(s, r)
	expectStatus(t, w, http.StatusConflict)
}

type ceremonyOpts struct{ Challenge, Nonce string }

func ceremonyOptions(t *testing.T, page string) ceremonyOpts {
	t.Helper()
	const sep = `id="ceremony">`
	_, raw, ok := strings.Cut(page, sep)
	if !ok {
		t.Fatal("missing ceremony")
	}
	raw, _, _ = strings.Cut(raw, "</script>")
	var opts ceremonyOpts
	must(t, json.Unmarshal([]byte(raw), &opts))
	return opts
}

func registeredPreview(t *testing.T) (*Site, *http.Cookie, *webauthntest.Key, []byte) {
	t.Helper()
	return registeredPreviewAt(t, makeOrigin(t, approval.LocalOrigin, ""), func() time.Time { return start })
}

func registeredPreviewAt(t *testing.T, origin approval.Origin, now func() time.Time) (*Site, *http.Cookie, *webauthntest.Key, []byte) {
	t.Helper()
	dir := filepath.Join(privateTempDir(t), "state")
	code, err := passkey.Issue(dir, start)
	must(t, err)
	rp := webauthn.RelyingParty{ID: rpID(origin.Host()), Origin: origin.URL()}
	createCh, assertCh, _, err := passkey.Begin(dir, rp, code, start)
	must(t, err)
	key, err := webauthntest.Generate(webauthntest.AlgES256)
	must(t, err)
	created, err := key.Register(rp.ID, rp.Origin, createCh)
	must(t, err)
	wrapped, err := key.Assert(rp.ID, rp.Origin, assertCh, false)
	must(t, err)
	prf := bytes32()
	j, err := approval.OpenJournal(dir, start, "")
	must(t, err)
	t.Cleanup(func() { j.Close() })
	must(t, passkey.Finish(dir, rp, passkey.Ceremony{
		ClientDataJSON: created.ClientDataJSON, AttestationObject: created.AttestationObject, PRFEnabled: true,
	}, passkey.Ceremony{
		ClientDataJSON: wrapped.ClientDataJSON, AuthenticatorData: wrapped.AuthenticatorData,
		Signature: wrapped.Signature, CredentialID: wrapped.CredentialID, PRFOutput: append([]byte(nil), prf...),
	}, start))
	s := New(origin, j, now)
	s.SetState(dir)
	s.SetResolver(func(p approval.Proposal) (approval.Binding, error) {
		return approval.Binding{Origin: "https://slack.com", Account: "slack:user:U1", Destination: approval.Object{
			"workspace": p.Params["workspace"], "channel": p.Params["channel"], "thread_ts": p.Params["thread_ts"],
		}}, nil
	})
	return s, signIn(t, s), key, prf
}

func addPost(t *testing.T, s *Site) approval.Proposal {
	t.Helper()
	j := s.journal.(*approval.Journal)
	p, err := j.Add(approval.Request{Type: approval.Post, Agent: "bosun", Reason: "Because.", Params: approval.Object{
		"workspace": "T1", "channel": "C1", "thread_ts": nil, "text": "Fixture.",
	}}, approval.PeerLabel{}, start)
	must(t, err)
	return p
}

func TestUnavailableFreezeShowsReadDetailAndLeavesProposalPending(t *testing.T) {
	s, cookie, _, _ := registeredPreview(t)
	j := s.journal.(*approval.Journal)
	p, err := j.Add(approval.Request{Type: approval.Merge, Reason: "Fixture.", Agent: "fixture", Params: approval.Object{
		"repo": "acme/fixture", "number": int64(23), "base": "main", "head": strings.Repeat("a", 40), "method": "squash",
	}}, approval.PeerLabel{}, start)
	must(t, err)
	const detail = "GitHub reviews: the read deadline expired"
	s.SetResolver(func(approval.Proposal) (approval.Binding, error) {
		return approval.Binding{}, approval.Refusal{Code: "unavailable", Detail: detail}
	})
	form := url.Values{"csrf": {csrfToken(cookie.Value)}, "id": {p.ID}}
	r := s.request("POST", "/freeze", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Origin", s.origin.URL())
	r.AddCookie(cookie)
	w := request(s, r)
	expectStatus(t, w, http.StatusConflict)
	page := w.Body.String()
	if !strings.Contains(page, detail) || !strings.Contains(page, "did not approve or execute anything") ||
		strings.Contains(page, `action="/approve"`) || len(s.held) != 0 {
		t.Fatal("refusal did not explain the failed read or advertised an approval")
	}
	v, _, err := j.Get(p.ID, start)
	must(t, err)
	if v.Status != "pending" || v.Version != p.Version {
		t.Fatal("a failed freeze changed the proposal")
	}
}

func TestPRCreateReviewRendersEscapedDraftAndCounts(t *testing.T) {
	s, cookie, _, _ := registeredPreview(t)
	const title = `<img src=x onerror="bad()">`
	const body = "**hello**\n<script>bad()</script>\u202E"
	sha := strings.Repeat("a", 40)
	p, err := s.journal.(*approval.Journal).Add(approval.Request{Type: approval.PRCreate, Agent: "fixture", Reason: "Fixture.", Params: approval.Object{
		"repo": "acme/fixture", "head": "topic/ready", "head_sha": sha, "base": "main", "title": title, "body": body, "draft": true,
	}}, approval.PeerLabel{}, start)
	must(t, err)
	s.actions.Resolve = func(context.Context, approval.Proposal) (approval.Resolved, error) {
		return approval.Resolved{Binding: approval.Binding{Origin: "https://api.github.com", Account: "github:user:1",
			Destination: approval.Object{"head": "topic/ready", "base": "main", "repository_id": int64(10)}},
			Facts: approval.Object{"Diffstat at review (display only)": "2 commits · 3 files · +4 / −1 lines"}}, nil
	}
	f := url.Values{"csrf": {csrfToken(cookie.Value)}, "id": {p.ID}}
	r := s.request("POST", "/freeze", strings.NewReader(f.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Origin", s.origin.URL())
	r.AddCookie(cookie)
	w := request(s, r)
	expectStatus(t, w, http.StatusOK)
	page := w.Body.String()
	for _, want := range []string{"Open a pull request", "acme/fixture", "main", "←", "topic/ready", sha, "Draft pull request", "**hello**", "⟨U+202E⟩", "2 commits · 3 files · +4 / −1 lines"} {
		if !strings.Contains(html.UnescapeString(page), want) {
			t.Errorf("missing %q", want)
		}
	}
	if strings.Contains(page, title) || strings.Contains(page, "<script>bad()</script>") || !strings.Contains(page, "&lt;img") || !strings.Contains(page, "&lt;script&gt;") {
		t.Fatal("unescaped draft markup")
	}
}

type freezeDeadlineRecorder struct {
	*httptest.ResponseRecorder
	deadlines []time.Time
	err       error
}

func (w *freezeDeadlineRecorder) SetWriteDeadline(at time.Time) error {
	w.deadlines = append(w.deadlines, at)
	return w.err
}

func TestFreezeExtendsWriteDeadlineOnlyAfterValidation(t *testing.T) {
	s, cookie, _, prf := registeredPreview(t)
	defer clear(prf)
	p := addPost(t, s)
	resolves := 0
	var resolveDeadline time.Time
	s.SetActions(Actions{Resolve: func(ctx context.Context, p approval.Proposal) (approval.Resolved, error) {
		resolves++
		resolveDeadline, _ = ctx.Deadline()
		b, err := windowBinding(p)
		return approval.Resolved{Binding: b}, err
	}})
	for _, tc := range []struct {
		name, id, csrf string
		cookie         *http.Cookie
		writeErr       error
		status, sets   int
	}{
		{"unsigned", p.ID, csrfToken(cookie.Value), nil, nil, 403, 0},
		{"bad CSRF", p.ID, "wrong", cookie, nil, 403, 0},
		{"bad selection", "invalid", csrfToken(cookie.Value), cookie, nil, 400, 0},
		{"writer failure", p.ID, csrfToken(cookie.Value), cookie, errors.New("fixture"), 503, 1},
		{"valid selection", p.ID, csrfToken(cookie.Value), cookie, nil, 200, 1},
		{"no passkey", p.ID, csrfToken(cookie.Value), cookie, nil, 409, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.name == "no passkey" {
				must(t, os.Remove(filepath.Join(s.state, "passkeys.json")))
			}
			form := url.Values{"csrf": {tc.csrf}, "id": {tc.id}}
			r := s.request("POST", "/freeze", strings.NewReader(form.Encode()))
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			r.Header.Set("Origin", s.origin.URL())
			if tc.cookie != nil {
				r.AddCookie(tc.cookie)
			}
			w := &freezeDeadlineRecorder{ResponseRecorder: httptest.NewRecorder(), err: tc.writeErr}
			resolves = 0
			s.ServeHTTP(w, r)
			if w.Code != tc.status || len(w.deadlines) != tc.sets {
				t.Fatalf("status/extensions %d/%d, want %d/%d", w.Code, len(w.deadlines), tc.status, tc.sets)
			}
			if tc.status == http.StatusOK {
				if resolves != 1 || w.deadlines[0].Sub(resolveDeadline) != 5*time.Second {
					t.Fatal("write deadline did not leave five seconds to render")
				}
			} else if resolves != 0 {
				t.Fatal("invalid request reached resolve")
			}
		})
	}
}

func TestFailedSecondFreezeActionLeavesNoHold(t *testing.T) {
	s, cookie, _, prf := registeredPreview(t)
	defer clear(prf)
	j := s.journal.(*approval.Journal)
	first, second := windowMerge(t, j), windowMerge(t, j)
	s.SetResolver(windowBinding)
	freezeNonce(t, s, cookie, first.ID)
	if len(s.held) != 1 {
		t.Fatal("missing initial hold")
	}
	s.SetResolver(func(p approval.Proposal) (approval.Binding, error) {
		if p.ID == second.ID {
			return approval.Binding{}, approval.Refusal{Code: "unavailable", Detail: "GitHub reviews: the read deadline expired"}
		}
		return windowBinding(p)
	})
	windowForm(t, s, cookie, "/freeze", url.Values{"id": {first.ID, second.ID}}, 409)
	if len(s.held) != 0 {
		t.Fatal("failed selection retained a hold")
	}
}

func TestMergeFreezeRendersChecksEvidence(t *testing.T) {
	const fallback = "Check runs are not readable with this token. Used instead: GitHub merge state clean for head aaaaaaa · Actions: 29 workflow runs passed · Commit statuses: 1 passed. Not verified by Beacon: individual Actions jobs and check runs from other apps; required checks deploy-preview (GitHub's verdict only)."
	for _, tc := range []struct {
		name, checks string
		fallback     bool
	}{
		{"fallback", fallback, true},
		{"check runs", "1 passed", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, cookie, key, prf := registeredPreview(t)
			j := s.journal.(*approval.Journal)
			p, err := j.Add(approval.Request{Type: approval.Merge, Reason: "Fixture.", Agent: "fixture", Params: approval.Object{
				"repo": "acme/fixture", "number": int64(23), "base": "main", "head": strings.Repeat("a", 40), "method": "squash",
			}}, approval.PeerLabel{}, start)
			must(t, err)
			var mode approval.MergeEvidence
			if tc.fallback {
				mode = approval.MergeEvidenceWorkflowRuns
			}
			s.SetActions(Actions{Resolve: func(context.Context, approval.Proposal) (approval.Resolved, error) {
				return approval.Resolved{Binding: approval.Binding{Origin: "https://api.github.com", Account: "github:user:123",
					Destination: approval.Object{"repository_id": int64(456), "pr": int64(23), "base": "main"}},
					MergeEvidence: mode, Facts: approval.Object{"Checks": tc.checks}}, nil
			}})
			form := url.Values{"csrf": {csrfToken(cookie.Value)}, "id": {p.ID}}
			r := s.request("POST", "/freeze", strings.NewReader(form.Encode()))
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			r.Header.Set("Origin", s.origin.URL())
			r.AddCookie(cookie)
			w := request(s, r)
			expectStatus(t, w, http.StatusOK)
			page := html.UnescapeString(w.Body.String())
			if !strings.Contains(page, "<dt>Checks</dt><dd><pre><bdi>"+tc.checks+"</bdi></pre></dd>") {
				t.Fatal("review page did not show the expected Checks row")
			}
			opts := ceremonyOptions(t, w.Body.String())
			postApproval(t, s, cookie, key, prf, opts.Nonce, opts.Challenge, http.StatusOK)
			view, _, err := j.Get(p.ID, start)
			must(t, err)
			if view.Frozen == nil || view.Frozen.MergeEvidence != mode || len(view.Frozen.Destination) != 3 {
				t.Fatal("the approved journal entry did not preserve the review's evidence mode separately")
			}
		})
	}
}

func freezeNonce(t *testing.T, s *Site, cookie *http.Cookie, id string) ceremonyOpts {
	t.Helper()
	form := url.Values{"csrf": {csrfToken(cookie.Value)}, "id": {id}}
	r := s.request("POST", "/freeze", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Origin", s.origin.URL())
	r.AddCookie(cookie)
	w := request(s, r)
	expectStatus(t, w, http.StatusOK)
	return ceremonyOptions(t, w.Body.String())
}

func postApproval(t *testing.T, s *Site, cookie *http.Cookie, key *webauthntest.Key, prf []byte, nonce, challengeB64 string, status int) {
	t.Helper()
	postAssertion(t, s, cookie, key, prf, "/approve", nonce, challengeB64, status)
}

func postAssertion(t *testing.T, s *Site, cookie *http.Cookie, key *webauthntest.Key, prf []byte, route, nonce, challengeB64 string, status int) {
	t.Helper()
	challenge, err := base64.RawURLEncoding.DecodeString(challengeB64)
	must(t, err)
	asserted, err := key.Assert(rpID(s.origin.Host()), s.origin.URL(), challenge, false)
	must(t, err)
	post := url.Values{
		"csrf":               {csrfToken(cookie.Value)},
		"nonce":              {nonce},
		"credential_id":      {base64.RawURLEncoding.EncodeToString(asserted.CredentialID)},
		"client_data_json":   {base64.RawURLEncoding.EncodeToString(asserted.ClientDataJSON)},
		"authenticator_data": {base64.RawURLEncoding.EncodeToString(asserted.AuthenticatorData)},
		"signature":          {base64.RawURLEncoding.EncodeToString(asserted.Signature)},
		"prf_output":         {base64.RawURLEncoding.EncodeToString(prf)},
	}
	r := s.request("POST", route, strings.NewReader(post.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Origin", s.origin.URL())
	r.AddCookie(cookie)
	w := request(s, r)
	expectStatus(t, w, status)
}
