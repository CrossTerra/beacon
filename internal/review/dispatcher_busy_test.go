package review

import (
	"context"
	"encoding/base64"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/keychain"
	"github.com/CrossTerra/beacon/internal/passkey"
	"github.com/CrossTerra/beacon/internal/testfixture/webauthntest"
)

func approvalAssertion(t *testing.T, s *Site, key *webauthntest.Key, prf []byte, opts ceremonyOpts) url.Values {
	t.Helper()
	v := signInValues(t, key, rpID(s.origin.Host()), s.origin.URL(), opts.Nonce, opts.Challenge, false)
	v.Set("prf_output", base64.RawURLEncoding.EncodeToString(prf))
	return v
}

func postValues(s *Site, cookie *http.Cookie, route string, values url.Values) *httptest.ResponseRecorder {
	form := url.Values{"csrf": {csrfToken(cookie.Value)}}
	for k, v := range values {
		form[k] = append([]string(nil), v...)
	}
	r := s.request("POST", route, strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Origin", s.origin.URL())
	r.AddCookie(cookie)
	return request(s, r)
}

type assertionUse struct {
	signCount uint32
	session   session
	file      []byte
	held      bool
}

func observeAssertionUse(t *testing.T, s *Site, cookie *http.Cookie, nonce string) assertionUse {
	t.Helper()
	creds, err := passkey.List(s.state)
	must(t, err)
	file, err := os.ReadFile(filepath.Join(s.state, sessionsFile))
	must(t, err)
	s.sessions.mu.Lock()
	defer s.sessions.mu.Unlock()
	_, held := s.held[nonce]
	return assertionUse{creds[0].SignCount, s.sessions.active[sessionHash(cookie.Value)], file, held}
}

func TestBusyDispatcherLeavesAssertionUnused(t *testing.T) {
	at := start
	s, _, key, prf := registeredPreviewAt(t, makeOrigin(t, approval.LocalOrigin, ""), func() time.Time { return at })
	cookie := softSignIn(t, s, key)
	j := windowPreview(t, s)
	busy := false
	s.actions.DispatcherBusy = func() bool { return busy }
	var approvals, unseals, saves int
	s.actions.Approve = func(items []approval.Frozen, cred, batch, _ []byte, _ []ApprovalPin) error {
		approvals++
		return j.ApproveAll(items, cred, batch, s.now())
	}
	s.actions.BeforeUnseal = func(approval.Frozen) error {
		unseals++ // the service charges the Gmail quota here
		return nil
	}
	s.actions.Targets = []CredentialTarget{{Service: "github", Origin: "https://api.github.com", Account: "github:user:123"}}
	s.actions.Save = func(context.Context, string, keychain.Secret, keychain.Secret, []byte) error {
		saves++
		return nil
	}
	pending := func(t *testing.T, ids ...string) {
		t.Helper()
		for _, id := range ids {
			v, _, err := j.Get(id, s.now())
			must(t, err)
			if v.Status != "pending" {
				t.Fatalf("%s is %s after a busy submission", id, v.Status)
			}
		}
	}
	windowSequence := func() int64 {
		w, err := j.Window(s.now())
		must(t, err)
		if w == nil {
			return 0
		}
		return w.Sequence
	}
	// Each case prepares a review, submits while the dispatcher is held, checks
	// nothing was used, then submits the same assertion once it is free.
	try := func(t *testing.T, prepare string, form url.Values, submit, again string, extra url.Values, unchanged func(*testing.T), done func(*testing.T)) {
		t.Helper()
		busy = true
		page := windowForm(t, s, cookie, prepare, form, http.StatusOK)
		// Rendered while held: the button is disabled and the note links to a new review.
		assertContains(t, page, `Beacon is busy; try again in a moment. <a href="`+again+`">Start the review again</a>`,
			`id="ceremony-go" disabled>`, `name="again" value="`+again+`"`)
		opts := ceremonyOptions(t, page)
		values := approvalAssertion(t, s, key, prf, opts)
		for k, v := range extra {
			values[k] = v
		}
		values.Set("again", again) // the review form's hidden field
		before := observeAssertionUse(t, s, cookie, opts.Nonce)
		if !before.held {
			t.Fatal("review did not publish a hold")
		}
		// Cross a minute boundary: a busy refusal must not record session use either.
		at = at.Add(61 * time.Second)
		w := postValues(s, cookie, submit, values)
		expectStatus(t, w, http.StatusConflict)
		assertContains(t, w.Body.String(), "busy", "Your passkey was not used and nothing was recorded",
			`<a href="`+again+`">Start the review again</a>`)
		if after := observeAssertionUse(t, s, cookie, opts.Nonce); !reflect.DeepEqual(before, after) {
			t.Fatal("a busy dispatcher used the assertion, the session or the hold")
		}
		if approvals != 0 || unseals != 0 || saves != 0 {
			t.Fatal("a busy submission reached approval, quota or save")
		}
		unchanged(t)
		busy = false
		expectStatus(t, postValues(s, cookie, submit, values), http.StatusOK)
		after := observeAssertionUse(t, s, cookie, opts.Nonce)
		if after.held || after.signCount != key.SignCount || after.signCount <= before.signCount {
			t.Fatal("the same assertion was not used once the dispatcher was free")
		}
		done(t)
		approvals, unseals, saves = 0, 0, 0
	}
	t.Run("approval", func(t *testing.T) {
		p := windowMerge(t, j)
		try(t, "/freeze", url.Values{"id": {p.ID}}, "/approve", "/p/"+p.ID, nil, func(t *testing.T) { pending(t, p.ID) }, func(t *testing.T) {
			if approvals != 1 || unseals != 1 {
				t.Fatal("approval did not proceed once free")
			}
		})
	})
	t.Run("batch", func(t *testing.T) {
		p, q := windowMerge(t, j), windowMerge(t, j)
		try(t, "/freeze", url.Values{"id": {p.ID, q.ID}}, "/approve", "/#needs-you", nil, func(t *testing.T) { pending(t, p.ID, q.ID) }, func(t *testing.T) {
			if approvals != 1 {
				t.Fatal("batch did not proceed once free")
			}
		})
	})
	t.Run("window", func(t *testing.T) {
		try(t, "/window/prepare", nil, "/window/approve", "/", nil, func(t *testing.T) {
			if windowSequence() != 0 {
				t.Fatal("a busy submission opened a window")
			}
		}, func(t *testing.T) {
			if windowSequence() == 0 {
				t.Fatal("window did not open once free")
			}
		})
	})
	t.Run("renewal", func(t *testing.T) {
		opened := windowSequence()
		if opened == 0 {
			t.Fatal("renewal needs an open window")
		}
		try(t, "/window/prepare", nil, "/window/approve", "/", nil, func(t *testing.T) {
			if windowSequence() != opened {
				t.Fatal("a busy submission renewed the window")
			}
		}, func(t *testing.T) {
			if windowSequence() == opened {
				t.Fatal("window was not renewed once free")
			}
		})
	})
	t.Run("credentials", func(t *testing.T) {
		tokens := url.Values{"read_token": {"fixture-read"}, "write_token": {"fixture-write"}}
		try(t, "/settings/begin", url.Values{"service": {"github"}}, "/settings/save", "/settings", tokens, func(*testing.T) {}, func(t *testing.T) {
			if saves != 1 {
				t.Fatal("save did not proceed once free")
			}
		})
	})
}

func TestFreeDispatcherReviewHasNoBusyNote(t *testing.T) {
	s, cookie, _, _ := registeredPreview(t)
	s.actions.DispatcherBusy = func() bool { return false }
	w := postValues(s, cookie, "/freeze", url.Values{"id": {addPost(t, s).ID}})
	expectStatus(t, w, http.StatusOK)
	assertContains(t, w.Body.String(), `id="ceremony-go">`)
	assertOutputOmits(t, w.Body.String(), "Beacon is busy", "Start the review again", `id="ceremony-go" disabled`)
}

func TestBusyRefusalLinksOnlyToKnownReviewPages(t *testing.T) {
	s, cookie, _, _ := registeredPreview(t)
	s.actions.DispatcherBusy = func() bool { return true }
	p := addPost(t, s)
	for _, tc := range []struct{ route, again, want string }{
		{"/approve", "/#row-" + p.ID, "/#row-" + p.ID},
		{"/approve", "https://example.test/", "/#needs-you"},
		{"/approve", "/p/../settings", "/#needs-you"},
		{"/window/approve", "", "/"},
		{"/settings/save", "/settings", "/settings"},
	} {
		s.mac = true
		s.actions.ApproveWindow = func([]approval.Frozen, []byte, []byte, []byte, []io.Closer, approval.WindowGrant) error { return nil }
		w := postValues(s, cookie, tc.route, url.Values{"again": {tc.again}})
		expectStatus(t, w, http.StatusConflict)
		assertContains(t, w.Body.String(), `<a href="`+tc.want+`">Start the review again</a>`)
	}
}

func TestBusyDispatcherStillNeedsASession(t *testing.T) {
	s, cookie, _, _ := registeredPreview(t)
	s.actions.DispatcherBusy = func() bool { return true }
	unknown := &http.Cookie{Name: cookie.Name, Value: token()}
	for _, route := range []string{"/approve", "/settings/save"} {
		w := postValues(s, unknown, route, nil)
		expectStatus(t, w, http.StatusForbidden)
		assertOutputOmits(t, w.Body.String(), "busy")
	}
}

func TestBusyNeedsYouReviewLinksToItsRow(t *testing.T) {
	s, cookie, _, _ := registeredPreview(t)
	s.actions.DispatcherBusy = func() bool { return true }
	p := addPost(t, s)
	w := rowPost(s, cookie, "/freeze", url.Values{"id": {p.ID}, "from": {"needs-you"}}, true)
	expectStatus(t, w, http.StatusOK)
	// The row script resets the row on this marker rather than following the link.
	assertContains(t, w.Body.String(), `data-dispatcher-busy>`, `id="ceremony-go" disabled>`)
}

// The dispatcher can be taken between the peek and the route's own try-lock. That
// refusal comes after the assertion was used, and links to a new review the same way.
func TestBusyAfterUseLinksToANewReview(t *testing.T) {
	s, cookie, key, prf := registeredPreview(t)
	s.actions.DispatcherBusy = func() bool { return false }
	s.actions.Approve = func([]approval.Frozen, []byte, []byte, []byte, []ApprovalPin) error {
		return approval.Refusal{Code: "busy"}
	}
	s.actions.Targets = []CredentialTarget{{Service: "github", Origin: "https://api.github.com", Account: "github:user:123"}}
	s.actions.Save = func(context.Context, string, keychain.Secret, keychain.Secret, []byte) error {
		return approval.Refusal{Code: "busy"}
	}
	p := addPost(t, s)
	for _, tc := range []struct {
		prepare, submit, again string
		form, extra            url.Values
	}{
		{"/freeze", "/approve", "/p/" + p.ID, url.Values{"id": {p.ID}}, nil},
		{"/settings/begin", "/settings/save", "/settings", url.Values{"service": {"github"}},
			url.Values{"read_token": {"fixture-read"}, "write_token": {"fixture-write"}}},
	} {
		opts := ceremonyOptions(t, windowForm(t, s, cookie, tc.prepare, tc.form, http.StatusOK))
		values := approvalAssertion(t, s, key, prf, opts)
		for k, v := range tc.extra {
			values[k] = v
		}
		w := postValues(s, cookie, tc.submit, values)
		expectStatus(t, w, http.StatusConflict)
		assertContains(t, w.Body.String(), "busy", `<a href="`+tc.again+`">Start the review again</a>`)
	}
}
