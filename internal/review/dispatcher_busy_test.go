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
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/keychain"
	"github.com/CrossTerra/beacon/internal/passkey"
	"github.com/CrossTerra/beacon/internal/testfixture/webauthntest"
)

// fixtureDispatcher models the service's dispatcher: a slot a window attempt can hold.
type fixtureDispatcher struct {
	mu   sync.Mutex
	held atomic.Bool
}

type fixtureClaim struct {
	d    *fixtureDispatcher
	once sync.Once
}

func (c *fixtureClaim) Release() {
	c.once.Do(func() {
		c.d.held.Store(false)
		c.d.mu.Unlock()
	})
}

func (d *fixtureDispatcher) install(s *Site) {
	s.actions.TryDispatch = func() (Claim, bool) {
		if !d.mu.TryLock() {
			return nil, false
		}
		d.held.Store(true)
		return &fixtureClaim{d: d}, true
	}
	s.actions.DispatcherBusy = d.held.Load
}

// attempt holds the slot as a window attempt does and returns its release.
func (d *fixtureDispatcher) attempt(t *testing.T) func() {
	t.Helper()
	if !d.mu.TryLock() {
		t.Fatal("a request left the dispatcher held")
	}
	d.held.Store(true)
	return func() {
		d.held.Store(false)
		d.mu.Unlock()
	}
}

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
	var d fixtureDispatcher
	d.install(s)
	var approvals, unseals, saves int
	s.actions.Approve = func(c Claim, items []approval.Frozen, cred, batch, _ []byte, _ io.Closer) error {
		defer c.Release()
		approvals++
		return j.ApproveAll(items, cred, batch, s.now())
	}
	s.actions.BeforeUnseal = func(approval.Frozen) error {
		unseals++ // the service charges the Gmail quota here
		return nil
	}
	open := s.actions.ApproveWindow
	s.actions.ApproveWindow = func(c Claim, items []approval.Frozen, cred, challenge, key []byte, pins []io.Closer, g approval.WindowGrant) error {
		defer c.Release()
		return open(c, items, cred, challenge, key, pins, g)
	}
	s.actions.Targets = []CredentialTarget{{Service: "github", Origin: "https://api.github.com", Account: "github:user:123"}}
	s.actions.Save = func(_ context.Context, c Claim, service string, read, write keychain.Secret, _ []byte) error {
		defer c.Release()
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
	// Each case prepares a review, submits while a window attempt holds the
	// dispatcher, checks nothing was used, then submits the same assertion.
	try := func(t *testing.T, prepare string, form url.Values, submit string, extra url.Values, unchanged func(*testing.T), done func(*testing.T)) {
		t.Helper()
		page := windowForm(t, s, cookie, prepare, form, http.StatusOK)
		assertContains(t, page, "data-dispatcher")
		opts := ceremonyOptions(t, page)
		values := approvalAssertion(t, s, key, prf, opts)
		for k, v := range extra {
			values[k] = v
		}
		before := observeAssertionUse(t, s, cookie, opts.Nonce)
		if !before.held {
			t.Fatal("review did not publish a hold")
		}
		// Cross a minute boundary: a busy request must not record session use either.
		at = at.Add(61 * time.Second)
		release := d.attempt(t)
		w := postValues(s, cookie, submit, values)
		expectStatus(t, w, http.StatusServiceUnavailable)
		if w.Header().Get("Beacon-Dispatcher") != "busy" || w.Header().Get("Retry-After") == "" {
			t.Fatal("busy refusal is not marked for the page script")
		}
		assertContains(t, w.Body.String(), "Your passkey was not used and nothing was recorded")
		if after := observeAssertionUse(t, s, cookie, opts.Nonce); !reflect.DeepEqual(before, after) {
			t.Fatal("a busy dispatcher used the assertion, the session or the hold")
		}
		if approvals != 0 || unseals != 0 || saves != 0 {
			t.Fatal("a busy submission reached approval, quota or save")
		}
		unchanged(t)
		release()
		w = postValues(s, cookie, submit, values)
		expectStatus(t, w, http.StatusOK)
		if d.held.Load() {
			t.Fatal("the route kept the dispatcher")
		}
		after := observeAssertionUse(t, s, cookie, opts.Nonce)
		if after.held || after.signCount != key.SignCount || after.signCount <= before.signCount {
			t.Fatal("the same assertion was not used once the dispatcher was free")
		}
		if !after.session.Used.Equal(s.sessions.clock.at(at).Truncate(time.Minute)) {
			t.Fatal("a request that claimed the dispatcher did not record session use")
		}
		done(t)
		approvals, unseals, saves = 0, 0, 0
	}
	t.Run("approval", func(t *testing.T) {
		p := windowMerge(t, j)
		try(t, "/freeze", url.Values{"id": {p.ID}}, "/approve", nil, func(t *testing.T) { pending(t, p.ID) }, func(t *testing.T) {
			if approvals != 1 || unseals != 1 {
				t.Fatal("approval did not proceed once free")
			}
		})
	})
	t.Run("batch", func(t *testing.T) {
		p, q := windowMerge(t, j), windowMerge(t, j)
		try(t, "/freeze", url.Values{"id": {p.ID, q.ID}}, "/approve", nil, func(t *testing.T) { pending(t, p.ID, q.ID) }, func(t *testing.T) {
			if approvals != 1 {
				t.Fatal("batch did not proceed once free")
			}
		})
	})
	t.Run("window", func(t *testing.T) {
		try(t, "/window/prepare", nil, "/window/approve", nil, func(t *testing.T) {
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
		try(t, "/window/prepare", nil, "/window/approve", nil, func(t *testing.T) {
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
		try(t, "/settings/begin", url.Values{"service": {"github"}}, "/settings/save", tokens, func(*testing.T) {}, func(t *testing.T) {
			if saves != 1 {
				t.Fatal("save did not proceed once free")
			}
		})
	})
}

func TestBusyDispatcherRowKeepsReview(t *testing.T) {
	s, cookie, key, prf := registeredPreview(t)
	j := s.journal.(*approval.Journal)
	var d fixtureDispatcher
	d.install(s)
	s.actions.Approve = func(c Claim, items []approval.Frozen, cred, batch, _ []byte, _ io.Closer) error {
		defer c.Release()
		return j.ApproveAll(items, cred, batch, s.now())
	}
	p := addPost(t, s)
	release := d.attempt(t)
	w := rowPost(s, cookie, "/freeze", url.Values{"id": {p.ID}, "from": {"needs-you"}}, true)
	expectStatus(t, w, http.StatusOK)
	page := w.Body.String()
	// Rendered while busy: the note shows and the button waits, even without script.
	assertContains(t, page, `data-dispatcher data-hold-ms="120000"`, "Beacon is busy; try again in a moment.", `id="ceremony-go" disabled`)
	values := approvalAssertion(t, s, key, prf, ceremonyOptions(t, page))
	values.Set("csrf", csrfToken(cookie.Value))
	w = rowPost(s, cookie, "/approve", values, true)
	expectStatus(t, w, http.StatusServiceUnavailable)
	if w.Header().Get("Beacon-Dispatcher") != "busy" {
		t.Fatal("row refusal is not marked busy")
	}
	release()
	expectStatus(t, rowPost(s, cookie, "/approve", values, true), http.StatusOK)
	v, _, err := j.Get(p.ID, start)
	must(t, err)
	if v.Status != "approved" {
		t.Fatalf("row approval is %s", v.Status)
	}
}

func TestDispatcherStateNeedsSessionAndSaysOnlyBusy(t *testing.T) {
	at := start
	s, cookie, _, _ := registeredPreviewAt(t, makeOrigin(t, approval.LocalOrigin, ""), func() time.Time { return at })
	get := func(c *http.Cookie, path string) *httptest.ResponseRecorder {
		r := s.request("GET", path, nil)
		if c != nil {
			r.AddCookie(c)
		}
		return request(s, r)
	}
	expectStatus(t, get(cookie, "/dispatcher"), http.StatusNotFound) // no dispatcher configured
	var d fixtureDispatcher
	d.install(s)
	w := get(nil, "/dispatcher")
	expectStatus(t, w, http.StatusUnauthorized)
	assertOutputOmits(t, w.Body.String(), `"busy"`)
	expired := &http.Cookie{Name: cookie.Name, Value: token()}
	expectStatus(t, get(expired, "/dispatcher"), http.StatusUnauthorized)
	expectStatus(t, get(cookie, "/dispatcher?x=1"), http.StatusNotFound)
	check := func(want string) {
		t.Helper()
		w := get(cookie, "/dispatcher")
		expectStatus(t, w, http.StatusOK)
		if w.Body.String() != want || w.Header().Get("Content-Type") != "application/json" || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("dispatcher state = %q (%s)", w.Body.String(), w.Header().Get("Content-Type"))
		}
	}
	check(`{"busy":false}`)
	// Polls are not activity: across minute boundaries they record nothing about the session.
	file := filepath.Join(s.state, sessionsFile)
	before, err := os.ReadFile(file)
	must(t, err)
	sess := s.sessions.active[sessionHash(cookie.Value)]
	release := d.attempt(t)
	at = at.Add(61 * time.Second)
	check(`{"busy":true}`)
	release()
	at = at.Add(61 * time.Second)
	check(`{"busy":false}`)
	after, err := os.ReadFile(file)
	must(t, err)
	if !reflect.DeepEqual(sess, s.sessions.active[sessionHash(cookie.Value)]) || string(before) != string(after) {
		t.Fatal("a dispatcher poll recorded session use")
	}
}
