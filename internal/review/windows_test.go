package review

import (
	"context"
	"errors"
	"html/template"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
)

func windowPreview(t *testing.T, s *Site) *approval.Journal {
	t.Helper()
	j := s.journal.(*approval.Journal)
	hash, active, err := approval.PasskeyVault(s.state)
	must(t, err)
	if !active || len(hash) != 32 {
		t.Fatal("fixture enrollment missing")
	}
	s.mac = true
	s.SetResolver(windowBinding)
	s.actions.ApproveWindow = func(f []approval.Frozen, cred, challenge, key []byte, pins []io.Closer, g approval.WindowGrant) error {
		if len(key) != 32 || len(pins) != len(f) {
			t.Fatal("invalid held approval")
		}
		return j.ApproveWindow(f, cred, challenge, s.now(), g, nil, approval.WindowGuard{VaultHash: [32]byte(hash), Changed: func() approval.WindowEnd { return "" }})
	}
	return j
}

func windowBinding(p approval.Proposal) (approval.Binding, error) {
	switch p.Type {
	case approval.Post:
		return approval.Binding{Origin: "https://slack.com", Account: "slack:user:U1", Destination: approval.Object{"workspace": p.Params["workspace"], "channel": p.Params["channel"], "thread_ts": p.Params["thread_ts"]}}, nil
	case approval.Run:
		return approval.Binding{Account: "local:fixture", Destination: approval.Object{"checkout_id": p.Params["checkout"], "branch": "main"}}, nil
	default:
		return approval.Binding{Origin: "https://api.github.com", Account: "github:user:123", Destination: approval.Object{"repository_id": int64(456), "pr": int64(23), "base": "main"}}, nil
	}
}

func windowMerge(t *testing.T, j *approval.Journal) approval.Proposal {
	t.Helper()
	p, err := j.Add(approval.Request{Type: approval.Merge, Agent: "fixture", Reason: "Fixture.", Params: approval.Object{"repo": "acme/fixture", "number": int64(23), "base": "main", "head": strings.Repeat("a", 40), "method": "squash"}}, approval.PeerLabel{}, start)
	must(t, err)
	return p
}

func windowForm(t *testing.T, s *Site, cookie *http.Cookie, path string, values url.Values, status int) string {
	t.Helper()
	if values == nil {
		values = make(url.Values)
	}
	values.Set("csrf", s.sessions.active[cookie.Value].csrf)
	r := s.request("POST", path, strings.NewReader(values.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Origin", s.origin.URL())
	r.AddCookie(cookie)
	w := request(s, r)
	expectStatus(t, w, status)
	return w.Body.String()
}

func TestApproveAllAssertionIsDistinctAndCanBeEmpty(t *testing.T) {
	s, cookie, key, prf := registeredPreview(t)
	j := windowPreview(t, s)

	p := windowMerge(t, j)
	plain := freezeNonce(t, s, cookie, p.ID)
	postAssertion(t, s, cookie, key, prf, "/window/approve", plain.Nonce, plain.Challenge, 409)
	batch := ceremonyOptions(t, windowForm(t, s, cookie, "/freeze", url.Values{"id": {p.ID, windowMerge(t, j).ID}}, 200))
	postAssertion(t, s, cookie, key, prf, "/window/approve", batch.Nonce, batch.Challenge, 409)
	page := windowForm(t, s, cookie, "/window/prepare", nil, 200)
	all := ceremonyOptions(t, page)
	postAssertion(t, s, cookie, key, prf, "/approve", all.Nonce, all.Challenge, 409)
	postAssertion(t, s, cookie, key, prf, "/window/approve", all.Nonce, batch.Challenge, 401)
	pending, err := j.Pending(start)
	must(t, err)
	for _, p := range pending {
		must(t, j.Decline(p.ID, "", start))
	}
	page = windowForm(t, s, cookie, "/window/prepare", nil, 200)
	if !strings.Contains(page, "Approve eligible requests from this Mac") || strings.Contains(page, "Approve these") {
		t.Fatal(page)
	}
	all = ceremonyOptions(t, page)
	s.mac = false
	postAssertion(t, s, cookie, key, prf, "/window/approve", all.Nonce, all.Challenge, 404)
	s.mac = true

	postAssertion(t, s, cookie, key, prf, "/window/approve", all.Nonce, all.Challenge, 200)
	win, err := j.Window(start)
	must(t, err)
	if win == nil {
		t.Fatal("empty opening did not commit")
	}
	r := s.request("GET", "/", nil)
	r.AddCookie(cookie)
	if page := request(s, r).Body.String(); !strings.Contains(page, "Renew") || !strings.Contains(page, "End now") {
		t.Fatal(page)
	}
	windowForm(t, s, cookie, "/window/end", url.Values{"sequence": {strconv.FormatInt(win.Sequence, 10)}}, 303)
	win, err = j.Window(start)
	must(t, err)
	if win != nil {
		t.Fatal("End now left the window open")
	}
}

func TestApproveAllPrepareExcludesAndBoundsWork(t *testing.T) {
	s, cookie, key, prf := registeredPreview(t)
	j := windowPreview(t, s)

	run := func(name string) approval.Proposal {
		p, err := j.Add(approval.Request{Type: approval.Run, Agent: "fixture", Reason: "Fixture.", Params: approval.Object{"checkout": name, "prompt": "fixture", "model": "a/b"}}, approval.PeerLabel{}, start)
		must(t, err)
		return p
	}
	good, duplicate, busy := run("one"), run("one"), run("busy")
	bad := windowMerge(t, j)
	declined := windowMerge(t, j)
	for range approval.ApproveAllLimit - 5 {
		windowMerge(t, j)
	}
	over := windowMerge(t, j)
	var once sync.Once
	var arrival approval.Proposal
	var pins []*fixturePin
	var mu sync.Mutex
	s.actions.Resolve = func(ctx context.Context, p approval.Proposal) (approval.Resolved, error) {
		if _, ok := ctx.Deadline(); !ok {
			t.Error("no per-item deadline")
		}
		once.Do(func() { arrival = windowMerge(t, j) })
		if p.ID == bad.ID {
			return approval.Resolved{}, errors.New("fixture")
		}
		if p.ID == busy.ID {
			return approval.Resolved{}, approval.Refusal{Code: "checkout_busy"}
		}
		if p.ID == declined.ID {
			if err := j.Decline(p.ID, "declined during preparation", start); err != nil {
				t.Error(err)
				return approval.Resolved{}, err
			}
		}
		b, err := windowBinding(p)
		r := approval.Resolved{Binding: b}
		if p.Type == approval.Run {
			pin := &fixturePin{}
			r.Pin = pin
			mu.Lock()
			pins = append(pins, pin)
			mu.Unlock()
		}
		return r, err
	}
	page := windowForm(t, s, cookie, "/window/prepare", nil, 200)
	for _, text := range []string{"Not included", "Another included run uses this checkout", "Checkout busy", "Did not resolve", "Over the approval cap", "Arrived during preparation", declined.ID + "</code></a> — No longer pending", "Approve these 6,", "Cancel"} {
		if !strings.Contains(page, text) {
			t.Fatalf("missing %q: %s", text, page)
		}
	}
	opts := ceremonyOptions(t, page)
	if n := len(s.held[opts.Nonce].items); n != approval.ApproveAllLimit-4 {
		t.Fatalf("held %d items", n)
	}
	postAssertion(t, s, cookie, key, prf, "/window/approve", opts.Nonce, opts.Challenge, 200)
	v, _, err := j.Get(declined.ID, start)
	must(t, err)
	if v.Status != "declined" || v.Version != declined.Version+1 || v.Frozen != nil {
		t.Fatal("approve-all changed the declined request")
	}
	for _, p := range []approval.Proposal{duplicate, busy, bad, over, arrival, windowMerge(t, j), addPost(t, s), run("later")} {
		v, _, err := j.Get(p.ID, start)
		must(t, err)
		if v.Status != "pending" {
			t.Fatalf("%s: %s", p.ID, v.Status)
		}
		if _, err := j.StartAsserted(p.ID, start); err == nil {
			t.Fatal("started without assertion")
		}
	}
	v, _, err = j.Get(good.ID, start)
	must(t, err)
	if v.Status != "approved" || v.Frozen.OriginalModel != "" {
		t.Fatal("run was not individually approved unchanged")
	}
	for _, p := range pins {
		if p.closed != 1 {
			t.Fatalf("closed pin %d times", p.closed)
		}
	}
}

func TestApproveAllSwitchOffAndNonMac(t *testing.T) {
	s, cookie, _, _ := registeredPreview(t)
	windowPreview(t, s)
	for _, mac := range []bool{false} {
		s.mac = mac
		r := s.request("GET", "/", nil)
		r.AddCookie(cookie)
		if page := request(s, r).Body.String(); strings.Contains(page, "approve-all") {
			t.Fatal(page)
		}
		for _, path := range []string{"/window/prepare", "/window/approve", "/window/cancel", "/window/end"} {
			windowForm(t, s, cookie, path, nil, 404)
		}
	}
}

func TestApproveAllWaitsForConcurrentFreeze(t *testing.T) {
	for _, release := range []bool{true, false} {
		name := "deadline"
		if release {
			name = "slot released"
		}
		t.Run(name, func(t *testing.T) {
			s, cookie, key, prf := registeredPreview(t)
			j := windowPreview(t, s)

			s.prepareTimeout = time.Second
			if !release {
				s.prepareTimeout = 75 * time.Millisecond
			}
			p, err := j.Add(approval.Request{Type: approval.Run, Agent: "fixture", Reason: "Fixture.", Params: approval.Object{
				"checkout": "one", "prompt": "fixture", "model": "a/b",
			}}, approval.PeerLabel{}, start)
			must(t, err)
			other := signIn(t, s)
			freezeReady, unblock, finished := make(chan struct{}), make(chan struct{}), make(chan struct{})
			busySeen := make(chan *fixturePin, 1)
			var unlock sync.Once
			var windowPin *fixturePin
			freeze := s.request("POST", "/freeze", strings.NewReader(url.Values{
				"csrf": {s.sessions.active[other.Value].csrf}, "id": {p.ID},
			}.Encode()))
			freeze.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			freeze.Header.Set("Origin", s.origin.URL())
			freeze.AddCookie(other)
			freezeCtx := freeze.Context()
			// The regular freeze owns the last available slot of a shared preflight budget.
			type freezeMarker struct{}
			freeze = freeze.WithContext(context.WithValue(freezeCtx, freezeMarker{}, true))
			s.actions.Resolve = func(ctx context.Context, p approval.Proposal) (approval.Resolved, error) {
				if ctx.Value(freezeMarker{}) != nil {
					close(freezeReady)
					<-unblock
				} else {
					select {
					case <-unblock:
					default:
						pin := &fixturePin{}
						select {
						case busySeen <- pin:
						default:
						}
						return approval.Resolved{Pin: pin}, approval.ErrReadSlotBusy
					}
				}
				b, err := windowBinding(p)
				pin := &fixturePin{}
				if ctx.Value(freezeMarker{}) == nil {
					windowPin = pin
				}
				return approval.Resolved{Binding: b, Pin: pin}, err
			}
			response := httptest.NewRecorder()
			go func() { defer close(finished); s.ServeHTTP(response, freeze) }()
			defer func() { unlock.Do(func() { close(unblock) }); <-finished; s.CloseChallenges() }()
			select {
			case <-freezeReady:
			case <-time.After(time.Second):
				t.Fatal("ordinary freeze did not take a slot")
			}
			// Build the prepare request before running concurrently with the other session.
			prepare := s.request("POST", "/window/prepare", strings.NewReader(url.Values{
				"csrf": {s.sessions.active[cookie.Value].csrf},
			}.Encode()))
			prepare.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			prepare.Header.Set("Origin", s.origin.URL())
			prepare.AddCookie(cookie)
			prepared := httptest.NewRecorder()
			ready := make(chan struct{})
			go func() { defer close(ready); s.ServeHTTP(prepared, prepare) }()
			defer func() { <-ready }()
			var retryPin *fixturePin
			select {
			case retryPin = <-busySeen:
			case <-ready:
				t.Fatal("prepare did not encounter the occupied slot")
			case <-time.After(time.Second):
				t.Fatal("prepare did not reach resolver")
			}
			if release {
				unlock.Do(func() { close(unblock) })
			}
			<-ready
			unlock.Do(func() { close(unblock) })
			<-finished
			expectStatus(t, response, 200)
			expectStatus(t, prepared, 200)
			page := prepared.Body.String()
			opts := ceremonyOptions(t, page)
			hold := s.held[opts.Nonce]
			if retryPin.closed != 1 {
				t.Fatal("busy attempt leaked a pin")
			}
			if release {
				if len(hold.items) != 1 || hold.items[0].ID != p.ID || strings.Contains(page, prepareBusyReason) || windowPin == nil || windowPin.closed != 0 {
					t.Fatal("request was not included with its pin after the slot opened")
				}
			} else if len(hold.items) != 0 || !strings.Contains(page, p.ID+"</code></a> — "+prepareBusyReason) {
				t.Fatal("busy request was not excluded with its own reason")
			}
			windowForm(t, s, cookie, "/window/cancel", nil, 303)
			if windowPin != nil && windowPin.closed != 1 {
				t.Fatal("Cancel leaked the included pin")
			}
			postAssertion(t, s, cookie, key, prf, "/window/approve", opts.Nonce, opts.Challenge, 409)
			v, _, err := j.Get(p.ID, start)
			must(t, err)
			if v.Status != "pending" || v.Version != p.Version || v.Frozen != nil {
				t.Fatal("preparation changed the proposal")
			}
		})
	}
}

func TestApproveAllPreparingStatusCapsCount(t *testing.T) {
	s, cookie, _, _ := registeredPreview(t)
	j := windowPreview(t, s)

	for range 12 {
		windowMerge(t, j)
	}
	r := s.request("GET", "/", nil)
	r.AddCookie(cookie)
	w := request(s, r)
	expectStatus(t, w, 200)
	if page := w.Body.String(); !strings.Contains(page, "Preparing 10 requests… 2 over the limit will stay pending.") || strings.Contains(page, "Preparing 12") {
		t.Fatal("wrong preparation status")
	}
}

// Retain #77's unmodified home entry point (b59c1fc), using its unchanged feed partials.
// Clone before any test executes the templates, after which html/template cannot clone them.
var mainHomePages = template.Must(template.Must(pages.Clone()).Parse(`{{define "home"}}
{{template "head" "Incoming"}}
<h1>Beacon</h1>
{{if .Settings}}<nav><a href="/settings">Settings</a> · <a href="/passkeys/new">Register passkey</a></nav>{{end}}
{{template "needs-you" .}}
<section id="incoming" aria-labelledby="incoming-heading">
  <h2 id="incoming-heading">Incoming</h2>
  <p>Requests and their outcomes, newest change first. Run states are from this Beacon’s journal, not live process checks.</p>
  {{if .Feed}}
  <ol class="incoming-items">
    {{range .Feed}}{{template "incoming-item" .}}{{end}}
  </ol>
  {{else}}
  <p>{{if .OlderPage}}No older items on this page.{{else}}No incoming requests recorded.{{end}}</p>
  {{end}}
  {{if or .OlderPage .NextBefore}}
  <nav aria-label="Incoming pages">
    {{if .OlderPage}}<a href="/#incoming">Most recent items</a>{{end}}
    {{if and .OlderPage .NextBefore}} · {{end}}
    {{if .NextBefore}}<a href="/?before={{.NextBefore}}#incoming">Older items</a>{{end}}
  </nav>
  {{end}}
</section>
{{template "end"}}
{{end}}`))

func TestIncomingHomeWithWindowsOffMatchesMain(t *testing.T) {
	s, cookie, key, prf := registeredPreview(t)
	j := windowPreview(t, s)

	p := windowMerge(t, j)
	opts := ceremonyOptions(t, windowForm(t, s, cookie, "/window/prepare", nil, 200))
	postAssertion(t, s, cookie, key, prf, "/window/approve", opts.Nonce, opts.Challenge, 200)
	pending := windowMerge(t, j)
	enabled := getPage(t, s, cookie, "/")
	strip, _ := homeSections(t, enabled)
	bar, needs := strings.Index(strip, "Window open until"), strings.Index(strip, `id="needs-you"`)
	if bar < 0 || bar >= needs || !strings.Contains(strip[:needs], "End now") || !strings.Contains(strip[:needs], "Renew") {
		t.Fatal("window controls are not above Needs you")
	}
	s.mac = false
	got := getPage(t, s, cookie, "/")
	// This test is not parallel. Replay the same request, session and journal with main's home template.
	merged := pages
	pages = mainHomePages
	defer func() { pages = merged }()
	want := getPage(t, s, cookie, "/")
	if got != want {
		t.Fatal("switched-off homepage differs from main")
	}
	strip, feed := homeSections(t, got)
	assertFeedOrder(t, strip, pending.ID)
	assertFeedOrder(t, feed, pending.ID, p.ID)
}

func TestWindowRetryAndRestoredManualControls(t *testing.T) {
	s, cookie, key, prf := registeredPreview(t)
	j := windowPreview(t, s)
	opts := ceremonyOptions(t, windowForm(t, s, cookie, "/window/prepare", nil, 200))
	postAssertion(t, s, cookie, key, prf, "/window/approve", opts.Nonce, opts.Challenge, 200)
	w, err := j.Window(start)
	must(t, err)
	p, err := j.Add(approval.Request{Type: approval.Run, Agent: "fixture", Reason: "fixture", Params: approval.Object{"checkout": "one", "prompt": "fixture", "model": "a/b"}},
		approval.PeerLabel{Window: &approval.WindowPeer{Sequence: w.Sequence, PID: 20, PIDVersion: 2, UniqueID: 3, AuditSession: 100001, ServiceSession: 100001, Coalitions: [2]uint64{5, 6}, ServiceCoalitions: [2]uint64{1, 2}, HoldsConnection: true}}, start)
	must(t, err)
	j.MarkWindowNotReady(p.ID, "checks_not_green", start)
	var retried string
	s.actions.RetryWindow = func(id string) { retried = id }
	page := getPage(t, s, cookie, "/p/"+p.ID)
	if !strings.Contains(page, "Not ready: checks not passing.") || !strings.Contains(page, "Try again") || strings.Contains(page, `action="/freeze"`) {
		t.Fatal("incorrect covered controls")
	}
	windowForm(t, s, cookie, "/window/retry", url.Values{"id": {p.ID}}, 303)
	if retried != p.ID {
		t.Fatal("retry did not target the original request")
	}
	windowForm(t, s, cookie, "/window/end", url.Values{"sequence": {strconv.FormatInt(w.Sequence, 10)}}, 303)
	page = getPage(t, s, cookie, "/p/"+p.ID)
	if strings.Contains(page, "Try again") || !strings.Contains(page, `action="/freeze"`) {
		t.Fatal("manual controls not restored")
	}
	windowForm(t, s, cookie, "/window/retry", url.Values{"id": {p.ID}}, 404)
	page = getPage(t, s, cookie, "/")
	if !strings.Contains(page, "Approve-all ended") || !strings.Contains(page, "Approve-all opened") {
		t.Fatal("window history missing")
	}
}

func TestWindowRoutesWithEitherSignInMethod(t *testing.T) {
	for _, method := range []string{"beacon open", "passkey"} {
		t.Run(method, func(t *testing.T) {
			s, cookie, key, prf := registeredPreview(t)
			j := windowPreview(t, s)
			signIn, browser := signInOptions(t, request(s, s.request("GET", "/sign-in", nil)))
			assertion := signInValues(t, key, signIn["rpId"], s.origin.URL(), signIn["nonce"], signIn["challenge"], false)
			for _, route := range []string{"/window/prepare", "/window/approve", "/window/end", "/window/retry"} {
				// The sign-in browser cookie and even a valid sign_in assertion are not a session.
				r := s.request("POST", route, strings.NewReader(assertion.Encode()))
				r.Header.Set("Origin", s.origin.URL())
				r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				r.AddCookie(browser)
				expectStatus(t, request(s, r), http.StatusForbidden)
			}
			if method == "passkey" {
				w := request(s, signInPost(s, browser, assertion))
				expectStatus(t, w, http.StatusSeeOther)
				for _, c := range w.Result().Cookies() {
					if c.Name == cookieName(s.origin) {
						cookie = c
					}
				}
			}
			openOrRenew := func() *approval.OpenWindow {
				t.Helper()
				opts := ceremonyOptions(t, windowForm(t, s, cookie, "/window/prepare", nil, http.StatusOK))
				postAssertion(t, s, cookie, key, prf, "/window/approve", opts.Nonce, opts.Challenge, http.StatusOK)
				w, err := j.Window(start)
				must(t, err)
				if w == nil {
					t.Fatal("approve-all assertion did not open the window")
				}
				return w
			}
			first := openOrRenew()
			renewed := openOrRenew()
			if renewed.Sequence <= first.Sequence {
				t.Fatal("renewal did not replace the original grant")
			}
			p, err := j.Add(approval.Request{Type: approval.Run, Agent: "fixture", Reason: "fixture", Params: approval.Object{
				"checkout": "one", "prompt": "fixture", "model": "a/b",
			}}, approval.PeerLabel{Window: &approval.WindowPeer{Sequence: renewed.Sequence, PID: 20, PIDVersion: 2,
				UniqueID: 3, AuditSession: 100001, ServiceSession: 100001, Coalitions: [2]uint64{5, 6},
				ServiceCoalitions: [2]uint64{1, 2}, HoldsConnection: true}}, start)
			must(t, err)
			var retried string
			s.actions.RetryWindow = func(id string) { retried = id }
			windowForm(t, s, cookie, "/window/retry", url.Values{"id": {p.ID}}, http.StatusSeeOther)
			if retried != p.ID {
				t.Fatal("session-only retry did not reach the window dispatcher")
			}
			windowForm(t, s, cookie, "/window/end", url.Values{"sequence": {strconv.FormatInt(renewed.Sequence, 10)}}, http.StatusSeeOther)
			w, err := j.Window(start)
			must(t, err)
			if w != nil {
				t.Fatal("session-only end did not revoke the window")
			}
		})
	}
}
