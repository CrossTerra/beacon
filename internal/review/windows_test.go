package review

import (
	"context"
	"encoding/base64"
	"errors"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/passkey"
)

func windowPreview(t *testing.T, s *Site, bindings ...approval.Action) *approval.Journal {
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
		bound := make(map[approval.Action]bool)
		for _, a := range bindings {
			bound[a] = true
		}
		return j.ApproveWindow(f, cred, challenge, s.now(), g, nil, approval.WindowGuard{VaultHash: [32]byte(hash), Changed: func() approval.WindowEnd { return "" }, Bindings: bound})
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
	values.Set("csrf", csrfToken(cookie.Value))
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
	assertOutputOmits(t, page, refreshScript, `http-equiv="refresh"`)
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
	if page := request(s, r).Body.String(); !strings.Contains(page, "Renew") || !strings.Contains(page, `>End</button>`) {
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
	for _, text := range []string{"Not included", "Another included run uses this checkout", "Not ready: checkout busy.", "Did not resolve", "Over the approval cap", "Arrived during preparation", declined.ID + "</code></a> — No longer pending", "Approve these 6,", "Cancel"} {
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

func TestIndividualApprovalSkipsBatchAndWindowReview(t *testing.T) {
	s, cookie, key, prf := registeredPreview(t)
	j := windowPreview(t, s)
	ordinary := windowMerge(t, j)
	r := ordinary.Request
	r.ApprovalRequired = true
	individual, err := j.Add(r, approval.PeerLabel{}, start)
	must(t, err)
	home := s.request("GET", "/", nil)
	home.AddCookie(cookie)
	page := request(s, home).Body.String()
	if strings.Contains(page, `type="checkbox" name="id" value="`+individual.ID+`"`) ||
		!strings.Contains(page, `type="checkbox" name="id" value="`+ordinary.ID+`"`) {
		t.Fatal("individual approval had a batch selector, or ordinary approval lost one")
	}
	var resolved []string
	var mu sync.Mutex
	s.actions.Resolve = func(_ context.Context, p approval.Proposal) (approval.Resolved, error) {
		mu.Lock()
		resolved = append(resolved, p.ID)
		mu.Unlock()
		b, err := windowBinding(p)
		return approval.Resolved{Binding: b}, err
	}
	windowForm(t, s, cookie, "/freeze", url.Values{"id": {ordinary.ID, individual.ID}}, 400)
	if len(resolved) != 0 {
		t.Fatal("crafted batch reached the resolver")
	}
	page = windowForm(t, s, cookie, "/window/prepare", nil, 200)
	opts := ceremonyOptions(t, page)
	items := s.held[opts.Nonce].items
	if strings.Contains(page, individual.ID) ||
		!reflect.DeepEqual(resolved, []string{ordinary.ID}) || len(items) != 1 || items[0].ID != ordinary.ID {
		t.Fatal("window preparation did not exclude the individual request")
	}
	postAssertion(t, s, cookie, key, prf, "/window/approve", opts.Nonce, opts.Challenge, 200)
	v, _, err := j.Get(individual.ID, start)
	must(t, err)
	if v.Status != "pending" {
		t.Fatal("window assertion approved the individual request")
	}
	opts = freezeNonce(t, s, cookie, individual.ID)
	postApproval(t, s, cookie, key, prf, opts.Nonce, opts.Challenge, 200)
	v, _, err = j.Get(individual.ID, start)
	must(t, err)
	if v.Status != "approved" {
		t.Fatal("individual assertion did not approve the request")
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
				"csrf": {csrfToken(other.Value)}, "id": {p.ID},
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
				"csrf": {csrfToken(cookie.Value)},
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

func TestIncomingHomeWithoutWindowSupportOmitsControls(t *testing.T) {
	s, cookie, key, prf := registeredPreview(t)
	j := windowPreview(t, s)
	p := windowMerge(t, j)
	assertNoControls := func(page string) {
		t.Helper()
		for _, marker := range []string{`<aside`, `/window/`, `data-approve-all`, `/static/approve-all.js`,
			"Window open until", "End now", "Renew", "Approve all for 3 hours", "Preparing"} {
			if strings.Contains(page, marker) {
				t.Fatalf("switched-off homepage rendered %q", marker)
			}
		}
	}
	openWindow := s.actions.ApproveWindow
	s.actions.ApproveWindow = nil // the service does this when the startup self-check fails
	assertNoControls(getPage(t, s, cookie, "/"))
	s.actions.ApproveWindow = openWindow
	opts := ceremonyOptions(t, windowForm(t, s, cookie, "/window/prepare", nil, 200))
	postAssertion(t, s, cookie, key, prf, "/window/approve", opts.Nonce, opts.Challenge, 200)
	pending := windowMerge(t, j)
	enabled := getPage(t, s, cookie, "/")
	strip, _ := homeSections(t, enabled)
	bar, needs := strings.Index(strip, "Approve all is on"), strings.Index(strip, `id="needs-you-heading"`)
	if bar < 0 || bar >= needs || !strings.Contains(strip[:needs], `>End</button>`) || !strings.Contains(strip[:needs], "Renew") {
		t.Fatal("window controls are not above Needs you")
	}
	s.mac = false
	got := getPage(t, s, cookie, "/")
	assertNoControls(got)
	strip, feed := homeSections(t, got)
	assertFeedOrder(t, strip, pending.ID)
	assertFeedOrder(t, feed, p.ID)
}

func TestWindowRetryAndRestoredManualControls(t *testing.T) {
	s, _, key, prf := registeredPreview(t)
	j := windowPreview(t, s)
	cookie := softSignIn(t, s, key)
	opts := ceremonyOptions(t, windowForm(t, s, cookie, "/window/prepare", nil, 200))
	postAssertion(t, s, cookie, key, prf, "/window/approve", opts.Nonce, opts.Challenge, 200)
	w, err := j.Window(start)
	must(t, err)
	p, err := j.Add(approval.Request{Type: approval.Run, Agent: "fixture", Reason: "fixture", Params: approval.Object{"checkout": "one", "prompt": "fixture", "model": "a/b"}},
		approval.PeerLabel{Window: &approval.WindowPeer{Sequence: w.Sequence, PID: 20, PIDVersion: 2, UniqueID: 3, AuditSession: 100001, ServiceSession: 100001, Coalitions: [2]uint64{5, 6}, ServiceCoalitions: [2]uint64{1, 2}, HoldsConnection: true}}, start)
	must(t, err)
	_, status, err := j.WindowRequest(p.ID, start)
	must(t, err)
	must(t, j.RecordWindowPreflight(p.ID, status, "checks_not_green", false, start))
	var retried string
	s.actions.RetryWindow = func(id string) { retried = id }
	page := getPage(t, s, cookie, "/p/"+p.ID)
	if !strings.Contains(page, "Not ready: checks not passing.") || !strings.Contains(page, "Try again") || strings.Contains(page, `action="/freeze"`) {
		t.Fatal("incorrect covered controls")
	}
	windowForm(t, s, cookie, "/freeze", url.Values{"id": {p.ID}}, http.StatusConflict)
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

func TestApproveAllNotReadyExplanations(t *testing.T) {
	for code, want := range map[string]string{
		"forbidden": "does not have permission", "unauthorized": "did not accept the token",
		"not_found": "could not find", "not_mergeable": "does not report a mergeable state",
		"mergeability_unknown": "has not determined mergeability", "rate_limited": "limiting requests",
		"credential_unavailable": "could not open the read credential", "already_merged": "already merged",
		"not_open": "pull request is closed", approval.BugbotResultNotReadable: "Bugbot result not readable with this token",
		"new_<script>": "could not verify the request (new_&lt;script&gt;)",
	} {
		t.Run(code, func(t *testing.T) {
			w := httptest.NewRecorder()
			must(t, pages.ExecuteTemplate(w, "pending-window-controls", struct{ WindowControls pendingWindowControls }{
				WindowControls: pendingWindowControls{Message: windowNotReadyMessage(code), Code: code},
			}))
			if page := w.Body.String(); !strings.Contains(page, want) || strings.Contains(page, "<script>") {
				t.Fatal(page)
			}
		})
	}
}

func TestRetiredMergeReview(t *testing.T) {
	for terminal, want := range map[string]string{approval.MergeMergedOtherwise: "was merged elsewhere", approval.MergeClosed: "was closed without merging"} {
		t.Run(terminal, func(t *testing.T) {
			s, j := site(t, false, nil)
			cookie := signIn(t, s)
			p, err := j.Add(approval.Request{Type: approval.Merge, Agent: "fixture", Reason: "fixture", Params: approval.Object{
				"repo": "fixture/project", "number": int64(1), "base": "main", "head": strings.Repeat("a", 40), "method": "squash",
			}}, approval.PeerLabel{}, start)
			must(t, err)
			must(t, j.RetirePendingMerges("Fixture/Project", 1, terminal, start, start))
			page := getPage(t, s, cookie, "/p/"+p.ID)
			if !strings.Contains(page, want) || !strings.Contains(page, terminal) || strings.Contains(page, `action="/freeze"`) ||
				strings.Contains(page, `action="/decline"`) {
				t.Fatal(page)
			}
			strip, feed := homeSections(t, getPage(t, s, cookie, "/"))
			if strings.Contains(strip, p.ID) || !strings.Contains(feed, p.ID) || !strings.Contains(feed, actionStateLabel(terminal)) {
				t.Fatalf("retired request was not moved to Incoming: %s", feed)
			}
		})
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
			want := http.StatusSeeOther
			if method == "beacon open" {
				want = http.StatusForbidden
			}
			windowForm(t, s, cookie, "/window/retry", url.Values{"id": {p.ID}}, want)
			if (retried == p.ID) != (method == "passkey") {
				t.Fatal("wrong session authority reached the window dispatcher")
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

func TestIncomingApproveAllMatchesSingleApprovalContent(t *testing.T) {
	renderFeed := func(useWindow bool) string {
		t.Helper()
		s, cookie, key, prf := registeredPreview(t)
		defer clear(prf)
		j := windowPreview(t, s)
		s.actions.Targets = []CredentialTarget{{Service: "github", Origin: "https://api.github.com"}}
		s.actions.Resolve = func(_ context.Context, p approval.Proposal) (approval.Resolved, error) {
			b, err := windowBinding(p)
			r := approval.Resolved{Binding: b}
			if p.Type == approval.Run {
				r.Pin = new(fixturePin)
			}
			return r, err
		}
		label := approval.MergeDisplay{Title: "Title looked up at intake", Author: "fixture-author"}
		merge, err := j.AddMerge(approval.Request{Type: approval.Merge, Agent: "fixture", Reason: "Fixture.", Params: approval.Object{
			"repo": "acme/fixture", "number": int64(23), "base": "main", "head": strings.Repeat("a", 40), "method": "squash",
		}}, approval.PeerLabel{}, start, label)
		must(t, err)
		post, err := j.AddSlack(approval.Request{Type: approval.Post, Agent: "fixture", Reason: "Fixture.", Params: approval.Object{
			"workspace": "T1", "channel": "C1", "thread_ts": nil, "text": "Slack one\nSlack two\nSlack three\nSlack four\nSlack five",
		}}, approval.PeerLabel{}, start, approval.SlackPlacement{
			Account: "slack:user:U1", Visibility: approval.SlackPublic, Conversation: "#eng", WorkspaceLabel: "Fixture",
		})
		must(t, err)
		run, err := j.Add(approval.Request{Type: approval.Run, Agent: "fixture", Reason: "Fixture.", Params: approval.Object{
			"checkout": "work", "model": "fixture/model", "prompt": "Prompt one\nPrompt two",
		}}, approval.PeerLabel{}, start)
		must(t, err)
		if useWindow {
			opts := ceremonyOptions(t, windowForm(t, s, cookie, "/window/prepare", nil, 200))
			pending, _, err := j.Get(merge.ID, start)
			must(t, err)
			if pending.MergeLabel == nil || *pending.MergeLabel != label || pending.Frozen != nil || pending.Status != "pending" {
				t.Fatal("approve-all preparation changed the label or committed an approval")
			}
			var hashes []string
			unlabeled := merge
			unlabeled.MergeLabel = nil
			for _, p := range []approval.Proposal{unlabeled, post, run} {
				b, err := windowBinding(p)
				must(t, err)
				f, err := approval.Freeze(p, b, "")
				must(t, err)
				hashes = append(hashes, f.Hash)
			}
			nonce, err := base64.RawURLEncoding.DecodeString(opts.Nonce)
			must(t, err)
			want, err := passkey.ApproveAllChallenge(s.origin.URL(), j.ID(), nonce, hashes, approval.NewWindowGrant(start))
			must(t, err)
			if opts.Challenge != base64.RawURLEncoding.EncodeToString(want) {
				t.Fatal("approve-all challenge differed from the unlabeled proposals")
			}
			postAssertion(t, s, cookie, key, prf, "/window/approve", opts.Nonce, opts.Challenge, 200)
			must(t, j.LockWindows(start))
		} else {
			for _, p := range []approval.Proposal{merge, post, run} {
				opts := freezeNonce(t, s, cookie, p.ID)
				postAssertion(t, s, cookie, key, prf, "/approve", opts.Nonce, opts.Challenge, 200)
			}
		}
		v, _, err := j.Get(merge.ID, start)
		must(t, err)
		if v.MergeLabel == nil || *v.MergeLabel != label {
			t.Fatal("approval changed the intake label")
		}
		// Compare proposal content only; this branch separately shows window lifecycle items.
		s.mac = false
		_, feed := homeSections(t, getPage(t, s, cookie, "/"))
		assertFeedOrder(t, feed, run.ID, post.ID, merge.ID)
		assertContains(t, feed, label.Title, label.Author, "Slack one\nSlack two\nSlack three\nSlack four", "Prompt one")
		if strings.Contains(feed, "Slack five") || strings.Contains(feed, "Prompt two") || strings.Count(feed, "<strong>Approved</strong></span> <time") != 3 {
			t.Fatal("wrong excerpts or approval states")
		}
		return strings.NewReplacer(run.ID, "run", post.ID, "post", merge.ID, "merge").Replace(feed)
	}
	if got, want := renderFeed(true), renderFeed(false); got != want {
		t.Fatal("approve-all and individual approvals produced different Incoming cards")
	}
}

func TestWindowDispatchFeedPreservesRequestContent(t *testing.T) {
	for _, item := range []approval.IncomingItem{
		{Type: approval.Merge, Merge: &approval.IncomingMerge{Repo: "acme/app", Number: 23, Base: "main", MergeDisplay: approval.MergeDisplay{Title: "Intake title", Author: "fixture-author"}}},
		{Type: approval.Post, Slack: &approval.IncomingSlack{Conversation: "#eng", Workspace: "Fixture", Visibility: approval.SlackPublic}, Excerpt: "Slack draft excerpt", SlackSpecial: true},
		{Type: approval.Run, ProposedCheckout: "work", ProposedModel: "fixture/model#high", Excerpt: "First prompt line"},
	} {
		t.Run(string(item.Type), func(t *testing.T) {
			item.ID = "fixture"
			item.Reason = "A bounded reason from the proposal."
			item.Changed = approval.IncomingStep{State: "started", At: start}
			item.Steps = []approval.IncomingStep{{State: "approved", At: start}, item.Changed}
			single := makeFeedRow(item, start, "https://api.github.com")
			item.WindowSequence = 1
			window := makeFeedRow(item, start, "https://api.github.com")
			if !window.UnderWindow || single.UnderWindow || single.Content == (feedContent{}) {
				t.Fatal("wrong approval basis or empty content")
			}
			w := httptest.NewRecorder()
			render(w, "incoming-item", http.StatusOK, window)
			expectStatus(t, w, http.StatusOK)
			assertContains(t, w.Body.String(), "approved by approve-all", "<li>Approved by approve-all <time", item.Reason)
			if strings.Contains(w.Body.String(), "<li>Approved <time") {
				t.Fatal("automatic dispatch appeared as an individual approval")
			}
			window.UnderWindow = false
			window.Previous[0].State = "Approved"
			if !reflect.DeepEqual(single, window) {
				t.Fatal("approval basis changed the request card")
			}
		})
	}
	for _, end := range []approval.WindowEnd{"", approval.WindowTripwire} {
		e := &approval.WindowEvent{Seq: 1, At: start, End: end}
		row := makeFeedRow(approval.IncomingItem{WindowEvent: e}, start, "https://api.github.com")
		if !row.WindowEvent || row.Content != (feedContent{}) || row.ID != "" || row.Agent != "" || row.Run != nil {
			t.Fatalf("window lifecycle item carried request content: %+v", row)
		}
	}
}

func windowCardsFixture(t *testing.T, hourly int) (s *Site, cookie *http.Cookie, ran, waiting, manual string, burst func() (string, error)) {
	t.Helper()
	now := start.Add(6 * time.Minute)
	s, _, key, prf := registeredPreviewAt(t, makeOrigin(t, approval.LocalOrigin, ""), func() time.Time { return now })
	clear(prf)
	j := windowPreview(t, s)
	must(t, j.SetWindowStartsPerHour(hourly))
	s.actions.RetryWindow = func(string) {}
	s.actions.Targets = []CredentialTarget{{Service: "github", Origin: "https://api.github.com"}}
	hash, _, err := approval.PasskeyVault(s.state)
	must(t, err)
	must(t, j.ApproveWindow(nil, key.ID, make([]byte, 32), start, approval.NewWindowGrant(start), nil,
		approval.WindowGuard{VaultHash: [32]byte(hash), Changed: func() approval.WindowEnd { return "" }, Bindings: map[approval.Action]bool{approval.Post: true, approval.Merge: true}}))
	w, err := j.Window(now)
	must(t, err)
	cookie = softSignIn(t, s, key)
	peer := approval.PeerLabel{Window: &approval.WindowPeer{Sequence: w.Sequence, PID: 20, PIDVersion: 2, UniqueID: 3, AuditSession: 100001,
		ServiceSession: 100001, Coalitions: [2]uint64{5, 6}, ServiceCoalitions: [2]uint64{1, 2}, HoldsConnection: true}}
	post := func(at time.Time) approval.Proposal {
		p, err := j.AddSlack(approval.Request{Type: approval.Post, Agent: "release-agent", Reason: "Let the team know the release notes are ready.",
			Params: approval.Object{"workspace": "T1", "channel": "C1", "thread_ts": nil, "text": "Release notes are ready for review. Please add any missing changes."}}, peer, at,
			approval.SlackPlacement{Account: "slack:user:U1", Visibility: approval.SlackPublic, Conversation: "#releases", WorkspaceLabel: "Fixture"})
		must(t, err)
		return p
	}
	dispatch := func(p approval.Proposal, at time.Time) error {
		b, err := windowBinding(p)
		must(t, err)
		f, err := approval.Freeze(p, b, "")
		must(t, err)
		if _, err := j.BeginWindowDispatch(f, at, func() bool { return true }); err != nil {
			return err
		}
		if !j.ClaimDispatch(p.ID) {
			t.Fatal("fixture dispatch was not claimable")
		}
		return j.SetResult(p.ID, approval.Result{ConfirmedBy: "reply", Native: "slack:message:C1:1800000000.000001"}, at)
	}
	p := post(now.Add(-3 * time.Minute))
	must(t, dispatch(p, now.Add(-2*time.Minute)))
	merge := func(number int64, individually bool) approval.Proposal {
		p, err := j.AddMerge(approval.Request{Type: approval.Merge, Agent: "release-agent", Reason: "Keep the release documentation current.", ApprovalRequired: individually,
			Params: approval.Object{"repo": "acme/fixture", "number": number, "base": "main", "head": strings.Repeat("a", 40), "method": "squash"}}, peer, now,
			approval.MergeDisplay{Title: "Refresh release documentation", Author: "fixture-author"})
		must(t, err)
		return p
	}
	pending, uncovered := merge(23, false), merge(24, true)
	_, status, err := j.WindowRequest(pending.ID, now)
	must(t, err)
	must(t, j.RecordWindowPreflight(pending.ID, status, "checks_not_green", false, now))
	return s, cookie, p.ID, pending.ID, uncovered.ID, func() (string, error) {
		for range 4 {
			must(t, dispatch(post(now), now))
		}
		p := post(now)
		return p.ID, dispatch(p, now)
	}
}

func TestWindowCardsKeepStandingRequestsOutOfIncoming(t *testing.T) {
	s, cookie, ran, waiting, manual, burst := windowCardsFixture(t, 5)
	strip, feed := homeSections(t, getPage(t, s, cookie, "/"))
	assertFeedOrder(t, strip, waiting, manual)
	assertFeedOrder(t, feed, ran)
	assertContains(t, strip, `class="home-window"`, "1/5 last hour", "Requests can wait for a start slot.", "Not ready: checks not passing.",
		`action="/window/retry"`, "Try again", "Asked for individual approval.")
	for _, id := range []string{waiting, manual} {
		if strings.Contains(strip, `value="`+id+`" form="home-batch"`) {
			t.Fatal("covered or individual-only request offered batch selection")
		}
	}
	assertContains(t, feed, "Approve-all opened", "approved by approve-all", "Approved by approve-all", "Reason (agent's claim)", "Release notes are ready")
	assertContains(t, getPage(t, s, cookie, "/p/"+ran), "Recorded times (UTC)", "<li>Approved by approve-all <time")
	if _, err := burst(); err != (approval.Refusal{Code: "tripwire"}) {
		t.Fatalf("fixture did not trip the hard limit: %v", err)
	}
	strip, feed = homeSections(t, getPage(t, s, cookie, "/"))
	assertContains(t, strip, `class="home-notice" role="status">Approve-all ended`, "hard start limit reached", `value="`+waiting+`" form="home-batch"`)
	assertOutputOmits(t, strip, `class="home-window"`)
	assertContains(t, feed, "Approve-all opened", "Approve-all ended: hard start limit reached", `feed-badge-problem"><strong>Ended`)
	if strings.Contains(feed, waiting) || strings.Contains(feed, manual) || strings.Contains(strip, "Try again") {
		t.Fatal("tripwire left stale controls or duplicated pending cards")
	}
}

func TestWindowCardsShowWaitingForStartLimit(t *testing.T) {
	s, cookie, _, _, _, burst := windowCardsFixture(t, approval.DefaultWindowStartsPerHour)
	// One earlier dispatch already occupies a minute slot on the real steady clock.
	id, err := burst()
	if err != (approval.Refusal{Code: approval.WindowStartLimit}) {
		t.Fatalf("fixture did not reach the soft limit: %v", err)
	}
	strip, feed := homeSections(t, getPage(t, s, cookie, "/"))
	assertContains(t, strip, `class="home-window"`, "5/100 last hour", "Waiting: start limit.")
	assertContains(t, getPage(t, s, cookie, "/p/"+id), "Waiting: start limit.", "Beacon will try automatically")
	if strings.Contains(feed, "Approve-all ended") || strings.Contains(feed, id) {
		t.Fatal("waiting proposal ended the window or was duplicated in Incoming")
	}
}

func TestHomeShowsWindowUnavailableNotice(t *testing.T) {
	s, _ := site(t, false, nil)
	s.mac = true
	s.actions.WindowUnavailable = "Approve-all is unavailable: fixture reason."
	page := getPage(t, s, signIn(t, s), "/")
	assertContains(t, page, `<p class="home-notice" role="status">Approve-all is unavailable: fixture reason.</p>`)
	assertOutputOmits(t, page, `class="home-window"`, `action="/window/prepare"`)
}

// Review of a when-ready merge records its Bugbot codes in the request's
// timing. Both the review page and the approve-all sheet must write them.
func TestPreflightLinesCarryWhenReadyBugbotCodes(t *testing.T) {
	s, cookie, _, _ := registeredPreview(t)
	j := windowPreview(t, s)
	var log strings.Builder
	s.SetDiagnostics(&log)
	ordinary := windowMerge(t, j)
	r := ordinary.Request
	r.Params = maps.Clone(r.Params)
	r.Params["when_ready"] = true
	whenReady, err := j.Add(r, approval.PeerLabel{}, start)
	must(t, err)
	s.actions.Resolve = func(ctx context.Context, p approval.Proposal) (approval.Resolved, error) {
		timing := approval.ReviewTimingFrom(ctx)
		if timing == nil {
			t.Error("resolution had no review timing")
			return approval.Resolved{}, errors.New("fixture")
		}
		timing.RecordRead("pull request gates", time.Millisecond)
		b, err := windowBinding(p)
		resolved := approval.Resolved{Binding: b}
		if p.WhenReady() {
			approval.RecordReviewBugbot(ctx, "write_token_check_runs", "nodes_refused")
			resolved.MergeEvidence = approval.MergeEvidenceWriteTokenCheckRuns
		}
		return resolved, err
	}
	const codes = " bugbot_evidence=write_token_check_runs rollup=nodes_refused"
	line := regexp.MustCompile(`\Areview_preflight actions=([0-9]+) vault_reads=0 vault_ms=0 vault_ms_max=0 vault=ok reads=([0-9]+) read_ms=[0-9]+ read_ms_max=[0-9]+ step_max=pull_request_gates batch_ms=[0-9]+ outcome=ok code=(.*)\n\z`)
	next := func(actions, reads, want string) {
		t.Helper()
		m := line.FindStringSubmatch(log.String())
		if m == nil || m[1] != actions || m[2] != reads || m[3] != want {
			t.Fatalf("review_preflight line %q, want actions=%s reads=%s and %q after code=", log.String(), actions, reads, want)
		}
		log.Reset()
	}
	windowForm(t, s, cookie, "/freeze", url.Values{"id": {whenReady.ID}}, http.StatusOK)
	next("1", "1", codes)
	windowForm(t, s, cookie, "/freeze", url.Values{"id": {ordinary.ID}}, http.StatusOK)
	next("1", "1", "")
	windowForm(t, s, cookie, "/window/prepare", nil, http.StatusOK)
	next("2", "2", codes)
	windowForm(t, s, cookie, "/window/cancel", nil, http.StatusSeeOther)
	must(t, j.Decline(whenReady.ID, "", start))
	windowForm(t, s, cookie, "/window/prepare", nil, http.StatusOK)
	next("1", "1", "")
	windowForm(t, s, cookie, "/window/cancel", nil, http.StatusSeeOther)
	must(t, j.Decline(ordinary.ID, "", start))
	windowForm(t, s, cookie, "/window/prepare", nil, http.StatusOK)
	if log.Len() != 0 {
		t.Fatalf("an empty sheet wrote %q", log.String())
	}
}
