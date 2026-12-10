//go:build goexperiment.synctest

package review

import (
	"context"
	"encoding/base64"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/keychain"
	"github.com/CrossTerra/beacon/internal/passkey"
	"github.com/CrossTerra/beacon/internal/testfixture/webauthntest"
)

// fakeDispatcher is held by the test as a window attempt would hold the service's dispatcher.
type fakeDispatcher struct{ slot chan struct{} }

type fakeTurn struct {
	d    *fakeDispatcher
	once sync.Once
}

func (t *fakeTurn) Release() { t.once.Do(func() { <-t.d.slot }) }

func (d *fakeDispatcher) reserve(ctx context.Context) (DispatchTurn, error) {
	select {
	case d.slot <- struct{}{}:
		return &fakeTurn{d: d}, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func assertionPost(t *testing.T, s *Site, cookie *http.Cookie, key *webauthntest.Key, prf []byte, route string, opts ceremonyOpts, extra url.Values) *http.Request {
	t.Helper()
	challenge, err := base64.RawURLEncoding.DecodeString(opts.Challenge)
	must(t, err)
	asserted, err := key.Assert(rpID(s.origin.Host()), s.origin.URL(), challenge, true)
	must(t, err)
	b64 := base64.RawURLEncoding
	post := url.Values{"csrf": {csrfToken(cookie.Value)}, "nonce": {opts.Nonce},
		"credential_id": {b64.EncodeToString(asserted.CredentialID)}, "client_data_json": {b64.EncodeToString(asserted.ClientDataJSON)},
		"authenticator_data": {b64.EncodeToString(asserted.AuthenticatorData)}, "signature": {b64.EncodeToString(asserted.Signature)},
		"prf_output": {b64.EncodeToString(prf)}}
	for k, v := range extra {
		post[k] = v
	}
	r := s.request("POST", route, strings.NewReader(post.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Origin", s.origin.URL())
	r.AddCookie(cookie)
	return r
}

func TestDispatcherWaitHoldsNoSessionLeaseAndKeepsTheAssertion(t *testing.T) {
	for _, route := range []string{"/approve", "/settings/save"} {
		for _, outcome := range []string{"released", "expired", "forged", "revoked"} {
			t.Run(strings.TrimPrefix(route, "/")+"/"+outcome, func(t *testing.T) {
				synctest.Run(func() { testDispatcherWait(t, route, outcome) })
			})
		}
	}
}

func testDispatcherWait(t *testing.T, route, outcome string) {
	base := time.Now()
	s, cookie, key, prf := registeredPreviewAt(t, makeOrigin(t, approval.LocalOrigin, ""), func() time.Time { return start.Add(time.Since(base)) })
	defer s.CloseChallenges()
	d := &fakeDispatcher{slot: make(chan struct{}, 1)}
	commits := 0
	s.actions.Reserve = d.reserve
	s.actions.Approve = func(turn DispatchTurn, _ []approval.Frozen, _, _, _ []byte, _ io.Closer) error {
		if turn == nil || len(d.slot) != 1 {
			t.Error("approval committed without holding the dispatcher")
		}
		commits++
		return nil
	}
	s.actions.Targets = []CredentialTarget{{Service: "github", Origin: "https://api.github.com", Account: "github:user:123"}}
	s.actions.Save = func(ctx context.Context, turn DispatchTurn, _ string, read, write keychain.Secret, key []byte) error {
		if turn == nil || len(d.slot) != 1 || ctx.Err() != nil || len(key) != 32 {
			t.Error("settings saved without holding the dispatcher")
		}
		commits++
		return nil
	}
	var r *http.Request
	if route == "/approve" {
		p := addPost(t, s)
		r = assertionPost(t, s, cookie, key, prf, route, freezeNonce(t, s, cookie, p.ID), nil)
	} else {
		opts := ceremonyOptions(t, windowForm(t, s, cookie, "/settings/begin", url.Values{"service": {"github"}}, http.StatusOK))
		r = assertionPost(t, s, cookie, key, prf, route, opts, url.Values{"read_token": {"fixture-read"}, "write_token": {"fixture-write"}})
	}
	body, err := io.ReadAll(r.Body)
	must(t, err)
	sendBody := func(body string) <-chan *httptest.ResponseRecorder {
		done := make(chan *httptest.ResponseRecorder, 1)
		retry := r.Clone(context.Background())
		retry.Body = io.NopCloser(strings.NewReader(body))
		go func() { done <- request(s, retry) }()
		return done
	}
	send := func() <-chan *httptest.ResponseRecorder { return sendBody(string(body)) }
	signCount := func() uint32 {
		creds, err := passkey.List(s.state)
		must(t, err)
		return creds[0].SignCount
	}
	d.slot <- struct{}{} // a window attempt holds the dispatcher
	done := send()
	synctest.Wait()
	select {
	case w := <-done:
		t.Fatalf("did not wait: HTTP %d %s", w.Code, w.Body.String())
	default:
	}
	// Sign-in and revocation take these exclusively; a waiting request must not delay them.
	if !s.sessionRequests.TryLock() || !s.sessions.mu.TryLock() {
		t.Fatal("a waiting request holds a session lease or lock")
	}
	s.sessions.mu.Unlock()
	s.sessionRequests.Unlock()
	finish := func(status int) string {
		t.Helper()
		synctest.Wait()
		select {
		case w := <-done:
			expectStatus(t, w, status)
			return w.Body.String()
		default:
			t.Fatal("still waiting")
			return ""
		}
	}
	switch outcome {
	case "released":
		time.Sleep(time.Minute)
		<-d.slot
		finish(http.StatusOK)
		if commits != 1 || signCount() != 1 || len(d.slot) != 0 {
			t.Fatalf("got %d commits after the dispatcher was released", commits)
		}
	case "expired":
		time.Sleep(2 * time.Minute)
		page := finish(http.StatusConflict)
		if !strings.Contains(page, "busy") || !strings.Contains(page, "was not used") || commits != 0 || signCount() != 0 {
			t.Fatalf("expired wait was not refused unused: %s", page)
		}
		<-d.slot
		done = send()
		finish(http.StatusConflict) // the hold expired with the wait; it is never accepted late
		if commits != 0 || signCount() != 0 {
			t.Fatal("an expired assertion was used")
		}
	case "forged":
		// Only a verifying assertion waits. A forged one is refused at once, as before, and uses up the hold.
		form, err := url.ParseQuery(string(body))
		must(t, err)
		form.Set("signature", "AA")
		forged := sendBody(form.Encode())
		synctest.Wait()
		select {
		case w := <-forged:
			expectStatus(t, w, http.StatusUnauthorized)
		default:
			t.Fatal("a forged assertion waited for the dispatcher")
		}
		<-d.slot
		finish(http.StatusConflict)
		if commits != 0 || signCount() != 0 || len(d.slot) != 0 {
			t.Fatal("a forged assertion changed state")
		}
	case "revoked":
		time.Sleep(time.Minute)
		must(t, s.SignOutAll())
		<-d.slot
		if route == "/approve" {
			finish(http.StatusConflict) // revocation dropped the hold
		} else {
			finish(http.StatusForbidden) // the save rechecks its session under a lease after the wait
		}
		if commits != 0 || signCount() != 0 || len(d.slot) != 0 {
			t.Fatal("revocation during the wait did not stop the approval")
		}
	}
}

type unsharedTurn struct{}

func (unsharedTurn) Release() {}

// gatedReserve lets the test free the dispatcher for each waiting request in the order it chooses.
// The n-th request to wait is let through by closing gates[n].
func gatedReserve(gates ...chan struct{}) (func(context.Context) (DispatchTurn, error), func() int) {
	var mu sync.Mutex
	calls := 0
	reserve := func(ctx context.Context) (DispatchTurn, error) {
		mu.Lock()
		gate := gates[calls]
		calls++
		mu.Unlock()
		select {
		case <-gate:
			return unsharedTurn{}, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	return reserve, func() int {
		mu.Lock()
		defer mu.Unlock()
		return calls
	}
}

func sendWaiting(t *testing.T, s *Site, r *http.Request) <-chan *httptest.ResponseRecorder {
	t.Helper()
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() { done <- request(s, r) }()
	synctest.Wait()
	select {
	case w := <-done:
		t.Fatalf("did not wait: HTTP %d %s", w.Code, w.Body.String())
	default:
	}
	return done
}

func answered(t *testing.T, done <-chan *httptest.ResponseRecorder, status int) string {
	t.Helper()
	synctest.Wait()
	select {
	case w := <-done:
		expectStatus(t, w, status)
		return w.Body.String()
	default:
		t.Fatal("still waiting")
		return ""
	}
}

func storedSignCount(t *testing.T, s *Site) uint32 {
	t.Helper()
	creds, err := passkey.List(s.state)
	must(t, err)
	return creds[0].SignCount
}

// The dispatcher frees at the hold's expiry boundary while the site clock keeps moving as the
// request runs: the assertion is never verified into a use after its hold expired.
func TestDispatcherWaitNeverUsesAnAssertionPastItsHold(t *testing.T) {
	for _, freed := range []time.Duration{-time.Millisecond, 0} {
		t.Run("freed "+freed.String(), func(t *testing.T) {
			synctest.Run(func() {
				base := time.Now()
				var mu sync.Mutex
				var ticking bool
				var tick time.Time
				clock := func() time.Time {
					mu.Lock()
					defer mu.Unlock()
					if !ticking {
						return start.Add(time.Since(base))
					}
					at := tick
					tick = tick.Add(time.Millisecond)
					return at
				}
				s, cookie, key, prf := registeredPreviewAt(t, makeOrigin(t, approval.LocalOrigin, ""), clock)
				defer s.CloseChallenges()
				commits := 0
				s.actions.Approve = func(DispatchTurn, []approval.Frozen, []byte, []byte, []byte, io.Closer) error {
					commits++
					return nil
				}
				p := addPost(t, s)
				opts := freezeNonce(t, s, cookie, p.ID)
				s.sessions.mu.Lock()
				expires := s.held[opts.Nonce].expires
				s.sessions.mu.Unlock()
				gate := make(chan struct{})
				reserve, _ := gatedReserve(gate)
				s.actions.Reserve = func(ctx context.Context) (DispatchTurn, error) {
					turn, err := reserve(ctx)
					mu.Lock()
					ticking, tick = true, expires.Add(freed)
					mu.Unlock()
					return turn, err
				}
				done := sendWaiting(t, s, assertionPost(t, s, cookie, key, prf, "/approve", opts, nil))
				time.Sleep(time.Minute)
				close(gate)
				page := answered(t, done, http.StatusConflict)
				if commits != 0 || storedSignCount(t, s) != 0 {
					t.Fatalf("the assertion was used after its hold expired: %d commits", commits)
				}
				if freed == 0 && (!strings.Contains(page, "busy") || !strings.Contains(page, "was not used")) {
					t.Fatalf("expired hold was not refused unused: %s", page)
				}
			})
		})
	}
}

// A renewal that reaches the dispatcher first opens a replacement window. An individual
// approval verified before it opened still records, but is no proof for the replacement.
func TestDispatcherWaitGivesAReplacementWindowNoProof(t *testing.T) {
	synctest.Run(func() {
		base := time.Now()
		s, _, key, prf := registeredPreviewAt(t, makeOrigin(t, approval.LocalOrigin, ""), func() time.Time { return start.Add(time.Since(base)) })
		defer s.CloseChallenges()
		j := windowPreview(t, s)
		var queued []string
		s.actions.RetryWindow = func(id string) { queued = append(queued, id) }
		approver, renewer := softSignIn(t, s, key), softSignIn(t, s, key)
		opening := ceremonyOptions(t, windowForm(t, s, renewer, "/window/prepare", nil, http.StatusOK))
		postAssertion(t, s, renewer, key, prf, "/window/approve", opening.Nonce, opening.Challenge, http.StatusOK)
		first, err := j.Window(s.now())
		must(t, err)
		renewal := ceremonyOptions(t, windowForm(t, s, renewer, "/window/prepare", nil, http.StatusOK))
		p := addPost(t, s)
		individual := freezeNonce(t, s, approver, p.ID)

		approverGate, renewerGate := make(chan struct{}), make(chan struct{})
		s.actions.Reserve, _ = gatedReserve(approverGate, renewerGate)
		// Sign in the order the dispatcher will take them, so the fixture's counter only rises.
		renewed := assertionPost(t, s, renewer, key, prf, "/window/approve", renewal, nil)
		approve := sendWaiting(t, s, assertionPost(t, s, approver, key, prf, "/approve", individual, nil))
		renew := sendWaiting(t, s, renewed)
		close(renewerGate)
		answered(t, renew, http.StatusOK)
		second, err := j.Window(s.now())
		must(t, err)
		if first == nil || second == nil || second.Sequence <= first.Sequence {
			t.Fatal("the renewal did not replace the window")
		}
		close(approverGate)
		answered(t, approve, http.StatusOK)
		v, _, err := j.Get(p.ID, s.now())
		must(t, err)
		if v.Frozen == nil {
			t.Fatalf("the individual approval was not recorded: %s", v.Status)
		}

		covered, err := j.Add(approval.Request{Type: approval.Run, Agent: "fixture", Reason: "fixture", Params: approval.Object{
			"checkout": "one", "prompt": "fixture", "model": "a/b",
		}}, approval.PeerLabel{Window: &approval.WindowPeer{Sequence: second.Sequence, PID: 20, PIDVersion: 2, UniqueID: 3,
			AuditSession: 100001, ServiceSession: 100001, Coalitions: [2]uint64{5, 6}, ServiceCoalitions: [2]uint64{1, 2}, HoldsConnection: true}}, s.now())
		must(t, err)
		form := url.Values{"id": {covered.ID}}
		windowForm(t, s, approver, "/window/retry", form, http.StatusForbidden)
		if len(queued) != 0 {
			t.Fatal("an assertion made before the replacement window opened retried under it")
		}
		windowForm(t, s, renewer, "/window/retry", form, http.StatusSeeOther)
		if len(queued) != 1 || queued[0] != covered.ID {
			t.Fatal("the renewing session lost its proof for the window it opened")
		}
	})
}

// A request withdrawn through the socket leaves the browser's hold in place. Its assertion is
// refused at once, unused, rather than waiting for the dispatcher; and if it is withdrawn while
// the approval waits, the assertion is refused unused when the dispatcher frees.
func TestWithdrawnSelectionIsRefusedWithoutUsingTheAssertion(t *testing.T) {
	for _, when := range []string{"before submit", "while waiting"} {
		t.Run(when, func(t *testing.T) {
			synctest.Run(func() {
				base := time.Now()
				s, cookie, key, prf := registeredPreviewAt(t, makeOrigin(t, approval.LocalOrigin, ""), func() time.Time { return start.Add(time.Since(base)) })
				defer s.CloseChallenges()
				j := s.journal.(*approval.Journal)
				commits := 0
				s.actions.Approve = func(DispatchTurn, []approval.Frozen, []byte, []byte, []byte, io.Closer) error {
					commits++
					return nil
				}
				p := addPost(t, s)
				opts := freezeNonce(t, s, cookie, p.ID)
				gate := make(chan struct{})
				reserve, reserved := gatedReserve(gate)
				s.actions.Reserve = reserve
				r := assertionPost(t, s, cookie, key, prf, "/approve", opts, nil)
				var page string
				if when == "before submit" {
					_, err := j.Withdraw(p.ID, "", s.now())
					must(t, err)
					done := make(chan *httptest.ResponseRecorder, 1)
					go func() { done <- request(s, r) }()
					page = answered(t, done, http.StatusConflict)
					if reserved() != 0 {
						t.Fatal("a withdrawn request waited for the dispatcher")
					}
				} else {
					done := sendWaiting(t, s, r)
					time.Sleep(time.Minute)
					_, err := j.Withdraw(p.ID, "", s.now())
					must(t, err)
					close(gate)
					page = answered(t, done, http.StatusConflict)
				}
				if !strings.Contains(page, "was not used") || commits != 0 || storedSignCount(t, s) != 0 {
					t.Fatalf("withdrawn request was not refused unused: %d commits: %s", commits, page)
				}
			})
		})
	}
}
