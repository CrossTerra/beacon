//go:build goexperiment.synctest

package review

import (
	"context"
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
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
		for _, outcome := range []string{"released", "expired", "forged", "revoked", "sign-out while saving", "unrelated withdrawal"} {
			if (outcome == "sign-out while saving" || outcome == "unrelated withdrawal") && route != "/settings/save" {
				continue
			}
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
	saving, finishSave := make(chan struct{}), make(chan struct{})
	s.actions.Save = func(ctx context.Context, turn DispatchTurn, _ string, read, write keychain.Secret, key []byte) error {
		if turn == nil || len(d.slot) != 1 || ctx.Err() != nil || len(key) != 32 {
			t.Error("settings saved without holding the dispatcher")
		}
		if outcome == "sign-out while saving" {
			close(saving)
			<-finishSave // provider validation and the durable write
		}
		commits++
		return nil
	}
	var r *http.Request
	switch route {
	case "/approve":
		p := addPost(t, s)
		r = assertionPost(t, s, cookie, key, prf, route, freezeNonce(t, s, cookie, p.ID), nil)
	default:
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
		finish(http.StatusConflict) // revocation dropped the hold, which ends the wait at once
		<-d.slot
		if commits != 0 || signCount() != 0 || len(d.slot) != 0 {
			t.Fatal("revocation during the wait did not stop the approval")
		}
	case "unrelated withdrawal":
		p := addPost(t, s)
		time.Sleep(time.Minute)
		_, err := s.journal.(*approval.Journal).Withdraw(p.ID, "", s.now())
		must(t, err)
		<-d.slot
		finish(http.StatusOK)
		if commits != 1 || signCount() != 1 {
			t.Fatal("withdrawing an unrelated proposal stopped a credential save")
		}
	case "sign-out while saving":
		<-d.slot
		synctest.Wait()
		<-saving
		// Sign-out takes the lease exclusively, so it is ordered after the save's durable write.
		if s.sessionRequests.TryLock() {
			s.sessionRequests.Unlock()
			t.Fatal("the save does not hold its session lease through the write")
		}
		close(finishSave)
		finish(http.StatusOK)
		must(t, s.SignOutAll())
		if commits != 1 || signCount() != 1 {
			t.Fatal("the save did not complete before the sign-out")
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

// The dispatcher frees at the hold's expiry boundary while the site clock moves one tick each
// time the request reads it. Freeing 0 to 3 ticks before expiry places the expiry at each check
// on the way to the sign-count write: after the wait, taking the hold, before verification, and
// between verification and the write. The assertion is never used after its hold expired.
func TestDispatcherWaitNeverUsesAnAssertionPastItsHold(t *testing.T) {
	for _, freed := range []time.Duration{0, -time.Millisecond, -2 * time.Millisecond, -3 * time.Millisecond} {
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

// A renewal opens a replacement window while an individual approval waits. The approval,
// verified against the earlier window, is refused unused, records nothing, and is no proof for it.
func TestDispatcherWaitRefusesAfterAReplacementWindowOpens(t *testing.T) {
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

		approverGate := make(chan struct{})
		s.actions.Reserve, _ = gatedReserve(approverGate)
		approve := sendWaiting(t, s, assertionPost(t, s, approver, key, prf, "/approve", individual, nil))
		// The renewal does not wait; with the dispatcher free in this fixture it opens at once.
		postAssertion(t, s, renewer, key, prf, "/window/approve", renewal.Nonce, renewal.Challenge, http.StatusOK)
		second, err := j.Window(s.now())
		must(t, err)
		if first == nil || second == nil || second.Sequence <= first.Sequence {
			t.Fatal("the renewal did not replace the window")
		}
		used := storedSignCount(t, s)
		close(approverGate)
		page := answered(t, approve, http.StatusConflict)
		v, _, err := j.Get(p.ID, s.now())
		must(t, err)
		if !strings.Contains(page, "was not used") || v.Status != "pending" || v.Frozen != nil || storedSignCount(t, s) != used {
			t.Fatalf("an assertion verified before the replacement window was used: %s: %s", v.Status, page)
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

// slowSetup stalls the first change to its response deadline, as a slow write-deadline call or
// a descheduled request goroutine could between sampling the wait and starting it.
type slowSetup struct {
	*httptest.ResponseRecorder
	stall time.Duration
}

func (w *slowSetup) SetWriteDeadline(time.Time) error {
	time.Sleep(w.stall)
	w.stall = 0
	return nil
}

// The wait ends at the hold's original deadline even if setting up the response stalls first.
func TestDispatcherWaitEndsAtTheHoldDeadlineDespiteASlowResponseSetup(t *testing.T) {
	synctest.Run(func() {
		base := time.Now()
		s, cookie, key, prf := registeredPreviewAt(t, makeOrigin(t, approval.LocalOrigin, ""), func() time.Time { return start.Add(time.Since(base)) })
		defer s.CloseChallenges()
		s.actions.Approve = func(DispatchTurn, []approval.Frozen, []byte, []byte, []byte, io.Closer) error {
			t.Error("committed without the dispatcher")
			return nil
		}
		p := addPost(t, s)
		opts := freezeNonce(t, s, cookie, p.ID)
		s.sessions.mu.Lock()
		expires := s.held[opts.Nonce].expires
		s.sessions.mu.Unlock()
		s.actions.Reserve, _ = gatedReserve(make(chan struct{})) // never freed
		w := &slowSetup{ResponseRecorder: httptest.NewRecorder(), stall: 30 * time.Second}
		r := assertionPost(t, s, cookie, key, prf, "/approve", opts, nil)
		done := make(chan struct{})
		go func() { s.ServeHTTP(w, r); close(done) }()
		time.Sleep(expires.Sub(s.now()))
		synctest.Wait()
		select {
		case <-done:
		default:
			t.Fatal("the wait outlived the hold's original deadline")
		}
		expectStatus(t, w.ResponseRecorder, http.StatusConflict)
		if page := w.Body.String(); !strings.Contains(page, "busy") || !strings.Contains(page, "was not used") || storedSignCount(t, s) != 0 {
			t.Fatalf("expired wait was not refused unused: %s", page)
		}
	})
}

// Sign-out, a new selection or another submission can remove a hold while its credentials load.
// The copy read before that must not reach the dispatcher.
func TestDispatcherAdmitsOnlyTheHoldStillPublished(t *testing.T) {
	synctest.Run(func() {
		base := time.Now()
		var s *Site
		var mu sync.Mutex
		var armed, unlocked bool
		var reselect func()
		clock := func() time.Time {
			mu.Lock()
			defer mu.Unlock()
			if armed {
				if s.sessions.mu.TryLock() {
					s.sessions.mu.Unlock()
					unlocked = true // the hold is looked up outside the lock, then credentials load
				} else if unlocked {
					armed = false
					reselect() // runs where the lock is held, as beginSelection does
				}
			}
			return start.Add(time.Since(base))
		}
		s, cookie, key, prf := registeredPreviewAt(t, makeOrigin(t, approval.LocalOrigin, ""), clock)
		defer s.CloseChallenges()
		p := addPost(t, s)
		opts := freezeNonce(t, s, cookie, p.ID)
		reselect = func() {
			sid := sessionHash(cookie.Value)
			sess := s.sessions.active[sid]
			sess.revision++
			s.sessions.active[sid] = sess
			delete(s.held, opts.Nonce)
		}
		reserve, reserved := gatedReserve(make(chan struct{}))
		s.actions.Reserve = reserve
		r := assertionPost(t, s, cookie, key, prf, "/approve", opts, nil)
		mu.Lock()
		armed = true
		mu.Unlock()
		done := make(chan *httptest.ResponseRecorder, 1)
		go func() { done <- request(s, r) }()
		answered(t, done, http.StatusConflict)
		if reserved() != 0 || storedSignCount(t, s) != 0 {
			t.Fatal("a hold removed while its credentials loaded waited for the dispatcher")
		}
	})
}

// pipeListener serves an http.Server over in-memory connections, so its write deadlines run on
// the bubble's fake clock.
type pipeListener struct {
	conns  chan net.Conn
	closed chan struct{}
	once   sync.Once
}

func newPipeListener() *pipeListener {
	return &pipeListener{conns: make(chan net.Conn), closed: make(chan struct{})}
}

func (l *pipeListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

func (l *pipeListener) Close() error   { l.once.Do(func() { close(l.closed) }); return nil }
func (l *pipeListener) Addr() net.Addr { return pipeAddr{} }

func (l *pipeListener) dial(context.Context, string, string) (net.Conn, error) {
	server, client := net.Pipe()
	select {
	case l.conns <- loopbackConn{server}:
		return client, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

// loopbackConn reports a loopback peer, as the review listener only accepts.
type loopbackConn struct{ net.Conn }

func (loopbackConn) RemoteAddr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 40000}
}

type pipeAddr struct{}

func (pipeAddr) Network() string { return "pipe" }
func (pipeAddr) String() string  { return "127.0.0.1:0" }

// Over a connection served with the review listener's settings, the result of a wait longer
// than its 15-second write timeout still reaches the browser: the commit after the dispatcher
// frees, and the refusal when the hold expires first.
func TestDispatcherWaitReturnsItsResultPastTheWriteTimeout(t *testing.T) {
	for _, outcome := range []string{"released", "expired"} {
		t.Run(outcome, func(t *testing.T) {
			synctest.Run(func() { testWaitOverConnection(t, outcome) })
		})
	}
}

func testWaitOverConnection(t *testing.T, outcome string) {
	base := time.Now()
	s, cookie, key, prf := registeredPreviewAt(t, makeOrigin(t, approval.LocalOrigin, ""), func() time.Time { return start.Add(time.Since(base)) })
	defer s.CloseChallenges()
	commits := 0
	s.actions.Approve = func(DispatchTurn, []approval.Frozen, []byte, []byte, []byte, io.Closer) error {
		commits++
		return nil
	}
	gate := make(chan struct{})
	s.actions.Reserve, _ = gatedReserve(gate)
	p := addPost(t, s)
	r := assertionPost(t, s, cookie, key, prf, "/approve", freezeNonce(t, s, cookie, p.ID), nil)

	listener := newPipeListener()
	// Non-Signal fixture: serves only the review site over in-memory connections.
	server := httptest.NewUnstartedServer(s)
	server.Listener = listener
	server.Config = s.Server()
	server.Start()
	defer server.Close()
	client := &http.Client{Transport: &http.Transport{DialContext: listener.dial}}
	defer client.CloseIdleConnections()
	r.URL.Scheme, r.URL.Host, r.RequestURI = "http", s.origin.Host(), ""
	type reply struct {
		status int
		body   string
		err    error
	}
	done := make(chan reply, 1)
	go func() {
		res, err := client.Do(r)
		if err != nil {
			done <- reply{err: err}
			return
		}
		defer res.Body.Close()
		b, err := io.ReadAll(res.Body)
		done <- reply{res.StatusCode, string(b), err}
	}()
	if outcome == "released" {
		time.Sleep(time.Minute)
		close(gate)
	} else {
		time.Sleep(2 * time.Minute)
	}
	synctest.Wait()
	var got reply
	select {
	case got = <-done:
	default:
		t.Fatal("no reply")
	}
	if got.err != nil {
		t.Fatalf("no result after the wait: %v", got.err)
	}
	switch {
	case outcome == "released" && (got.status != http.StatusOK || commits != 1 || storedSignCount(t, s) != 1):
		t.Fatalf("result after a one-minute wait: HTTP %d, %d commits: %s", got.status, commits, got.body)
	case outcome == "expired" && (got.status != http.StatusConflict || !strings.Contains(got.body, "was not used") || commits != 0):
		t.Fatalf("refusal after a two-minute wait: HTTP %d, %d commits: %s", got.status, commits, got.body)
	}
}

// A sign-out, new selection or withdrawal while the response is being set up, after the
// request was admitted but before it blocks, ends the wait at once with the assertion unused.
func TestDispatcherWaitEndsWhenItsHoldChangesDuringSetup(t *testing.T) {
	for _, change := range []string{"sign-out", "new selection", "withdrawal"} {
		t.Run(change, func(t *testing.T) {
			synctest.Run(func() {
				base := time.Now()
				s, cookie, key, prf := registeredPreviewAt(t, makeOrigin(t, approval.LocalOrigin, ""), func() time.Time { return start.Add(time.Since(base)) })
				defer s.CloseChallenges()
				s.actions.Approve = func(DispatchTurn, []approval.Frozen, []byte, []byte, []byte, io.Closer) error {
					t.Error("committed after its hold changed")
					return nil
				}
				p := addPost(t, s)
				opts := freezeNonce(t, s, cookie, p.ID)
				s.actions.Reserve, _ = gatedReserve(make(chan struct{})) // never freed
				w := &slowSetup{ResponseRecorder: httptest.NewRecorder(), stall: 10 * time.Second}
				r := assertionPost(t, s, cookie, key, prf, "/approve", opts, nil)
				done := make(chan struct{})
				go func() { s.ServeHTTP(w, r); close(done) }()
				time.Sleep(5 * time.Second)
				switch change {
				case "sign-out":
					must(t, s.SignOutAll())
				case "new selection":
					freezeNonce(t, s, cookie, p.ID)
				case "withdrawal":
					_, err := s.journal.(*approval.Journal).Withdraw(p.ID, "", s.now())
					must(t, err)
				}
				time.Sleep(5 * time.Second)
				synctest.Wait()
				select {
				case <-done:
				default:
					t.Fatal("a request whose hold changed during setup is still waiting")
				}
				expectStatus(t, w.ResponseRecorder, http.StatusConflict)
				if storedSignCount(t, s) != 0 {
					t.Fatal("the assertion was used")
				}
			})
		})
	}
}

// The session expires between verification and the sign-count write while the hold is still
// fresh. The site clock moves one tick each time the request reads it after the dispatcher frees,
// so the fourth read, where the sign count would be written, is the session's deadline.
func TestDispatcherWaitChecksTheSessionWhereTheSignCountIsWritten(t *testing.T) {
	synctest.Run(func() {
		base := time.Now()
		var mu sync.Mutex
		var offset time.Duration
		var ticking bool
		var tick time.Time
		clock := func() time.Time {
			mu.Lock()
			defer mu.Unlock()
			if !ticking {
				return start.Add(time.Since(base) + offset)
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
		s.sessions.mu.Lock()
		ends := s.sessions.active[sessionHash(cookie.Value)].deadline()
		s.sessions.mu.Unlock()
		mu.Lock()
		offset = ends.Add(-time.Minute).Sub(start.Add(time.Since(base)))
		mu.Unlock()
		p := addPost(t, s)
		opts := freezeNonce(t, s, cookie, p.ID)
		gate := make(chan struct{})
		reserve, _ := gatedReserve(gate)
		s.actions.Reserve = func(ctx context.Context) (DispatchTurn, error) {
			turn, err := reserve(ctx)
			mu.Lock()
			ticking, tick = true, ends.Add(-3*time.Millisecond)
			mu.Unlock()
			return turn, err
		}
		done := sendWaiting(t, s, assertionPost(t, s, cookie, key, prf, "/approve", opts, nil))
		time.Sleep(10 * time.Second)
		close(gate)
		answered(t, done, http.StatusConflict)
		if commits != 0 || storedSignCount(t, s) != 0 {
			t.Fatalf("the assertion was used after its session expired: %d commits", commits)
		}
	})
}

// Window opening and renewal do not wait: while a window attempt holds the dispatcher, a renewal
// is refused as busy with its assertion unused, and the same assertion renews once it is free.
func TestWindowRenewalIsBusyWhileTheDispatcherIsHeld(t *testing.T) {
	synctest.Run(func() {
		base := time.Now()
		s, _, key, prf := registeredPreviewAt(t, makeOrigin(t, approval.LocalOrigin, ""), func() time.Time { return start.Add(time.Since(base)) })
		defer s.CloseChallenges()
		j := windowPreview(t, s)
		cookie := softSignIn(t, s, key)
		opening := ceremonyOptions(t, windowForm(t, s, cookie, "/window/prepare", nil, http.StatusOK))
		postAssertion(t, s, cookie, key, prf, "/window/approve", opening.Nonce, opening.Challenge, http.StatusOK)
		first, err := j.Window(s.now())
		must(t, err)

		d := &fakeDispatcher{slot: make(chan struct{}, 1)}
		waited := false
		s.actions.Reserve = func(context.Context) (DispatchTurn, error) {
			waited = true
			return nil, context.Canceled
		}
		s.actions.TryReserve = func() (DispatchTurn, bool) {
			select {
			case d.slot <- struct{}{}:
				return &fakeTurn{d: d}, true
			default:
				return nil, false
			}
		}
		approveWindow := s.actions.ApproveWindow
		opened := 0
		s.actions.ApproveWindow = func(turn DispatchTurn, items []approval.Frozen, cred, challenge, key []byte, pins []io.Closer, g approval.WindowGrant) error {
			if turn == nil || len(d.slot) != 1 {
				t.Error("window renewed without holding the dispatcher")
			}
			opened++
			return approveWindow(turn, items, cred, challenge, key, pins, g)
		}
		renewal := ceremonyOptions(t, windowForm(t, s, cookie, "/window/prepare", nil, http.StatusOK))
		r := assertionPost(t, s, cookie, key, prf, "/window/approve", renewal, nil)
		body, err := io.ReadAll(r.Body)
		must(t, err)
		submit := func() *httptest.ResponseRecorder {
			again := r.Clone(context.Background())
			again.Body = io.NopCloser(strings.NewReader(string(body)))
			return request(s, again)
		}
		used := storedSignCount(t, s)

		d.slot <- struct{}{} // a window attempt holds the dispatcher
		busy := submit()
		expectStatus(t, busy, http.StatusConflict)
		w, err := j.Window(s.now())
		must(t, err)
		if page := busy.Body.String(); !strings.Contains(page, "busy") || !strings.Contains(page, "was not used") ||
			waited || opened != 0 || storedSignCount(t, s) != used || w == nil || w.Sequence != first.Sequence {
			t.Fatalf("a renewal under contention waited, or used its assertion: %s", page)
		}

		<-d.slot
		expectStatus(t, submit(), http.StatusOK)
		w, err = j.Window(s.now())
		must(t, err)
		if opened != 1 || len(d.slot) != 0 || w == nil || w.Sequence <= first.Sequence {
			t.Fatal("the unused assertion did not renew once the dispatcher was free")
		}
	})
}

// End now while an individual approval waits. The approval still records, but its assertion,
// verified against the ended window, is no proof for Try again under any later window.
func TestEndNowDuringAWaitGivesNoWindowProof(t *testing.T) {
	synctest.Run(func() {
		base := time.Now()
		s, _, key, prf := registeredPreviewAt(t, makeOrigin(t, approval.LocalOrigin, ""), func() time.Time { return start.Add(time.Since(base)) })
		defer s.CloseChallenges()
		j := windowPreview(t, s)
		var queued []string
		s.actions.RetryWindow = func(id string) { queued = append(queued, id) }
		approver, opener := softSignIn(t, s, key), softSignIn(t, s, key)
		open := func() *approval.OpenWindow {
			t.Helper()
			opts := ceremonyOptions(t, windowForm(t, s, opener, "/window/prepare", nil, http.StatusOK))
			postAssertion(t, s, opener, key, prf, "/window/approve", opts.Nonce, opts.Challenge, http.StatusOK)
			w, err := j.Window(s.now())
			must(t, err)
			if w == nil {
				t.Fatal("no open window")
			}
			return w
		}
		first := open()
		p := addPost(t, s)
		individual := freezeNonce(t, s, approver, p.ID)
		gate := make(chan struct{})
		s.actions.Reserve, _ = gatedReserve(gate)
		approve := sendWaiting(t, s, assertionPost(t, s, approver, key, prf, "/approve", individual, nil))
		windowForm(t, s, opener, "/window/end", url.Values{"sequence": {strconv.FormatInt(first.Sequence, 10)}}, http.StatusSeeOther)
		close(gate)
		answered(t, approve, http.StatusOK)
		v, _, err := j.Get(p.ID, s.now())
		must(t, err)
		if v.Frozen == nil {
			t.Fatalf("the individual approval was not recorded: %s", v.Status)
		}
		s.sessions.mu.Lock()
		proof := s.sessions.active[sessionHash(approver.Value)].Assertion
		s.sessions.mu.Unlock()
		if proof == nil || proof.Window != 0 {
			t.Fatal("an assertion verified against an ended window kept window credit")
		}

		second := open()
		covered, err := j.Add(approval.Request{Type: approval.Run, Agent: "fixture", Reason: "fixture", Params: approval.Object{
			"checkout": "one", "prompt": "fixture", "model": "a/b",
		}}, approval.PeerLabel{Window: &approval.WindowPeer{Sequence: second.Sequence, PID: 20, PIDVersion: 2, UniqueID: 3,
			AuditSession: 100001, ServiceSession: 100001, Coalitions: [2]uint64{5, 6}, ServiceCoalitions: [2]uint64{1, 2}, HoldsConnection: true}}, s.now())
		must(t, err)
		form := url.Values{"id": {covered.ID}}
		windowForm(t, s, approver, "/window/retry", form, http.StatusForbidden)
		windowForm(t, s, opener, "/window/retry", form, http.StatusSeeOther)
		if len(queued) != 1 || queued[0] != covered.ID {
			t.Fatal("only the session that opened the new window may retry under it")
		}
	})
}
