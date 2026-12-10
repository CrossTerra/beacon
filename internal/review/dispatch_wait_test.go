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
