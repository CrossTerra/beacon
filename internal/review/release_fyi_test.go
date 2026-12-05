package review

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
)

func TestReleaseFYIPageRequiresSignIn(t *testing.T) {
	s, _ := site(t, false, func() time.Time { return start })
	calls := 0
	s.SetReleaseFYIs(func(context.Context) ([]approval.ReleaseFYI, error) {
		calls++
		return []approval.ReleaseFYI{{ID: sentEventID, Scope: "org", Release: 3, ReleasedAt: start}}, nil
	})
	expectStatus(t, request(s, s.request(http.MethodGet, approval.ReleaseFYIPath, nil)), http.StatusUnauthorized)
	if calls != 0 {
		t.Fatal("unsigned request reached the owner queue")
	}
	page := getPage(t, s, signIn(t, s), approval.ReleaseFYIPath)
	assertContains(t, page, "Unread playbook releases", "does not mark releases as read", "org release 3", `id="`+sentEventID+`"`)
}

func TestReleaseFYIPageConcurrentSignInAndSignOut(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	var requests sync.WaitGroup
	defer func() { cancel(); requests.Wait() }()
	wait := func(ch <-chan struct{}, what string) {
		t.Helper()
		select {
		case <-ch:
		case <-ctx.Done():
			t.Fatalf("timed out waiting for %s", what)
		}
	}
	lookup, resumeLookup := make(chan struct{}), make(chan struct{})
	var armed atomic.Bool
	s, oldCookie, key, _ := registeredPreviewAt(t, makeOrigin(t, approval.LocalOrigin, ""), func() time.Time {
		if armed.CompareAndSwap(true, false) {
			// Pause the first FYI lookup inside sessions.mu so the test can
			// check independently that it also holds the request read lease.
			close(lookup)
			select {
			case <-resumeLookup:
			case <-ctx.Done():
			}
		}
		return start
	})
	opts, browser := signInOptions(t, request(s, s.request(http.MethodGet, "/sign-in", nil)))
	newSignIn := signInPost(s, browser, signInValues(t, key, opts["rpId"], s.origin.URL(), opts["nonce"], opts["challenge"], true))
	signOut := sessionPost(s, oldCookie, "/sign-out", url.Values{"session": {"current"}, "csrf": {csrfToken(oldCookie.Value)}})
	reading, finishRead := make(chan struct{}), make(chan struct{})
	s.SetReleaseFYIs(func(ctx context.Context) ([]approval.ReleaseFYI, error) {
		close(reading)
		select {
		case <-finishRead:
			return []approval.ReleaseFYI{{ID: sentEventID, Scope: "org", Release: 3, ReleasedAt: start}}, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	})
	startRequest := func(r *http.Request) (*httptest.ResponseRecorder, <-chan struct{}) {
		w := httptest.NewRecorder()
		done := make(chan struct{})
		requests.Add(1)
		go func() {
			defer requests.Done()
			defer close(done)
			s.ServeHTTP(w, r.WithContext(ctx))
		}()
		return w, done
	}
	get := s.request(http.MethodGet, approval.ReleaseFYIPath, nil)
	get.AddCookie(oldCookie)
	armed.Store(true)
	fyiPage, fyiDone := startRequest(get)
	wait(lookup, "initial FYI session lookup")
	if s.sessionRequests.TryLock() {
		s.sessionRequests.Unlock()
		t.Error("initial FYI session lookup did not hold the request read lease")
	}
	signedIn, signInDone := startRequest(newSignIn)
	close(resumeLookup)
	wait(reading, "FYI snapshot read")
	wait(signInDone, "concurrent sign-in during the FYI snapshot read")
	expectStatus(t, signedIn, http.StatusSeeOther)
	signedOut, signOutDone := startRequest(signOut)
	wait(signOutDone, "concurrent sign-out during the FYI snapshot read")
	expectStatus(t, signedOut, http.StatusSeeOther)
	close(finishRead)
	wait(fyiDone, "FYI response after sign-out")
	expectStatus(t, fyiPage, http.StatusUnauthorized)
	if strings.Contains(fyiPage.Body.String(), sentEventID) {
		t.Fatal("FYI snapshot escaped after sign-out")
	}
}
