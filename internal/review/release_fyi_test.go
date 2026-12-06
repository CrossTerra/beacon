package review

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/egress/egresstest"
)

func TestOpenReleaseFYIWritesDetailAfterDefaultDeadline(t *testing.T) {
	s, _, key, _ := registeredPreview(t)
	cookie := softSignIn(t, s, key)
	const (
		person       = "act_01m6a6ft00e40r2081040g2083"
		writeTimeout = 250 * time.Millisecond // shorten the real review listener's 15-second timeout
		signalDelay  = 2 * writeTimeout
		reason       = "Slow Signal fixture release"
	)
	restore := approval.Object{"subject": "signal:organization", "op": "restore", "target": nil, "base": sentEventID}
	canonical, err := approval.Canonical(restore)
	must(t, err)
	upstream := egresstest.NewSignalServer(t, egresstest.Bearer("approval_app", egresstest.ApprovalAppToken), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.RequestURI() != "/api/playbook/fyi?id="+sentEventID {
			t.Errorf("unexpected Signal call: %s %s", r.Method, r.URL.RequestURI())
			http.NotFound(w, r)
			return
		}
		timer := time.NewTimer(signalDelay)
		defer timer.Stop()
		select {
		case <-timer.C:
		case <-r.Context().Done():
			return
		}
		err := json.NewEncoder(w).Encode(approval.Object{
			"id": sentEventID, "scope": "org", "release": 1, "released_at": start, "read_at": start, "approved_by": person,
			"changes": []approval.Object{{"author": person, "why": reason, "outside_derived": false,
				"diff": approval.Object{"before": nil, "after": approval.Object{"text": "A fixture rule"}}}},
			"restore": approval.Object{"subject": "signal:organization", "type": "playbook.restored",
				"metadata":       approval.Object{"op": "restore", "target": nil, "base": sentEventID},
				"restore_sha256": fmt.Sprintf("sha256:%x", sha256.Sum256(canonical))},
		})
		if err != nil {
			t.Error(err)
		}
	}))
	defer upstream.Close()
	signal, err := approval.NewSignalPlaybook(upstream.URL, person, egresstest.ApprovalApp)
	must(t, err)
	defer signal.Close()
	s.SetPlaybook(Playbook{OpenFYI: signal.OpenFYI})

	server := httptest.NewUnstartedServer(s)
	server.Config = s.Server()
	server.Config.WriteTimeout = writeTimeout
	server.Start()
	defer server.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	form := url.Values{"id": {sentEventID}, "csrf": {csrfToken(cookie.Value)}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, server.URL+releaseFYIDetailPath, strings.NewReader(form.Encode()))
	must(t, err)
	req.Host = s.origin.Host()
	req.Header.Set("Origin", s.origin.URL())
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(cookie)
	res, err := server.Client().Do(req)
	must(t, err)
	defer res.Body.Close()
	body, err := io.ReadAll(res.Body)
	must(t, err)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("slow FYI returned HTTP %d: %s", res.StatusCode, body)
	}
	assertContains(t, string(body), "org release 1", "First read", reason, "A fixture rule")
}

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
