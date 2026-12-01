package review

import (
	"bytes"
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
)

func TestSessionAbsoluteLimitAndClockChanges(t *testing.T) {
	for _, restartAtLimit := range []bool{false, true} {
		name := "live"
		if restartAtLimit {
			name = "startup"
		}
		t.Run(name, func(t *testing.T) {
			created := start.Add(37 * time.Second) // exercise minute rounding of last use
			at := created
			s, _, key, _ := registeredPreviewAt(t, makeOrigin(t, approval.LocalOrigin, ""), func() time.Time { return at })
			cookie := softSignIn(t, s, key)
			absolute := created.Add(passkeyMaxLife)
			assert := func(day int, want time.Time, wantCookie bool) {
				t.Helper()
				at = created.Add(time.Duration(day) * 24 * time.Hour)
				r := s.request("POST", "/approve", nil)
				r.AddCookie(cookie)
				rev, ok := s.beginSelection(r)
				if !ok {
					t.Fatal("could not make a selection with a live session")
				}
				w := httptest.NewRecorder()
				if !noteFixtureSessionAssertion(s, w, r, held{selection: rev, expires: at.Add(time.Minute)}, key.ID) {
					t.Fatal("verified assertion could not renew session")
				}
				got := w.Result().Cookies()
				if wantCookie {
					if len(got) != 1 || !got[0].Expires.Equal(want) || got[0].MaxAge != int(want.Sub(at).Seconds()) {
						t.Fatalf("wrong browser deadline, wanted %v", want)
					}
				} else if len(got) != 0 {
					t.Fatal("unchanged deadline reissued the cookie")
				}
				live, err := readSessionFile(s.state)
				must(t, err)
				if !live[sessionHash(cookie.Value)].Expires.Equal(want) {
					t.Fatal("wrong persisted deadline")
				}
			}
			assert(29, created.Add(59*24*time.Hour), true)
			assert(58, created.Add(88*24*time.Hour), true)
			assert(87, absolute, true)
			assert(89, absolute, false)
			if restartAtLimit {
				at = absolute
				s = restartReview(s)
			} else {
				at = created.Add(2 * time.Hour) // rewind while in use
				expectStatus(t, sessionGet(s, cookie, "/"), http.StatusOK)
				at = absolute
			}
			expectStatus(t, sessionGet(s, cookie, "/"), http.StatusUnauthorized)
			live, err := readSessionFile(s.state)
			must(t, err)
			if len(live) != 0 {
				t.Fatal("deadline did not prune sessions")
			}
			at = created.Add(10 * time.Minute)
			expectStatus(t, sessionGet(s, cookie, "/"), http.StatusUnauthorized)
			s = restartReview(s)
			expectStatus(t, sessionGet(s, cookie, "/"), http.StatusUnauthorized)
			fresh := softSignIn(t, s, key)
			if fresh.Value == cookie.Value || !fresh.Expires.Equal(at.Add(passkeyLife)) {
				t.Fatal("fresh sign-in did not create an independent session")
			}
		})
	}
}

func noteFixtureSessionAssertion(s *Site, w http.ResponseWriter, r *http.Request, item held, id []byte) bool {
	s.sessions.mu.Lock()
	defer s.sessions.mu.Unlock()
	return s.noteSessionAssertionLocked(w, r, item, id)
}

func TestClosingSiteCannotWriteSessions(t *testing.T) {
	at := start
	s, _ := site(t, false, func() time.Time { return at })
	stale := signIn(t, s)
	s.CloseChallenges()
	// A replacement site revokes the stale cookie and writes a different list.
	next := restartReview(s)
	must(t, next.SignOutAll())
	live := signIn(t, next)
	path := filepath.Join(s.state, sessionsFile)
	before, err := os.Stat(path)
	must(t, err)
	s.sessions.mu.Lock()
	s.sessions.usedDirty = true
	s.flushSessionUseLocked(at)
	saved, revoked := s.persistSessionsLocked()
	s.sessions.mu.Unlock()
	if saved || revoked || s.SignOutAll() == nil {
		t.Fatal("closed site acknowledged a session write")
	}
	at = start.Add(sessionLife)
	s.ExpireChallenges(at)
	at = start
	after, err := os.Stat(path)
	must(t, err)
	if !os.SameFile(before, after) {
		t.Fatal("closed site replaced the new site's file")
	}
	next = restartReview(next)
	expectStatus(t, sessionGet(next, stale, "/"), http.StatusUnauthorized)
	expectStatus(t, sessionGet(next, live, "/"), http.StatusOK)
}

func TestSessionBookkeepingBatchesAndDoesNotRevokeOnFailure(t *testing.T) {
	at := start.Truncate(time.Minute).Add(5 * time.Second)
	s, _ := site(t, false, func() time.Time { return at })
	first, second := signIn(t, s), signIn(t, s)
	path := filepath.Join(s.state, sessionsFile)
	inode := func() os.FileInfo {
		t.Helper()
		f, err := os.Open(path)
		must(t, err)
		t.Cleanup(func() { f.Close() }) // keep the inode from being reused
		info, err := f.Stat()
		must(t, err)
		return info
	}
	old := inode()
	at = at.Add(time.Minute)
	expectStatus(t, sessionGet(s, first, "/"), http.StatusOK)
	saved := inode()
	if os.SameFile(old, saved) {
		t.Fatal("last use was not saved")
	}
	for i := 0; i < 20; i++ {
		at = at.Add(time.Second)
		expectStatus(t, sessionGet(s, first, "/"), http.StatusOK)
		expectStatus(t, sessionGet(s, second, "/"), http.StatusOK)
	}
	if !os.SameFile(saved, inode()) {
		t.Fatal("multiple bookkeeping writes in a minute")
	}
	var log bytes.Buffer
	s.SetDiagnostics(&log)
	at = at.Add(time.Minute)
	must(t, os.Chmod(path, 0o640)) // writer refuses, but the current set stays valid
	for _, cookie := range []*http.Cookie{first, second, first, second} {
		expectStatus(t, sessionGet(s, cookie, "/"), http.StatusOK)
	}
	if log.String() != "review_sessions_bookkeeping_failed\n" {
		t.Fatalf("unexpected bookkeeping events: %q", log.String())
	}
	must(t, os.Chmod(path, 0o600))
	for _, cookie := range []*http.Cookie{first, second} {
		expectStatus(t, sessionGet(restartReview(s), cookie, "/"), http.StatusOK)
	}
}

func TestBookkeepingAfterRevocationWritesOnlyCurrentSet(t *testing.T) {
	at := start
	s, _ := site(t, false, func() time.Time { return at })
	caller, target := signIn(t, s), signIn(t, s)
	at = at.Add(time.Minute)
	expectStatus(t, sessionGet(s, caller, "/"), http.StatusOK) // bookkeeper cannot write again yet
	expectStatus(t, sessionGet(s, target, "/"), http.StatusOK) // pending touch of target
	windowForm(t, s, caller, "/sign-out", url.Values{"session": {sessionSelector(sessionHash(target.Value))}}, http.StatusSeeOther)
	at = at.Add(time.Minute)
	expectStatus(t, sessionGet(s, caller, "/"), http.StatusOK)
	expectStatus(t, sessionGet(s, target, "/"), http.StatusUnauthorized)
	next := restartReview(s)
	expectStatus(t, sessionGet(next, target, "/"), http.StatusUnauthorized)
	expectStatus(t, sessionGet(next, caller, "/"), http.StatusOK)
}

func TestSessionEvictionRespectsSignInMethod(t *testing.T) {
	at := start
	s, _, key, _ := registeredPreviewAt(t, makeOrigin(t, approval.LocalOrigin, ""), func() time.Time { return at })
	owner := softSignIn(t, s, key)
	windowForm(t, s, owner, "/sign-out", url.Values{"session": {"others"}}, http.StatusSeeOther)
	at = at.Add(time.Second)
	oldestOpen := signIn(t, s)
	for range maxOpenSessions {
		at = at.Add(time.Second)
		signIn(t, s)
	}
	expectStatus(t, sessionGet(s, oldestOpen, "/"), http.StatusUnauthorized)
	expectStatus(t, sessionGet(s, owner, "/"), http.StatusOK)
	if _, count := s.oldestSessionLocked(true); count != maxOpenSessions {
		t.Fatal("open cap not enforced")
	}
	// Seed capacity without spending dozens of authenticator ceremonies. The
	// final sign-in below uses a real soft-authenticator assertion.
	addOwner := func() {
		t.Helper()
		at = at.Add(time.Second)
		s.sessionRequests.Lock()
		s.sessions.mu.Lock()
		value := s.createSessionLocked(viaPasskey, key.ID, other, at)
		s.sessions.mu.Unlock()
		s.sessionRequests.Unlock()
		if value == "" {
			t.Fatal("fixture passkey sign-in failed")
		}
	}
	for len(s.sessions.active) < maxSessions {
		addOwner()
	}
	at = at.Add(time.Second)
	signIn(t, s) // at capacity, evicts another open session, not the oldest overall
	expectStatus(t, sessionGet(s, owner, "/"), http.StatusOK)
	at = at.Add(time.Second)
	current := softSignIn(t, s, key)
	expectStatus(t, sessionGet(s, owner, "/"), http.StatusUnauthorized) // passkey can evict a passkey
	// Find the oldest open, mark any older passkey-use ties as newer by
	// constructing a full mixed set with one older open session.
	windowForm(t, s, current, "/sign-out", url.Values{"session": {"others"}}, http.StatusSeeOther)
	at = at.Add(time.Second)
	old := signIn(t, s)
	at = at.Add(time.Minute)
	expectStatus(t, sessionGet(s, current, "/"), http.StatusOK)
	for len(s.sessions.active) < maxSessions {
		addOwner()
	}
	at = at.Add(time.Second)
	softSignIn(t, s, key) // passkey can also evict an open session
	expectStatus(t, sessionGet(s, old, "/"), http.StatusUnauthorized)
	w := request(s, s.request("GET", "/open?code="+code(t, s), nil))
	expectStatus(t, w, http.StatusServiceUnavailable) // all 50 now belong to passkeys
	live, err := readSessionFile(s.state)
	must(t, err)
	if len(live) != maxSessions {
		t.Fatal("open exchange displaced a passkey in a full table")
	}
	for _, cookie := range w.Result().Cookies() {
		if cookie.Name == cookieName(s.origin) {
			t.Fatal("refused open exchange issued a session cookie")
		}
	}
}

func TestSettingsCredentialReadFailureIsNotRevocation(t *testing.T) {
	for _, definite := range []bool{false, true} {
		s, recovery, key, _ := registeredPreview(t)
		owner := softSignIn(t, s, key)
		path := filepath.Join(s.state, "passkeys.json")
		if definite {
			j := s.journal.(*approval.Journal)
			must(t, passkey.Reset(s.state, start, j.RecordLocal))
			expectStatus(t, sessionGet(s, recovery, "/settings"), http.StatusOK)
			expectStatus(t, sessionGet(s, owner, "/"), http.StatusUnauthorized)
		} else {
			must(t, os.Chmod(path, 0o640))
			expectStatus(t, sessionGet(s, recovery, "/settings"), http.StatusServiceUnavailable)
			expectStatus(t, sessionGet(s, owner, "/settings"), http.StatusServiceUnavailable)
			s = restartReview(s)
			expectStatus(t, sessionGet(s, owner, "/"), http.StatusServiceUnavailable)
			must(t, os.Chmod(path, 0o600))
			expectStatus(t, sessionGet(s, owner, "/settings"), http.StatusOK)
		}
		live, err := readSessionFile(s.state)
		must(t, err)
		if _, exists := live[sessionHash(owner.Value)]; exists == definite {
			t.Fatal("only a definite enrollment change should remove a session")
		}
	}
}

func TestRenewalLosesRaceWithRevocation(t *testing.T) {
	at := start
	s, _, key, _ := registeredPreviewAt(t, makeOrigin(t, approval.LocalOrigin, ""), func() time.Time { return at })
	cookie := softSignIn(t, s, key)
	at = at.Add(time.Minute)
	r := s.request("POST", "/approve", nil)
	r.AddCookie(cookie)
	rev, ok := s.beginSelection(r)
	if !ok {
		t.Fatal("no selection")
	}
	ready, resume, done := make(chan struct{}), make(chan struct{}), make(chan bool, 1)
	go func() {
		close(ready)
		<-resume // simulate the verified assertion finishing after sign-out
		w := httptest.NewRecorder()
		renewed := noteFixtureSessionAssertion(s, w, r, held{selection: rev, expires: at.Add(time.Minute)}, key.ID)
		done <- renewed || w.Header().Get("Set-Cookie") != ""
	}()
	<-ready
	w := request(s, sessionPost(s, cookie, "/sign-out", url.Values{"session": {"current"}, "csrf": {csrfToken(cookie.Value)}}))
	close(resume)
	expectStatus(t, w, http.StatusSeeOther)
	if <-done {
		t.Fatal("late renewal succeeded")
	}
	expectStatus(t, sessionGet(restartReview(s), cookie, "/"), http.StatusUnauthorized)
}

func TestConcurrentRevocationsDoNotLoseEitherChange(t *testing.T) {
	s, _ := site(t, false, nil)
	caller := signIn(t, s)
	targets := []*http.Cookie{signIn(t, s), signIn(t, s)}
	goNow := make(chan struct{})
	done := make(chan *httptest.ResponseRecorder, len(targets))
	for _, target := range targets {
		r := sessionPost(s, caller, "/sign-out", url.Values{
			"session": {sessionSelector(sessionHash(target.Value))}, "csrf": {csrfToken(caller.Value)},
		})
		go func() { <-goNow; done <- request(s, r) }()
	}
	close(goNow)
	for range targets {
		expectStatus(t, <-done, http.StatusSeeOther)
	}
	restarted := restartReview(s)
	for _, target := range targets {
		expectStatus(t, sessionGet(s, target, "/"), http.StatusUnauthorized)
		expectStatus(t, sessionGet(restarted, target, "/"), http.StatusUnauthorized)
	}
	if page := sessionGet(restarted, caller, "/settings"); page.Code != http.StatusOK || !strings.Contains(page.Body.String(), "this browser") {
		t.Fatal("the other revocations affected the caller")
	}
}
