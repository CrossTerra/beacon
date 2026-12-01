package review

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/webauthntest"
)

func restartReview(s *Site) *Site {
	next := New(s.origin, s.journal, s.now)
	next.SetState(s.state)
	next.SetActions(s.actions)
	return next
}

func sessionGet(s *Site, cookie *http.Cookie, path string) *httptest.ResponseRecorder {
	r := s.request("GET", path, nil)
	r.AddCookie(cookie)
	return request(s, r)
}

func sessionPost(s *Site, cookie *http.Cookie, path string, form url.Values) *http.Request {
	r := s.request("POST", path, strings.NewReader(form.Encode()))
	r.Header.Set("Origin", s.origin.URL())
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.AddCookie(cookie)
	return r
}

func softSignIn(t *testing.T, s *Site, key *webauthntest.Key) *http.Cookie {
	t.Helper()
	opts, browser := signInOptions(t, request(s, s.request("GET", "/sign-in", nil)))
	vals := signInValues(t, key, opts["rpId"], s.origin.URL(), opts["nonce"], opts["challenge"], true)
	w := request(s, signInPost(s, browser, vals))
	expectStatus(t, w, http.StatusSeeOther)
	return w.Result().Cookies()[1]
}

func TestSessionStoreRestartAndExpiry(t *testing.T) {
	at := start
	s, openCookie, key, _ := registeredPreviewAt(t, makeOrigin(t, approval.LocalOrigin, ""), func() time.Time { return at })
	passCookie := softSignIn(t, s, key)
	p := addPost(t, s)
	page := sessionGet(s, passCookie, "/settings")
	expectStatus(t, page, http.StatusOK)
	match := regexp.MustCompile(`name="csrf" value="([^"]+)"`).FindStringSubmatch(page.Body.String())
	if len(match) != 2 {
		t.Fatal("no form token in settings")
	}
	file := filepath.Join(s.state, sessionsFile)
	body, err := os.ReadFile(file)
	must(t, err)
	info, err := os.Stat(file)
	must(t, err)
	if info.Mode() != 0o600 {
		t.Fatal("session file is not private")
	}
	var stored sessionFile
	must(t, json.Unmarshal(body, &stored))
	if len(stored.Entries) != 2 {
		t.Fatal("expected two records")
	}
	for _, c := range []*http.Cookie{openCookie, passCookie} {
		if bytes.Contains(body, []byte(c.Value)) || bytes.Contains(body, rawToken(c.Value)) ||
			bytes.Contains(body, []byte(csrfToken(c.Value))) || bytes.Contains(body, rawToken(csrfToken(c.Value))) {
			t.Fatal("session or form token persisted")
		}
	}
	restarted := restartReview(s)
	expectStatus(t, sessionGet(restarted, passCookie, "/settings"), http.StatusOK)
	expectStatus(t, request(restarted, sessionPost(restarted, passCookie, "/decline", url.Values{
		"id": {p.ID}, "csrf": {match[1]},
	})), http.StatusSeeOther)
	for _, value := range []string{token(), sessionHash(passCookie.Value)} {
		forged := *passCookie
		forged.Value = value
		expectStatus(t, sessionGet(restarted, &forged, "/settings"), http.StatusUnauthorized)
	}
	at = start.Add(sessionLife)
	expectStatus(t, sessionGet(restarted, openCookie, "/"), http.StatusUnauthorized)
	live, err := readSessionFile(s.state)
	must(t, err)
	if len(live) != 1 || live[sessionHash(passCookie.Value)].Kind != viaPasskey {
		t.Fatal("expired open session was not pruned")
	}
	at = start.Add(passkeyLife)
	expectStatus(t, sessionGet(restartReview(restarted), passCookie, "/"), http.StatusUnauthorized)
	live, err = readSessionFile(s.state)
	must(t, err)
	if len(live) != 0 {
		t.Fatal("expired passkey session was not pruned at startup")
	}
}

func TestSessionAssertionRenewsOnlyPasskeySession(t *testing.T) {
	at := start
	s, openCookie, key, prf := registeredPreviewAt(t, makeOrigin(t, approval.LocalOrigin, ""), func() time.Time { return at })
	passCookie := softSignIn(t, s, key)
	assert := func(cookie *http.Cookie, prf []byte, status int) *httptest.ResponseRecorder {
		p, err := s.journal.(*approval.Journal).Add(approval.Request{Type: approval.Post, Agent: "fixture", Reason: "Fixture.", Params: approval.Object{
			"workspace": "T1", "channel": "C1", "thread_ts": nil, "text": "Fixture.",
		}}, approval.PeerLabel{}, at)
		must(t, err)
		page := windowForm(t, s, cookie, "/freeze", url.Values{"id": {p.ID}}, http.StatusOK)
		opts := ceremonyOptions(t, page)
		vals := signInValues(t, key, s.signInRP().ID, s.origin.URL(), opts.Nonce, opts.Challenge, true)
		vals.Set("csrf", csrfToken(cookie.Value))
		vals.Set("prf_output", base64.RawURLEncoding.EncodeToString(prf))
		w := request(s, sessionPost(s, cookie, "/approve", vals))
		expectStatus(t, w, status)
		return w
	}
	at = start.Add(time.Hour)
	if len(assert(openCookie, prf, http.StatusOK).Result().Cookies()) != 0 {
		t.Fatal("approval reissued open cookie")
	}
	at = start.Add(sessionLife)
	expectStatus(t, sessionGet(s, openCookie, "/"), http.StatusUnauthorized)
	at = start.Add(29 * 24 * time.Hour)
	cookies := assert(passCookie, prf, http.StatusOK).Result().Cookies()
	if len(cookies) != 1 || cookies[0].Value != passCookie.Value || !cookies[0].Expires.Equal(at.Add(passkeyLife)) {
		t.Fatal("approval did not extend the browser cookie")
	}
	at = start.Add(passkeyLife)
	expectStatus(t, sessionGet(restartReview(s), passCookie, "/"), http.StatusOK)
	at = cookies[0].Expires
	expectStatus(t, sessionGet(s, passCookie, "/"), http.StatusUnauthorized)
}

func TestSessionSignOutAndSettingsLabels(t *testing.T) {
	s, _ := site(t, false, nil)
	open := func(ua string) *http.Cookie {
		r := s.request("GET", "/open?code="+code(t, s), nil)
		r.Header.Set("User-Agent", ua)
		w := request(s, r)
		expectStatus(t, w, http.StatusSeeOther)
		return w.Result().Cookies()[0]
	}
	current := open("iPhone Version/18.0 Safari/1 RawUA-SECRET")
	other := open("Chrome/22 RawUA-OTHER")
	third, fourth := open("RawUA-THIRD"), open("Edg/25 RawUA-FOURTH")
	page := sessionGet(s, current, "/settings").Body.String()
	for _, label := range []string{"Safari on iPhone", "Chrome", "Other browser", "Edge", "beacon open", "Last used:", "Signed in:", "Sign out everywhere else"} {
		if !strings.Contains(page, label) {
			t.Errorf("missing Settings text %q", label)
		}
	}
	body, err := os.ReadFile(filepath.Join(s.state, sessionsFile))
	must(t, err)
	if strings.Contains(page, "RawUA-") || bytes.Contains(body, []byte("RawUA-")) {
		t.Fatal("raw user agent leaked")
	}
	csrf := csrfToken(current.Value)
	end := func(browser *http.Cookie, selector, formToken string, status int) *httptest.ResponseRecorder {
		w := request(s, sessionPost(s, browser, "/sign-out", url.Values{"session": {selector}, "csrf": {formToken}}))
		expectStatus(t, w, status)
		return w
	}
	selector := sessionSelector(sessionHash(other.Value))
	if !strings.Contains(page, selector) {
		t.Fatal("target missing from settings form")
	}
	end(current, selector, csrfToken(other.Value), http.StatusForbidden)
	expectStatus(t, sessionGet(s, other, "/"), http.StatusOK)
	end(current, selector, csrf, http.StatusSeeOther)
	expectStatus(t, sessionGet(s, other, "/"), http.StatusUnauthorized)
	s = restartReview(s)
	expectStatus(t, sessionGet(s, other, "/"), http.StatusUnauthorized)
	end(current, "others", csrf, http.StatusSeeOther)
	for _, site := range []*Site{s, restartReview(s)} {
		for _, cookie := range []*http.Cookie{third, fourth} {
			expectStatus(t, sessionGet(site, cookie, "/"), http.StatusUnauthorized)
		}
		expectStatus(t, sessionGet(site, current, "/"), http.StatusOK)
	}
	cleared := end(current, "current", csrf, http.StatusSeeOther).Result().Cookies()
	if len(cleared) != 1 || cleared[0].MaxAge != -1 || cleared[0].Name != current.Name {
		t.Fatal("sign-out did not delete the cookie")
	}
	for _, site := range []*Site{s, restartReview(s)} {
		expectStatus(t, sessionGet(site, current, "/"), http.StatusUnauthorized)
	}
}

func TestSessionFileRefusedWhole(t *testing.T) {
	for _, kind := range []string{"corrupt tail", "unknown field", "oversized", "wrong mode", "wrong owner"} {
		t.Run(kind, func(t *testing.T) {
			s, _ := site(t, false, nil)
			cookie := signIn(t, s)
			path := filepath.Join(s.state, sessionsFile)
			good, err := os.ReadFile(path)
			must(t, err)
			switch kind {
			case "corrupt tail":
				must(t, os.WriteFile(path, append(good, 'x'), 0o600))
			case "unknown field":
				must(t, os.WriteFile(path, bytes.Replace(good, []byte(`"kind"`), []byte(`"garbage"`), 1), 0o600))
			case "oversized":
				must(t, os.WriteFile(path, append(good, bytes.Repeat([]byte{' '}, maxSessionFile)...), 0o600))
			case "wrong mode":
				must(t, os.Chmod(path, 0o640))
			case "wrong owner":
				uid := 65534
				if uid == os.Getuid() {
					uid = 0
				}
				if err := os.Chown(path, uid, -1); errors.Is(err, os.ErrPermission) {
					t.Skip("changing fixture owner needs privilege")
				} else {
					must(t, err)
				}
			}
			next := New(s.origin, s.journal, s.now)
			var log bytes.Buffer
			next.SetDiagnostics(&log)
			next.SetState(s.state)
			expectStatus(t, sessionGet(next, cookie, "/"), http.StatusUnauthorized)
			if len(next.sessions.active) != 0 || log.String() != "review_sessions_invalid\n" {
				t.Fatal("bad store did not fail closed with one fixed event")
			}
		})
	}
}

func TestSessionCapEvictsLeastRecentlyUsed(t *testing.T) {
	at := start
	s, _ := site(t, false, func() time.Time { return at })
	first, second := signIn(t, s), signIn(t, s)
	// Make the first-issued cookie newer than the second, even on disk.
	at = at.Add(time.Minute)
	expectStatus(t, sessionGet(s, first, "/"), http.StatusOK)
	for i := 1; i < maxSessions; i++ {
		at = at.Add(time.Second)
		signIn(t, s)
	}
	live, err := readSessionFile(s.state)
	must(t, err)
	if len(live) != maxSessions {
		t.Fatal("store cap not enforced")
	}
	restarted := restartReview(s)
	expectStatus(t, sessionGet(restarted, first, "/"), http.StatusOK)
	expectStatus(t, sessionGet(restarted, second, "/"), http.StatusUnauthorized)
}

func TestSessionRevocationWriteFailure(t *testing.T) {
	s, _ := site(t, false, nil)
	caller, target := signIn(t, s), signIn(t, s)
	// The private atomic writer refuses the changed mode. Unlink must still
	// make the fail-closed fallback durable, including for other browsers.
	path := filepath.Join(s.state, sessionsFile)
	must(t, os.Chmod(path, 0o640))
	var log bytes.Buffer
	s.SetDiagnostics(&log)
	windowForm(t, s, caller, "/sign-out", url.Values{"session": {sessionSelector(sessionHash(target.Value))}}, http.StatusSeeOther)
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) || log.String() != "review_sessions_write_failed\n" {
		t.Fatal("failed revocation did not durably fail closed")
	}
	for _, site := range []*Site{s, restartReview(s)} {
		for _, c := range []*http.Cookie{caller, target} {
			expectStatus(t, sessionGet(site, c, "/"), http.StatusUnauthorized)
		}
	}
}

func TestSessionRevocationWithoutDurableWriteIsNotAcknowledged(t *testing.T) {
	s, _ := site(t, false, nil)
	cookie := signIn(t, s)
	path := filepath.Join(s.state, sessionsFile)
	must(t, os.Remove(path))
	must(t, os.Mkdir(path, 0o700)) // neither the atomic writer nor unlink can replace a directory
	windowForm(t, s, cookie, "/sign-out", url.Values{"session": {"current"}}, http.StatusServiceUnavailable)
	expectStatus(t, sessionGet(s, cookie, "/"), http.StatusUnauthorized)
	expectStatus(t, sessionGet(restartReview(s), cookie, "/"), http.StatusUnauthorized)
}

func TestSessionRevocationRacesFreeze(t *testing.T) {
	s, cookie, _, _ := registeredPreview(t)
	p := addPost(t, s)
	entered, release := make(chan struct{}), make(chan struct{})
	s.SetResolver(func(approval.Proposal) (approval.Binding, error) {
		close(entered)
		<-release
		return approval.Binding{Origin: "https://slack.com", Account: "slack:user:U1", Destination: approval.Object{
			"workspace": "T1", "channel": "C1", "thread_ts": nil,
		}}, nil
	})
	r := sessionPost(s, cookie, "/freeze", url.Values{"id": {p.ID}, "csrf": {csrfToken(cookie.Value)}})
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() { done <- request(s, r) }()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		close(release)
		t.Fatal("freeze did not reach resolution")
	}
	w := request(s, sessionPost(s, cookie, "/sign-out", url.Values{"session": {"current"}, "csrf": {csrfToken(cookie.Value)}}))
	close(release)
	expectStatus(t, w, http.StatusSeeOther)
	frozen := <-done
	expectStatus(t, frozen, http.StatusConflict)
	if strings.Contains(frozen.Body.String(), `id="ceremony"`) || len(s.held) != 0 {
		t.Fatal("racing freeze issued a challenge after revocation")
	}
}

func TestSessionOriginAndCredentialBinding(t *testing.T) {
	s, openCookie, key, _ := registeredPreview(t)
	passCookie := softSignIn(t, s, key)
	body, err := os.ReadFile(filepath.Join(s.state, "passkeys.json"))
	must(t, err)
	replacement, err := webauthntest.Generate(webauthntest.AlgES256)
	must(t, err)
	enc := base64.StdEncoding.EncodeToString
	mutated := bytes.Replace(body, []byte(enc(key.ID)), []byte(enc(replacement.ID)), 1)
	if bytes.Equal(body, mutated) {
		t.Fatal("fixture credential ID missing")
	}
	must(t, approval.WritePrivate(filepath.Join(s.state, "passkeys.json"), mutated))
	expectStatus(t, sessionGet(s, passCookie, "/"), http.StatusUnauthorized)
	expectStatus(t, sessionGet(s, openCookie, "/"), http.StatusOK)
	changed := New(makeOrigin(t, tailOrigin, login), s.journal, s.now)
	changed.SetState(s.state)
	for _, c := range []*http.Cookie{openCookie, passCookie} {
		reforge := *c
		reforge.Name = cookieName(changed.origin)
		expectStatus(t, sessionGet(changed, &reforge, "/"), http.StatusUnauthorized)
	}
	live, err := readSessionFile(s.state)
	must(t, err)
	if len(live) != 0 {
		t.Fatal("old origin sessions were not pruned")
	}
}

func TestSessionSecurityChecksPrecedeSignOut(t *testing.T) {
	s, _ := site(t, true, nil)
	cookie := signIn(t, s)
	form := url.Values{"session": {"current"}, "csrf": {csrfToken(cookie.Value)}}
	for _, alter := range []func(*http.Request){
		func(r *http.Request) { r.RemoteAddr = "192.0.2.2:55555" },
		func(r *http.Request) { r.Host = "wrong.test" },
		func(r *http.Request) { r.Header.Del(tailLogin) },
		func(r *http.Request) { r.Header.Set("Origin", "https://wrong.test") },
	} {
		r := sessionPost(s, cookie, "/sign-out", form)
		alter(r)
		expectStatus(t, request(s, r), http.StatusForbidden)
		expectStatus(t, sessionGet(s, cookie, "/"), http.StatusOK)
	}
}
