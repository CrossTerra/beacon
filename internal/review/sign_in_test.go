package review

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/keychain"
	"github.com/CrossTerra/beacon/internal/passkey"
	"github.com/CrossTerra/beacon/internal/testfixture/webauthntest"
)

func signInOptions(t *testing.T, w *httptest.ResponseRecorder) (map[string]string, *http.Cookie) {
	t.Helper()
	opts := signInPageOptions(t, w)
	cookies := w.Result().Cookies()
	if len(cookies) != 1 {
		t.Fatal("missing browser binding")
	}
	return opts, cookies[0]
}

func signInPageOptions(t *testing.T, w *httptest.ResponseRecorder) map[string]string {
	t.Helper()
	_, raw, ok := strings.Cut(w.Body.String(), `id="sign-in-options">`)
	if !ok {
		t.Fatal("missing sign-in options")
	}
	raw, _, _ = strings.Cut(raw, "</script>")
	var opts map[string]string
	must(t, json.Unmarshal([]byte(raw), &opts))
	return opts
}

func signInValues(t *testing.T, key *webauthntest.Key, rp, origin, nonce, challenge string, bump bool) url.Values {
	t.Helper()
	ch, err := base64.RawURLEncoding.DecodeString(challenge)
	must(t, err)
	got, err := key.Assert(rp, origin, ch, bump)
	must(t, err)
	enc := base64.RawURLEncoding.EncodeToString
	return url.Values{"nonce": {nonce}, "credential_id": {enc(got.CredentialID)}, "client_data_json": {enc(got.ClientDataJSON)},
		"authenticator_data": {enc(got.AuthenticatorData)}, "signature": {enc(got.Signature)}}
}

func signInPost(s *Site, cookie *http.Cookie, v url.Values) *http.Request {
	r := s.request("POST", "/sign-in", strings.NewReader(v.Encode()))
	r.Header.Set("Origin", s.origin.URL())
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.AddCookie(cookie)
	return r
}

func TestPasskeySignInSessionAndReturnPath(t *testing.T) {
	for _, tail := range []bool{false, true} {
		origin := makeOrigin(t, approval.LocalOrigin, "")
		if tail {
			origin = makeOrigin(t, tailOrigin, login)
		}
		t.Run(origin.Host(), func(t *testing.T) {
			at := start
			s, openCookie, key, _ := registeredPreviewAt(t, origin, func() time.Time { return at })
			p := addPost(t, s)
			// Sign-in works with no vault on either the issuance or completion path.
			must(t, os.Remove(filepath.Join(s.state, "write-vault.json")))
			path := "/p/" + p.ID + "?next=https%3A%2F%2Faway.test"
			w := request(s, s.request("GET", path, nil))
			expectStatus(t, w, http.StatusUnauthorized)
			securityHeaders(t, w, tail)
			opts, browser := signInOptions(t, w)
			if opts["rpId"] != rpID(origin.Host()) || len(opts) != 4 || opts["id"] != base64.RawURLEncoding.EncodeToString(key.ID) {
				t.Fatal("unexpected options")
			}
			if browser.Name != s.signInCookieName() || !browser.HttpOnly || browser.Secure != tail || browser.Domain != "" ||
				browser.Path != "/" || browser.SameSite != http.SameSiteStrictMode || browser.MaxAge != 120 || !browser.Expires.Equal(at.Add(signInLife)) {
				t.Fatal("unexpected browser-binding cookie attributes")
			}
			v := signInValues(t, key, opts["rpId"], origin.URL(), opts["nonce"], opts["challenge"], !tail)
			w = request(s, signInPost(s, browser, v))
			expectStatus(t, w, http.StatusSeeOther)
			securityHeaders(t, w, tail)
			cookies := w.Result().Cookies()
			if len(cookies) != 2 || w.Header().Get("Location") != path {
				t.Fatal("missing session or wrong return path")
			}
			cleared, cookie := cookies[0], cookies[1]
			if cleared.Name != browser.Name || cleared.Value != "" || cleared.Domain != browser.Domain ||
				cleared.Path != browser.Path || cleared.Secure != browser.Secure || cleared.HttpOnly != browser.HttpOnly ||
				cleared.SameSite != browser.SameSite || cleared.MaxAge != -1 || !cleared.Expires.Before(at) {
				t.Fatal("sign-in binding cookie was not cleared")
			}
			if cookie.Value == openCookie.Value || cookie.Value == browser.Value {
				t.Fatal("session ID was not fresh")
			}
			want := *openCookie
			want.Value, want.Raw = cookie.Value, cookie.Raw
			want.MaxAge, want.Expires, want.RawExpires = int(passkeyLife.Seconds()), at.Add(passkeyLife), cookie.RawExpires
			if !reflect.DeepEqual(want, *cookie) {
				t.Fatal("cookie attributes differ from beacon open beyond value and lifetime")
			}
			r := s.request("GET", path, nil)
			r.AddCookie(cookie)
			expectStatus(t, request(s, r), http.StatusOK)
			csrf := csrfToken(cookie.Value)
			if csrf == "" || csrf == csrfToken(openCookie.Value) {
				t.Fatal("session form token was not fresh")
			}
			windowForm(t, s, cookie, "/decline", url.Values{"id": {p.ID}}, http.StatusSeeOther)
			restarted := New(origin, s.journal, s.now)
			restarted.SetState(s.state)
			expectStatus(t, request(restarted, r), http.StatusOK)
			at = start.Add(passkeyLife)
			expectStatus(t, request(s, r), http.StatusUnauthorized)
			creds, err := passkey.List(s.state)
			must(t, err)
			if creds[0].SignCount != key.SignCount {
				t.Fatal("count was not persisted")
			}
			if _, err := os.Stat(filepath.Join(s.state, "write-vault.json")); !os.IsNotExist(err) {
				t.Fatal("sign-in wrote a vault")
			}
		})
	}
	for _, path := range []string{"//away.test/path", "/%2faway.test", "/%5caway.test", "/%0d%0aLocation:evil", "/%2f%5caway.test"} {
		t.Run(path, func(t *testing.T) {
			s, _, key, _ := registeredPreview(t)
			opts, browser := signInOptions(t, request(s, s.request("GET", path, nil)))
			v := signInValues(t, key, opts["rpId"], s.origin.URL(), opts["nonce"], opts["challenge"], false)
			w := request(s, signInPost(s, browser, v))
			expectStatus(t, w, http.StatusSeeOther)
			if w.Header().Get("Location") != "/" {
				t.Fatal("accepted unsafe return path")
			}
		})
	}
}

func TestPasskeySignInRejectsInvalidAssertions(t *testing.T) {
	for _, name := range []string{"origin", "rp id", "user verification", "user presence", "unknown credential", "signature", "count", "PRF field", "cross-origin client data", "create client data"} {
		t.Run(name, func(t *testing.T) {
			s, _, key, _ := registeredPreview(t)
			opts, browser := signInOptions(t, request(s, s.request("GET", "/", nil)))
			rp, origin := opts["rpId"], s.origin.URL()
			status := http.StatusUnauthorized
			switch name {
			case "origin":
				origin = "http://localhost:7318"
			case "rp id":
				rp = "example.test"
			case "user verification":
				key.Flags(true, false)
			case "user presence":
				key.Flags(false, true)
			case "unknown credential":
				var err error
				key, err = webauthntest.Generate(webauthntest.AlgES256)
				must(t, err)
			case "count":
				must(t, passkey.NoteSignCount(s.state, key.ID, 1))
			case "PRF field":
				status = http.StatusBadRequest
			}
			v := signInValues(t, key, rp, origin, opts["nonce"], opts["challenge"], name == "count")
			if name == "signature" {
				v.Set("signature", "AQ")
			}
			if name == "PRF field" {
				v.Set("prf_output", "AQ")
			}
			if name == "cross-origin client data" || name == "create client data" {
				// Keep every other field valid and sign the changed client data.
				typ := "webauthn.get"
				if name == "create client data" {
					typ = "webauthn.create"
				}
				cd, err := json.Marshal(map[string]any{"type": typ, "origin": origin, "challenge": opts["challenge"], "crossOrigin": name == "cross-origin client data"})
				must(t, err)
				got, err := key.AssertClientData(rp, cd)
				must(t, err)
				v.Set("client_data_json", base64.RawURLEncoding.EncodeToString(cd))
				v.Set("authenticator_data", base64.RawURLEncoding.EncodeToString(got.AuthenticatorData))
				v.Set("signature", base64.RawURLEncoding.EncodeToString(got.Signature))
			}
			w := request(s, signInPost(s, browser, v))
			expectStatus(t, w, status)
			if len(w.Result().Cookies()) != 0 {
				t.Fatal("invalid assertion set a cookie")
			}
		})
	}
}

func TestPasskeySignInNonceAndRateLimit(t *testing.T) {
	at := start
	s, _, key, _ := registeredPreviewAt(t, makeOrigin(t, approval.LocalOrigin, ""), func() time.Time { return at })
	get := func() *httptest.ResponseRecorder { return request(s, s.request("GET", "/sign-in", nil)) }
	opts, browser := signInOptions(t, get())
	_, another := signInOptions(t, get())
	r := s.request("GET", "/favicon.ico", nil)
	r.Header.Set("Sec-Fetch-Mode", "no-cors")
	r.AddCookie(browser)
	if w := request(s, r); len(w.Result().Cookies()) != 0 || strings.Contains(w.Body.String(), "sign-in-options") {
		t.Fatal("a subresource request issued a challenge")
	}
	r = s.request("GET", "/sign-in", nil)
	r.AddCookie(browser)
	w := request(s, r)
	if !reflect.DeepEqual(opts, signInPageOptions(t, w)) || len(w.Result().Cookies()) != 0 {
		t.Fatal("loading a second page changed the challenge or renewed the cookie")
	}
	v := signInValues(t, key, opts["rpId"], s.origin.URL(), opts["nonce"], opts["challenge"], false)
	expectStatus(t, request(s, signInPost(s, another, v)), http.StatusUnauthorized)
	r = signInPost(s, browser, v)
	r.AddCookie(another)
	expectStatus(t, request(s, r), http.StatusUnauthorized)
	r = signInPost(s, browser, v)
	r.Header.Set("Origin", "http://localhost:7318")
	expectStatus(t, request(s, r), http.StatusForbidden)
	const contenders = 64
	var ready sync.WaitGroup
	ready.Add(contenders)
	release := make(chan struct{})
	results := make(chan *httptest.ResponseRecorder, contenders)
	for range contenders {
		go func() {
			r := signInPost(s, browser, v)
			ready.Done()
			<-release
			results <- request(s, r)
		}()
	}
	ready.Wait()
	close(release)
	succeeded, refused, newSessions := 0, 0, 0
	for range contenders {
		w := <-results
		switch w.Code {
		case http.StatusSeeOther:
			succeeded++
		case http.StatusUnauthorized:
			refused++
		}
		for _, c := range w.Result().Cookies() {
			if c.Name == cookieName(s.origin) {
				newSessions++
			}
		}
	}
	if succeeded != 1 || refused != contenders-1 || newSessions != 1 || len(s.sessions.active) != 2 {
		t.Fatalf("concurrent submissions: %d accepted, %d refused, %d new cookies, %d stored sessions including beacon open", succeeded, refused, newSessions, len(s.sessions.active))
	}
	for range signInLimit - 3 {
		expectStatus(t, get(), http.StatusOK)
	}
	exp, expCookie := signInOptions(t, get())
	expired := signInValues(t, key, exp["rpId"], s.origin.URL(), exp["nonce"], exp["challenge"], false)
	at = at.Add(signInLife - time.Nanosecond)
	w = get()
	expectStatus(t, w, http.StatusTooManyRequests)
	if len(w.Result().Cookies()) != 0 || w.Header().Get("Retry-After") == "" || !strings.Contains(w.Body.String(), "beacon open") {
		t.Fatal("missing throttle or fallback")
	}
	at = at.Add(time.Nanosecond)
	expectStatus(t, request(s, signInPost(s, expCookie, expired)), http.StatusUnauthorized)
	expectStatus(t, get(), http.StatusOK)
	// An invalid signature consumes the nonce, even if the next signature is correct.
	opts, browser = signInOptions(t, get())
	v = signInValues(t, key, opts["rpId"], s.origin.URL(), opts["nonce"], opts["challenge"], false)
	sig := v.Get("signature")
	v.Set("signature", "AQ")
	expectStatus(t, request(s, signInPost(s, browser, v)), http.StatusUnauthorized)
	v.Set("signature", sig)
	expectStatus(t, request(s, signInPost(s, browser, v)), http.StatusUnauthorized)
}

func TestPasskeySignInChallengeRequiresTopLevelSameOriginOrDirectVisit(t *testing.T) {
	s, _, key, _ := registeredPreviewAt(t, makeOrigin(t, tailOrigin, login), func() time.Time { return start })
	navigate := func(site, dest string) *httptest.ResponseRecorder {
		r := s.request("GET", "/?fixture=return", nil)
		r.Header.Set("Sec-Fetch-Mode", "navigate")
		r.Header.Set("Sec-Fetch-Site", site)
		r.Header.Set("Sec-Fetch-Dest", dest)
		return request(s, r)
	}
	for _, tc := range []struct{ site, dest string }{
		{"cross-site", "iframe"}, {"cross-site", "document"}, {"same-site", "document"}, {"same-origin", "iframe"},
	} {
		t.Run(tc.site+"/"+tc.dest, func(t *testing.T) {
			w := navigate(tc.site, tc.dest)
			expectStatus(t, w, http.StatusUnauthorized)
			securityHeaders(t, w, true)
			if page := w.Body.String(); !strings.Contains(page, `<a href="/?fixture=return">Continue</a>`) ||
				strings.Contains(page, "sign-in-options") || len(w.Result().Cookies()) != 0 || len(s.signIns) != 0 {
				t.Fatal("blocked navigation issued a challenge or omitted Continue")
			}
		})
	}
	for range 25 {
		expectStatus(t, navigate("cross-site", "document"), http.StatusUnauthorized)
	}
	for _, site := range []string{"none", "same-origin"} {
		w := navigate(site, "document")
		expectStatus(t, w, http.StatusUnauthorized)
		opts, browser := signInOptions(t, w)
		v := signInValues(t, key, opts["rpId"], s.origin.URL(), opts["nonce"], opts["challenge"], false)
		expectStatus(t, request(s, signInPost(s, browser, v)), http.StatusSeeOther)
	}
	if len(s.signIns) != 2 {
		t.Fatal("blocked navigations consumed a slot")
	}
}

func TestPasskeySignInReloadReusesChallengeWithoutRenewing(t *testing.T) {
	at := start
	s, _, key, _ := registeredPreviewAt(t, makeOrigin(t, approval.LocalOrigin, ""), func() time.Time { return at })
	get := func(cookie *http.Cookie) *httptest.ResponseRecorder {
		r := s.request("GET", "/?fixture=original", nil)
		if cookie != nil {
			r.AddCookie(cookie)
		}
		return request(s, r)
	}
	opts, browser := signInOptions(t, get(nil))
	at = start.Add(time.Minute)
	checkReload := func() {
		t.Helper()
		w := get(browser)
		expectStatus(t, w, http.StatusUnauthorized)
		if !reflect.DeepEqual(opts, signInPageOptions(t, w)) || len(w.Result().Cookies()) != 0 ||
			!s.signIns[opts["nonce"]].expires.Equal(start.Add(signInLife)) {
			t.Fatal("reload replaced or renewed the challenge or its cookie")
		}
	}
	for range 25 {
		checkReload()
	}
	if len(s.signIns) != 1 {
		t.Fatal("reloads used more than one slot")
	}
	for range signInLimit - 1 {
		expectStatus(t, get(nil), http.StatusUnauthorized)
	}
	// A full budget still serves the existing challenge without reading enrollment.
	s.SetState(filepath.Join(privateTempDir(t), "absent"))
	expectStatus(t, get(nil), http.StatusTooManyRequests)
	checkReload()
	at = start.Add(signInLife)
	v := signInValues(t, key, opts["rpId"], s.origin.URL(), opts["nonce"], opts["challenge"], false)
	expectStatus(t, request(s, signInPost(s, browser, v)), http.StatusUnauthorized)
}

func TestPasskeySignInDoesNotIssueAfterShutdown(t *testing.T) {
	s, _, key, _ := registeredPreview(t)
	opts, browser := signInOptions(t, request(s, s.request("GET", "/", nil)))
	s.CloseChallenges()
	for _, cookie := range []*http.Cookie{nil, browser} {
		r := s.request("GET", "/sign-in", nil)
		if cookie != nil {
			r.AddCookie(cookie)
		}
		w := request(s, r)
		expectStatus(t, w, http.StatusServiceUnavailable)
		securityHeaders(t, w, false)
		if strings.Contains(w.Body.String(), "sign-in-options") || len(w.Result().Cookies()) != 0 || len(s.signIns) != 1 {
			t.Fatal("shutdown published a challenge")
		}
	}
	v := signInValues(t, key, opts["rpId"], s.origin.URL(), opts["nonce"], opts["challenge"], false)
	expectStatus(t, request(s, signInPost(s, browser, v)), http.StatusUnauthorized)
}

func TestPasskeySignInIsSeparateFromAllApprovalKinds(t *testing.T) {
	s, sessionCookie, key, prf := registeredPreview(t)
	j := windowPreview(t, s)
	s.actions.Targets = []CredentialTarget{{Service: "github", Origin: "https://api.github.com", Account: "github:user:123"}}
	s.actions.Save = func(context.Context, DispatchTurn, string, keychain.Secret, keychain.Secret, []byte) error {
		t.Fatal("settings save reached")
		return nil
	}
	p, q := windowMerge(t, j), windowMerge(t, j)
	for _, tc := range []struct {
		name, prepare, consume string
		values                 url.Values
	}{
		{"approve", "/freeze", "/approve", url.Values{"id": {p.ID}}},
		{"batch", "/freeze", "/approve", url.Values{"id": {p.ID, q.ID}}},
		{"approve_all", "/window/prepare", "/window/approve", nil},
		{"settings", "/settings/begin", "/settings/save", url.Values{"service": {"github"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			approval := ceremonyOptions(t, windowForm(t, s, sessionCookie, tc.prepare, tc.values, http.StatusOK))
			signIn, browser := signInOptions(t, request(s, s.request("GET", "/sign-in", nil)))
			// Test both a foreign nonce and a foreign signature with the right nonce.
			for _, nonce := range []string{approval.Nonce, signIn["nonce"]} {
				v := signInValues(t, key, signIn["rpId"], s.origin.URL(), nonce, approval.Challenge, false)
				expectStatus(t, request(s, signInPost(s, browser, v)), http.StatusUnauthorized)
			}
			postAssertion(t, s, sessionCookie, key, prf, tc.consume, signIn["nonce"], signIn["challenge"], http.StatusConflict)
			postAssertion(t, s, sessionCookie, key, prf, tc.consume, approval.Nonce, signIn["challenge"], http.StatusUnauthorized)
		})
	}
}

func TestPasskeySignInPagesAndAccessChecks(t *testing.T) {
	s, _ := site(t, false, nil)
	w := request(s, s.request("GET", "/", nil))
	expectStatus(t, w, http.StatusUnauthorized)
	if body := w.Body.String(); !strings.Contains(body, "No passkey is enrolled") || !strings.Contains(body, `href="/passkeys/new"`) ||
		strings.Contains(body, "sign-in-go") || !strings.Contains(body, "beacon open") || len(w.Result().Cookies()) != 0 {
		t.Fatal("wrong setup page")
	}
	tail, _, _, _ := registeredPreviewAt(t, makeOrigin(t, tailOrigin, login), func() time.Time { return start })
	for _, method := range []string{"GET", "POST"} {
		for _, modify := range []func(*http.Request){
			func(r *http.Request) { r.Host = "other.test" },
			func(r *http.Request) { r.Header.Del(tailLogin) },
			func(r *http.Request) { r.Header.Set(tailLogin, "other@example.test") },
			func(r *http.Request) { r.RemoteAddr = "192.0.2.1:40000" },
		} {
			r := tail.request(method, "/sign-in", nil)
			modify(r)
			w := request(tail, r)
			expectStatus(t, w, http.StatusForbidden)
			if len(w.Result().Cookies()) != 0 || strings.Contains(w.Body.String(), "Sign in") {
				t.Fatal("admission checks reached sign-in")
			}
		}
	}
	w = request(tail, tail.request("GET", "/sign-in", nil))
	expectStatus(t, w, http.StatusOK)
	securityHeaders(t, w, true)
	if body := w.Body.String(); !strings.Contains(body, `src="/static/sign-in.js"`) || !strings.Contains(body, "Passkey sign-in is unavailable in this browser.") ||
		!strings.Contains(body, `type="button" hidden>Sign in with passkey`) || !strings.Contains(body, "beacon open") {
		t.Fatal("wrong sign-in page")
	}
	w = request(tail, tail.request("GET", "/static/sign-in.js", nil))
	expectStatus(t, w, http.StatusOK)
	securityHeaders(t, w, true)
	if w.Header().Get("Content-Type") != "text/javascript; charset=utf-8" {
		t.Fatal("wrong script content type")
	}
}
