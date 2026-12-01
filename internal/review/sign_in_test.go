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
	"github.com/CrossTerra/beacon/internal/webauthntest"
)

func signInOptions(t *testing.T, w *httptest.ResponseRecorder) (map[string]string, *http.Cookie) {
	t.Helper()
	_, raw, ok := strings.Cut(w.Body.String(), `id="sign-in-options">`)
	if !ok {
		t.Fatal("missing sign-in options")
	}
	raw, _, _ = strings.Cut(raw, "</script>")
	var opts map[string]string
	must(t, json.Unmarshal([]byte(raw), &opts))
	cookies := w.Result().Cookies()
	if len(cookies) != 1 {
		t.Fatal("missing browser binding")
	}
	return opts, cookies[0]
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
			cookies := w.Result().Cookies()
			if len(cookies) != 1 || w.Header().Get("Location") != path {
				t.Fatal("missing session or wrong return path")
			}
			cookie := cookies[0]
			if cookie.Value == openCookie.Value || cookie.Value == browser.Value {
				t.Fatal("session ID was not fresh")
			}
			want := *openCookie
			want.Value, want.Raw = cookie.Value, cookie.Raw
			if !reflect.DeepEqual(want, *cookie) {
				t.Fatal("cookie attributes differ from beacon open")
			}
			r := s.request("GET", path, nil)
			r.AddCookie(cookie)
			expectStatus(t, request(s, r), http.StatusOK)
			csrf := s.sessions.active[cookie.Value].csrf
			if csrf == "" || csrf == s.sessions.active[openCookie.Value].csrf {
				t.Fatal("session form token was not fresh")
			}
			windowForm(t, s, cookie, "/decline", url.Values{"id": {p.ID}}, http.StatusSeeOther)
			restarted := New(origin, s.journal, s.now)
			expectStatus(t, request(restarted, r), http.StatusUnauthorized)
			at = start.Add(sessionLife)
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
	for _, name := range []string{"origin", "rp id", "user verification", "user presence", "unknown credential", "signature", "count", "PRF field"} {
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
	_, same := signInOptions(t, request(s, r))
	if same.Value != browser.Value {
		t.Fatal("loading a second page changed the browser binding")
	}
	v := signInValues(t, key, opts["rpId"], s.origin.URL(), opts["nonce"], opts["challenge"], false)
	expectStatus(t, request(s, signInPost(s, another, v)), http.StatusUnauthorized)
	r = signInPost(s, browser, v)
	r.AddCookie(another)
	expectStatus(t, request(s, r), http.StatusUnauthorized)
	r = signInPost(s, browser, v)
	r.Header.Set("Origin", "http://localhost:7318")
	expectStatus(t, request(s, r), http.StatusForbidden)
	var wg sync.WaitGroup
	results := make(chan int, 2)
	for range 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			results <- request(s, signInPost(s, browser, v)).Code
		}()
	}
	wg.Wait()
	if a, b := <-results, <-results; !(a == 303 && b == 401 || a == 401 && b == 303) {
		t.Fatalf("same nonce used concurrently: %d and %d", a, b)
	}
	for range signInLimit - 4 {
		expectStatus(t, get(), http.StatusOK)
	}
	exp, expCookie := signInOptions(t, get())
	expired := signInValues(t, key, exp["rpId"], s.origin.URL(), exp["nonce"], exp["challenge"], false)
	at = at.Add(signInLife - time.Nanosecond)
	w := get()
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

func TestPasskeySignInIsSeparateFromAllApprovalKinds(t *testing.T) {
	s, sessionCookie, key, prf := registeredPreview(t)
	j := windowPreview(t, s)
	s.showWindows = true
	s.actions.Targets = []CredentialTarget{{Service: "github", Origin: "https://api.github.com", Account: "github:user:123"}}
	s.actions.Save = func(context.Context, string, keychain.Secret, keychain.Secret, []byte) error {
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
