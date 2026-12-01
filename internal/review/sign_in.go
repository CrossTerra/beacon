package review

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"html/template"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/CrossTerra/beacon/internal/passkey"
	"github.com/CrossTerra/beacon/internal/webauthn"
)

const (
	signInLife  = 2 * time.Minute
	signInLimit = 20 // per site in a rolling signInLife, across all cookies and peers
)

type signInChallenge struct {
	browser, path         string
	challenge, credential []byte
	expires               time.Time
}

type signInPage struct {
	Options                    template.JS
	BadLink, NoPasskey, Failed bool
	Unavailable, Limited       bool
}

func (s *Site) signInCookieName() string {
	if s.origin.Secure() {
		return "__Host-beacon-sign-in"
	}
	return cookieName(s.origin) + "_sign_in"
}

func (s *Site) signInBrowser(r *http.Request) string {
	cookies := r.CookiesNamed(s.signInCookieName())
	if len(cookies) != 1 || len(cookies[0].Value) != base64.RawURLEncoding.EncodedLen(tokenBytes) {
		return ""
	}
	return cookies[0].Value
}

// Keep the original path and query (e.g. the feed cursor), not an authority,
// fragment, or caller-supplied return URL. Check decoded and escaped paths.
func signInPath(u *url.URL) string {
	path := u.RequestURI()
	if u.IsAbs() || u.Host != "" || u.Opaque != "" || !strings.HasPrefix(path, "/") ||
		strings.HasPrefix(path, "//") || strings.HasPrefix(u.Path, "//") || strings.Contains(u.Path, `\`) ||
		strings.IndexFunc(u.Path, unicode.IsControl) >= 0 || len(path) > 4096 ||
		strings.IndexFunc(path, func(r rune) bool { return r < '!' || r > '~' || r == '#' || r == '\\' }) >= 0 {
		return "/"
	}
	return path
}

func (s *Site) signInRP() webauthn.RelyingParty {
	return webauthn.RelyingParty{ID: rpID(s.origin.Host()), Origin: s.origin.URL()}
}

func (s *Site) showSignIn(w http.ResponseWriter, r *http.Request, status int, path string, badLink bool) {
	page := signInPage{BadLink: badLink}
	if r.Method == http.MethodHead {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(status)
		return
	}
	// Don't issue a challenge or replace the browser cookie on an image load,
	// preflight, or other subresource request. Older browsers may omit this header.
	if mode := r.Header.Get("Sec-Fetch-Mode"); mode != "" && mode != "navigate" {
		page.Unavailable = true
		render(w, "sign-in", status, page)
		return
	}
	j, ok := s.journal.(interface{ ID() string })
	if !ok || s.state == "" {
		page.Unavailable = true
		render(w, "sign-in", status, page)
		return
	}
	rp := s.signInRP()
	cred, err := passkey.SignInCredential(s.state, rp)
	if err != nil {
		page.NoPasskey = errors.Is(err, passkey.ErrNotEnrolled)
		page.Unavailable = !page.NoPasskey
		render(w, "sign-in", status, page)
		return
	}
	var nonce [tokenBytes]byte
	rand.Read(nonce[:])
	challenge, err := passkey.SignInChallenge(rp.Origin, j.ID(), nonce[:])
	if err != nil {
		http.Error(w, "passkey sign-in unavailable", http.StatusInternalServerError)
		return
	}
	encode := base64.RawURLEncoding.EncodeToString
	nonceKey := encode(nonce[:])
	options, err := json.Marshal(map[string]string{
		"challenge": encode(challenge), "rpId": rp.ID, "id": encode(cred.ID), "nonce": nonceKey,
	})
	if err != nil {
		http.Error(w, "passkey sign-in unavailable", http.StatusInternalServerError)
		return
	}
	at := s.now()
	item := signInChallenge{path: path, challenge: challenge, credential: cred.ID, expires: at.Add(signInLife)}
	browser, result := s.issueSignIn(at, nonceKey, s.signInBrowser(r), item)
	switch result {
	case http.StatusOK:
		http.SetCookie(w, &http.Cookie{Name: s.signInCookieName(), Value: browser, Path: "/", HttpOnly: true,
			SameSite: http.SameSiteStrictMode, Secure: s.origin.Secure(), MaxAge: int(signInLife.Seconds()), Expires: item.expires})
		page.Options = template.JS(options)
	case http.StatusTooManyRequests:
		if !badLink {
			status = http.StatusTooManyRequests
		}
		page.Limited = true
		w.Header().Set("Retry-After", strconv.Itoa(int(signInLife.Seconds())))
	default:
		status, page.Unavailable = http.StatusServiceUnavailable, true
	}
	render(w, "sign-in", status, page)
}

func (s *Site) issueSignIn(at time.Time, nonce, cookie string, item signInChallenge) (string, int) {
	s.sessions.mu.Lock()
	defer s.sessions.mu.Unlock()
	if s.closing {
		return "", http.StatusServiceUnavailable
	}
	for key, previous := range s.signIns {
		if !at.Before(previous.expires) {
			delete(s.signIns, key)
		} else if subtle.ConstantTimeCompare([]byte(previous.browser), []byte(cookie)) == 1 {
			item.browser = previous.browser // reuse only a value the server issued
		}
	}
	if len(s.signIns) >= signInLimit {
		return "", http.StatusTooManyRequests
	}
	if item.browser == "" {
		item.browser = token()
	}
	if s.signIns == nil {
		s.signIns = make(map[string]signInChallenge)
	}
	s.signIns[nonce] = item
	return item.browser, http.StatusOK
}

func (s *Site) takeSignIn(nonce, browser string) (signInChallenge, bool) {
	s.sessions.mu.Lock()
	defer s.sessions.mu.Unlock()
	item := s.signIns[nonce]
	if s.closing || item.challenge == nil || !s.now().Before(item.expires) ||
		subtle.ConstantTimeCompare([]byte(item.browser), []byte(browser)) != 1 {
		return signInChallenge{}, false
	}
	// Consume before verifying, but keep the rate-limit slot until it expires.
	s.signIns[nonce] = signInChallenge{browser: item.browser, expires: item.expires}
	return item, true
}

func (s *Site) finishSignIn(w http.ResponseWriter, r *http.Request) {
	if !s.allowOrigin(r) {
		http.Error(w, "sign-in refused", http.StatusForbidden)
		return
	}
	browser := s.signInBrowser(r)
	if browser == "" {
		render(w, "sign-in", http.StatusUnauthorized, signInPage{Failed: true})
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 40<<10)
	if r.URL.RawQuery != "" || r.ParseForm() != nil || len(r.PostForm) != 5 {
		http.Error(w, "sign-in refused", http.StatusBadRequest)
		return
	}
	fields := [...]string{"nonce", "credential_id", "client_data_json", "authenticator_data", "signature"}
	for _, field := range fields {
		if values := r.PostForm[field]; len(values) != 1 || values[0] == "" {
			http.Error(w, "sign-in refused", http.StatusBadRequest)
			return
		}
	}
	item, ok := s.takeSignIn(r.PostForm.Get("nonce"), browser)
	if !ok || !s.verifySignIn(r, item) {
		render(w, "sign-in", http.StatusUnauthorized, signInPage{Failed: true})
		return
	}
	s.sessions.mu.Lock()
	at := s.now()
	var id string
	if !s.closing && at.Before(item.expires) {
		id, _ = s.sessions.createLocked(at)
	}
	s.sessions.mu.Unlock()
	if id == "" {
		render(w, "sign-in", http.StatusServiceUnavailable, signInPage{Failed: true})
		return
	}
	s.redirectSession(w, id, item.path, at)
}

// Sign-in stops at signature and sign-count verification. It neither accepts a
// PRF field nor calls the approval assertion consumer or any vault API.
func (s *Site) verifySignIn(r *http.Request, item signInChallenge) bool {
	raw := func(name string) []byte {
		b, err := base64.RawURLEncoding.Strict().DecodeString(r.PostForm.Get(name))
		if err != nil {
			return nil
		}
		return b
	}
	id := raw("credential_id")
	if subtle.ConstantTimeCompare(item.credential, id) != 1 {
		return false
	}
	rp := s.signInRP()
	cred, err := passkey.SignInCredential(s.state, rp)
	if err != nil {
		return false
	}
	assertion, err := webauthn.VerifyAssertion(rp, item.challenge, cred, id,
		raw("client_data_json"), raw("authenticator_data"), raw("signature"))
	return err == nil && passkey.NoteSignCount(s.state, id, assertion.SignCount) == nil
}
