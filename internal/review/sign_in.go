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
	ContinuePath               string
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

func signInNavigation(r *http.Request) bool {
	allowed := func(name, value string, alternatives ...string) bool {
		values := r.Header.Values(name)
		if len(values) == 0 {
			return true // legacy clients may omit Fetch Metadata
		}
		if len(values) != 1 {
			return false
		}
		for _, alternative := range alternatives {
			if values[0] == alternative {
				return true
			}
		}
		return values[0] == value
	}
	return allowed("Sec-Fetch-Site", "same-origin", "none") &&
		allowed("Sec-Fetch-Dest", "document") && allowed("Sec-Fetch-Mode", "navigate")
}

func (s *Site) showSignIn(w http.ResponseWriter, r *http.Request, status int, path string, badLink bool) {
	page := signInPage{BadLink: badLink}
	if r.Method == http.MethodHead {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(status)
		return
	}
	// CSP blocks rendering in frames, but only this check protects issuance.
	if !signInNavigation(r) {
		page.ContinuePath = path
		render(w, "sign-in", status, page)
		return
	}
	browser := s.signInBrowser(r)
	s.sessions.mu.Lock()
	nonce, item, result := s.signInSlotLocked(s.now(), browser)
	s.sessions.mu.Unlock()
	if result != http.StatusNotFound {
		s.renderSignIn(w, page, status, result, nonce, item, false)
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
	var rawNonce [tokenBytes]byte
	rand.Read(rawNonce[:])
	challenge, err := passkey.SignInChallenge(rp.Origin, j.ID(), rawNonce[:])
	if err != nil {
		http.Error(w, "passkey sign-in unavailable", http.StatusInternalServerError)
		return
	}
	nonce, item, result, fresh := s.issueSignIn(browser, base64.RawURLEncoding.EncodeToString(rawNonce[:]),
		signInChallenge{path: path, challenge: challenge, credential: cred.ID})
	s.renderSignIn(w, page, status, result, nonce, item, fresh)
}

func (s *Site) renderSignIn(w http.ResponseWriter, page signInPage, status, result int, nonce string, item signInChallenge, fresh bool) {
	switch result {
	case http.StatusOK:
		encode := base64.RawURLEncoding.EncodeToString
		options, err := json.Marshal(map[string]string{
			"challenge": encode(item.challenge), "rpId": s.signInRP().ID, "id": encode(item.credential), "nonce": nonce,
		})
		if err != nil {
			http.Error(w, "passkey sign-in unavailable", http.StatusInternalServerError)
			return
		}
		if fresh {
			s.setSignInCookie(w, item.browser, item.expires, int(signInLife.Seconds()))
		}
		page.Options = template.JS(options)
	case http.StatusTooManyRequests:
		if !page.BadLink {
			status = http.StatusTooManyRequests
		}
		page.Limited = true
		w.Header().Set("Retry-After", strconv.Itoa(int(signInLife.Seconds())))
	default:
		status, page.Unavailable = http.StatusServiceUnavailable, true
	}
	render(w, "sign-in", status, page)
}

func (s *Site) setSignInCookie(w http.ResponseWriter, value string, expires time.Time, maxAge int) {
	http.SetCookie(w, &http.Cookie{Name: s.signInCookieName(), Value: value, Path: "/", HttpOnly: true,
		SameSite: http.SameSiteStrictMode, Secure: s.origin.Secure(), MaxAge: maxAge, Expires: expires})
}

// Check for a reusable challenge before applying the site-wide limit. A 404
// here means no reusable challenge and space for a new one; it is not sent.
func (s *Site) signInSlotLocked(at time.Time, cookie string) (string, signInChallenge, int) {
	if s.closing {
		return "", signInChallenge{}, http.StatusServiceUnavailable
	}
	var nonce string
	var item signInChallenge
	for key, previous := range s.signIns {
		if !at.Before(previous.expires) {
			delete(s.signIns, key)
		} else if previous.challenge != nil && cookie != "" && subtle.ConstantTimeCompare([]byte(previous.browser), []byte(cookie)) == 1 {
			nonce, item = key, previous
		}
	}
	if nonce != "" {
		return nonce, item, http.StatusOK
	}
	if len(s.signIns) >= signInLimit {
		return "", signInChallenge{}, http.StatusTooManyRequests
	}
	return "", signInChallenge{}, http.StatusNotFound
}

func (s *Site) issueSignIn(cookie, nonce string, item signInChallenge) (string, signInChallenge, int, bool) {
	s.sessions.mu.Lock()
	defer s.sessions.mu.Unlock()
	at := s.now()
	// Recheck after the enrollment read; another request may have used a slot.
	if existing, previous, result := s.signInSlotLocked(at, cookie); result != http.StatusNotFound {
		return existing, previous, result, false
	}
	item.browser, item.expires = token(), at.Add(signInLife)
	if s.signIns == nil {
		s.signIns = make(map[string]signInChallenge)
	}
	s.signIns[nonce] = item
	return nonce, item, http.StatusOK, true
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
	s.signIns[nonce] = signInChallenge{expires: item.expires}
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
	if r.URL.RawQuery != "" || r.ParseForm() != nil || len(r.PostForm) != 5 || !assertionFormFields(r.PostForm) {
		http.Error(w, "sign-in refused", http.StatusBadRequest)
		return
	}
	// Serialize exchange and any cap eviction with revocation and live session use.
	s.sessionRequests.Lock()
	defer s.sessionRequests.Unlock()
	item, ok := s.takeSignIn(r.PostForm.Get("nonce"), browser)
	s.sessions.mu.Lock()
	if !ok || s.closing || !s.verifyPresenceAssertion(r, item.challenge, item.credential) {
		s.sessions.mu.Unlock()
		render(w, "sign-in", http.StatusUnauthorized, signInPage{Failed: true})
		return
	}
	at := s.now()
	var id string
	if !s.closing && at.Before(item.expires) {
		id = s.createSessionLocked(viaPasskey, item.credential, browserLabel(r.UserAgent()), at)
	}
	created := s.sessions.clock.seen
	s.sessions.mu.Unlock()
	if id == "" {
		render(w, "sign-in", http.StatusServiceUnavailable, signInPage{Failed: true})
		return
	}
	s.setSignInCookie(w, "", time.Unix(0, 0).UTC(), -1)
	s.redirectSession(w, id, item.path, created, passkeyLife)
}

func assertionFormFields(form url.Values) bool {
	for _, field := range [...]string{"nonce", "credential_id", "client_data_json", "authenticator_data", "signature"} {
		if values := form[field]; len(values) != 1 || values[0] == "" {
			return false
		}
	}
	return true
}

// Sign-in and question answers use the same signature, UV and sign-count
// checks. Neither calls the approval assertion consumer or a write vault API.
func (s *Site) verifyPresenceAssertion(r *http.Request, challenge, credential []byte) bool {
	raw := func(name string) []byte {
		b, err := base64.RawURLEncoding.Strict().DecodeString(r.PostForm.Get(name))
		if err != nil {
			return nil
		}
		return b
	}
	id := raw("credential_id")
	if subtle.ConstantTimeCompare(credential, id) != 1 {
		return false
	}
	rp := s.signInRP()
	cred, err := passkey.SignInCredential(s.state, rp)
	if err != nil {
		return false
	}
	assertion, err := webauthn.VerifyAssertion(rp, challenge, cred, id,
		raw("client_data_json"), raw("authenticator_data"), raw("signature"))
	return err == nil && passkey.NoteSignCount(s.state, id, assertion.SignCount) == nil
}
