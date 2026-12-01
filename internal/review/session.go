package review

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"net/http"
	"sync"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/passkey"
)

const (
	codeLife    = 2 * time.Minute
	sessionLife = 12 * time.Hour
	passkeyLife = 30 * 24 * time.Hour
	tokenBytes  = 32
	maxCodes    = 64
	maxSessions = 50
)

type sessionKind string

const (
	viaOpen    sessionKind = "open"
	viaPasskey sessionKind = "sign_in"
)

type session struct {
	sessionRecord
	revision uint64 // only the last selection can publish a challenge
	csrf     string // populated for the request, never in active or on disk
}

type sessions struct {
	mu     sync.Mutex
	codes  map[string]time.Time
	active map[string]session // indexed by the encoded SHA-256, never by the cookie
}

func token() string {
	var b [tokenBytes]byte
	rand.Read(b[:])
	return base64.RawURLEncoding.EncodeToString(b[:])
}

func rawToken(value string) []byte {
	if len(value) != base64.RawURLEncoding.EncodedLen(tokenBytes) {
		return nil
	}
	b, err := base64.RawURLEncoding.Strict().DecodeString(value)
	if err != nil || len(b) != tokenBytes {
		return nil
	}
	return b
}

func sessionHash(value string) string {
	b := rawToken(value)
	if b == nil {
		return ""
	}
	sum := sha256.Sum256(b)
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func csrfToken(value string) string {
	b := rawToken(value)
	if b == nil {
		return ""
	}
	mac := hmac.New(sha256.New, b)
	mac.Write([]byte("beacon review form v1"))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

// IssueOpen is called only by the admitted Unix socket, not by an HTTP route.
func (s *Site) IssueOpen() (string, bool) {
	s.sessions.mu.Lock()
	defer s.sessions.mu.Unlock()
	at := s.now()
	for code, expiry := range s.sessions.codes {
		if !at.Before(expiry) {
			delete(s.sessions.codes, code)
		}
	}
	if s.closing || len(s.sessions.codes) >= maxCodes {
		return "", false
	}
	code := token()
	s.sessions.codes[sessionHash(code)] = at.Add(codeLife)
	return code, true
}

func (s *Site) exchange(code, label string) (string, time.Time, int) {
	s.sessionRequests.Lock()
	defer s.sessionRequests.Unlock()
	s.sessions.mu.Lock()
	defer s.sessions.mu.Unlock()
	at := s.now()
	hash := sessionHash(code)
	if expiry, ok := s.sessions.codes[hash]; !ok || !at.Before(expiry) {
		delete(s.sessions.codes, hash)
		return "", at, http.StatusUnauthorized
	}
	if s.closing {
		return "", at, http.StatusServiceUnavailable
	}
	id := s.createSessionLocked(viaOpen, nil, label, at)
	if id == "" {
		return "", at, http.StatusServiceUnavailable
	}
	delete(s.sessions.codes, hash)
	return id, at, http.StatusSeeOther
}

// Caller holds both locks. Evict the least recently used session (ties break
// by creation time, then hash). No cookie is issued until the file is durable.
func (s *Site) createSessionLocked(kind sessionKind, cred []byte, label string, at time.Time) string {
	s.pruneSessionsLocked(at, false)
	if len(s.sessions.active) >= maxSessions {
		var oldest sessionRecord
		for _, candidate := range s.sessions.active {
			if oldest.Hash == "" || sessionOrder(candidate.sessionRecord, oldest) < 0 {
				oldest = candidate.sessionRecord
			}
		}
		delete(s.sessions.active, oldest.Hash)
	}
	at = at.UTC()
	value := token()
	hash := sessionHash(value)
	life := sessionLife
	if kind == viaPasskey {
		life = passkeyLife
	}
	s.sessions.active[hash] = session{sessionRecord: sessionRecord{
		Hash: hash, Kind: kind, Credential: cred, Origin: s.origin.URL(), Browser: label,
		Created: at, Used: at, Expires: at.Add(life),
	}}
	if saved, _ := s.persistSessionsLocked(); !saved {
		s.pruneHeld(at, "")
		return ""
	}
	s.pruneHeld(at, "")
	return value
}

func (s *Site) sessionCookie(w http.ResponseWriter, id string, expires time.Time, maxAge int) {
	http.SetCookie(w, &http.Cookie{Name: cookieName(s.origin), Value: id, Path: "/", HttpOnly: true,
		SameSite: http.SameSiteLaxMode, Secure: s.origin.Secure(), MaxAge: maxAge, Expires: expires})
}

func (s *Site) redirectSession(w http.ResponseWriter, id, path string, at time.Time, life time.Duration) {
	s.sessionCookie(w, id, at.Add(life), int(life.Seconds()))
	w.Header().Set("Location", path)
	w.WriteHeader(http.StatusSeeOther)
}

func cookieName(o approval.Origin) string {
	if o.Secure() {
		return "__Host-beacon"
	}
	return "beacon_" + approval.ReviewPort
}

func sessionID(r *http.Request, o approval.Origin) string {
	cookies := r.CookiesNamed(cookieName(o))
	if len(cookies) != 1 || rawToken(cookies[0].Value) == nil {
		return ""
	}
	return cookies[0].Value
}

func (s *Site) enrolledSessionCredential() []byte {
	cred, err := passkey.SignInCredential(s.state, s.signInRP())
	if err != nil {
		return nil
	}
	return cred.ID
}

func (s *Site) currentSessionLocked(hash string, at time.Time) (session, bool) {
	sess, ok := s.sessions.active[hash]
	if s.closing || !ok || sess.Origin != s.origin.URL() || !at.Before(sess.Expires) {
		return session{}, false
	}
	if sess.Kind == viaPasskey && subtle.ConstantTimeCompare(sess.Credential, s.enrolledSessionCredential()) != 1 {
		return session{}, false
	}
	return sess, true
}

func (s *Site) lookupSession(r *http.Request) (session, bool) {
	value := sessionID(r, s.origin)
	if value == "" {
		return session{}, false
	}
	hash := sessionHash(value)
	s.sessions.mu.Lock()
	defer s.sessions.mu.Unlock()
	at := s.now()
	pruned := s.pruneSessionsLocked(at, false)
	changed := pruned
	sess, ok := s.currentSessionLocked(hash, at)
	if ok && at.After(sess.Used) {
		sess.Used = at.UTC()
		s.sessions.active[hash] = sess
		changed = true
	}
	if changed {
		if saved, _ := s.persistSessionsLocked(); !saved {
			ok = false
			pruned = true
		}
		if pruned {
			s.pruneHeld(at, "")
		}
	}
	if !ok {
		return session{}, false
	}
	sess.csrf = csrfToken(value)
	return sess, true
}

// Renew only after a verified assertion, never on ordinary requests. Recheck
// selection under the same lock used by revocation; a consumed challenge cannot
// resurrect a session signed out while its assertion was being verified.
func (s *Site) noteSessionAssertion(w http.ResponseWriter, r *http.Request, item held, id []byte) bool {
	s.sessions.mu.Lock()
	defer s.sessions.mu.Unlock()
	at := s.now().UTC()
	sess, ok := s.currentSelection(item.selection, at)
	if !ok || !at.Before(item.expires) {
		return false
	}
	if sess.Kind == viaPasskey {
		if subtle.ConstantTimeCompare(sess.Credential, id) != 1 {
			return false
		}
		if expiry := at.Add(passkeyLife); expiry.After(sess.Expires) {
			sess.Used, sess.Expires = maxTime(at, sess.Used), expiry
			s.sessions.active[sess.Hash] = sess
			if saved, _ := s.persistSessionsLocked(); !saved {
				s.pruneHeld(at, "")
				return false
			}
			s.sessionCookie(w, sessionID(r, s.origin), expiry, int(passkeyLife.Seconds()))
		}
	}
	return true
}

func maxTime(a, b time.Time) time.Time {
	if a.After(b) {
		return a
	}
	return b
}
