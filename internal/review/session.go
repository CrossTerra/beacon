package review

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"net/http"
	"sync"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/passkey"
)

const (
	codeLife        = 2 * time.Minute
	sessionLife     = 12 * time.Hour
	passkeyLife     = 30 * 24 * time.Hour
	passkeyMaxLife  = 90 * 24 * time.Hour
	tokenBytes      = 32
	maxCodes        = 64
	maxSessions     = 50
	maxOpenSessions = 10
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
	active map[string]session // guarded by mu; indexed by the encoded SHA-256, never by the cookie
	clock  sessionClock

	usedDirty       bool
	nextBookkeeping time.Time
}

// Use wall time when it advances faster, and monotonic elapsed time (when
// available) through a wall-clock rollback. Never move behind a time already
// observed or behind activity recorded in the loaded session file.
type sessionClock struct{ sample, base, seen time.Time }

func (c *sessionClock) at(now time.Time) time.Time {
	if c.sample.IsZero() || now.UTC().After(c.base.Add(now.Sub(c.sample))) {
		c.sample, c.base = now, maxTime(now.UTC(), c.seen)
	}
	c.seen = maxTime(c.seen, c.base.Add(now.Sub(c.sample)))
	return c.seen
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
	return id, s.sessions.clock.seen, http.StatusSeeOther
}

// Caller holds both locks. An open code can displace only another open session;
// a verified passkey can displace the least recently used session of either kind.
func (s *Site) createSessionLocked(kind sessionKind, cred []byte, label string, at time.Time) string {
	if s.closing {
		return ""
	}
	now := at
	at = s.sessions.clock.at(now)
	pruned := s.pruneSessionsLocked(at)
	oldest, eligible := s.oldestSessionLocked(kind == viaOpen)
	if len(s.sessions.active) >= maxSessions || kind == viaOpen && eligible >= maxOpenSessions {
		if oldest.Hash == "" {
			if pruned {
				s.persistSessionsLocked()
			}
			return ""
		}
		delete(s.sessions.active, oldest.Hash)
	}
	value := token()
	hash := sessionHash(value)
	life := sessionLife
	var assertion *sessionAssertion
	if kind == viaPasskey {
		life = passkeyLife
		assertion = s.sessionAssertionLocked(now, at)
	}
	s.sessions.active[hash] = session{sessionRecord: sessionRecord{
		Hash: hash, Kind: kind, Credential: cred, Origin: s.origin.URL(), Browser: label,
		Created: at, Used: at, Expires: at.Add(life), Assertion: assertion,
	}}
	if saved, _ := s.persistSessionsLocked(); !saved {
		s.pruneHeld(now, "")
		return ""
	}
	s.pruneHeld(now, "")
	return value
}

func (s *Site) oldestSessionLocked(onlyOpen bool) (oldest sessionRecord, count int) {
	for _, sess := range s.sessions.active {
		if onlyOpen && sess.Kind != viaOpen {
			continue
		}
		count++
		if oldest.Hash == "" || sessionOrder(sess.sessionRecord, oldest) < 0 {
			oldest = sess.sessionRecord
		}
	}
	return oldest, count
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

var errUnsignedSession = errors.New("no active review session")
var errSessionCredential = errors.New("review session credential unavailable")
var errSessionBinding = errors.New("review session credential changed")

func (s *Site) enrolledSessionCredential() ([]byte, error) {
	cred, err := passkey.SignInCredential(s.state, s.signInRP())
	if errors.Is(err, passkey.ErrNotEnrolled) {
		return nil, nil // the journal gives a definite negative answer
	}
	if err != nil {
		return nil, errSessionCredential
	}
	return cred.ID, nil
}

func (s *Site) currentSessionLocked(hash string, at time.Time) (session, error) {
	sess, ok := s.sessions.active[hash]
	if s.closing || !ok || sess.Origin != s.origin.URL() || !at.Before(sess.deadline()) {
		return session{}, errUnsignedSession
	}
	if sess.Kind == viaPasskey {
		cred, err := s.enrolledSessionCredential()
		if err != nil {
			return session{}, err
		}
		if subtle.ConstantTimeCompare(sess.Credential, cred) != 1 {
			return session{}, errSessionBinding
		}
	}
	return sess, nil
}

// lookupSessionWithReadLease is for the initial check before work that must not
// delay sign-in or revocation. Do not call it while already holding a lease.
func (s *Site) lookupSessionWithReadLease(r *http.Request) (session, error) {
	s.sessionRequests.RLock()
	defer s.sessionRequests.RUnlock()
	return s.lookupSession(r)
}

// checkSession authenticates like lookupSession without pruning, touching or saving
// anything. It is for requests that may change nothing: a dispatcher route before its
// claim, and the dispatcher state poll. A route that proceeds calls lookupSession after.
func (s *Site) checkSession(r *http.Request) (session, error) {
	s.sessionRequests.RLock()
	defer s.sessionRequests.RUnlock()
	value := sessionID(r, s.origin)
	if value == "" {
		return session{}, errUnsignedSession
	}
	s.sessions.mu.Lock()
	defer s.sessions.mu.Unlock()
	sess, err := s.currentSessionLocked(sessionHash(value), s.sessions.clock.at(s.now()))
	if err == errSessionBinding {
		err = errUnsignedSession
	}
	if err != nil {
		return session{}, err
	}
	sess.csrf = csrfToken(value)
	return sess, nil
}

// Caller holds a sessionRequests read lease. sessions.mu protects the map and
// its bookkeeping separately from the request lease.
func (s *Site) lookupSession(r *http.Request) (session, error) {
	value := sessionID(r, s.origin)
	if value == "" {
		return session{}, errUnsignedSession
	}
	hash := sessionHash(value)
	s.sessions.mu.Lock()
	defer s.sessions.mu.Unlock()
	if s.closing {
		return session{}, errUnsignedSession
	}
	now := s.now()
	at := s.sessions.clock.at(now)
	pruned := s.pruneSessionsLocked(at)
	sess, err := s.currentSessionLocked(hash, at)
	if err == errSessionBinding {
		delete(s.sessions.active, hash)
		pruned = true
		err = errUnsignedSession
	}
	if err == nil {
		sess = s.touchSessionLocked(sess, at)
	}
	if pruned {
		if saved, _ := s.persistSessionsLocked(); !saved {
			err = errSessionFile
		}
		s.pruneHeld(now, "")
	} else if err == nil {
		s.flushSessionUseLocked(at)
	}
	if err != nil {
		return session{}, err
	}
	sess.csrf = csrfToken(value)
	return sess, nil
}

func sessionErrorStatus(err error, denied int) int {
	if err == errSessionCredential || err == errSessionFile {
		return http.StatusServiceUnavailable
	}
	return denied
}

func (s *Site) touchSessionLocked(sess session, at time.Time) session {
	if minute := at.Truncate(time.Minute); minute.After(sess.Used) {
		sess.Used = minute
		s.sessions.active[sess.Hash] = sess
		s.sessions.usedDirty = true
	}
	return sess
}

// Batch minute-resolution activity for all sessions. Both snapshot and write
// hold sessions.mu; a pending touch is never a snapshot that can replay a revocation.
func (s *Site) flushSessionUseLocked(at time.Time) {
	if s.closing || !s.sessions.usedDirty || at.Before(s.sessions.nextBookkeeping) {
		return
	}
	s.sessions.nextBookkeeping = at.Add(time.Minute)
	if !s.writeSessionsLocked() {
		s.logSessionEvent("review_sessions_bookkeeping_failed")
	}
}

// Renew only after a verified assertion, never on ordinary requests. Recheck
// selection under the same lock used by revocation; a consumed challenge cannot
// resurrect a session signed out while its assertion was being verified.
func (s *Site) noteSessionAssertionLocked(w http.ResponseWriter, r *http.Request, item held, id []byte) bool {
	now := s.now()
	sess, ok := s.currentHold(item, now)
	if !ok || !now.Before(item.expires) {
		return false
	}
	if sess.Kind == viaPasskey {
		if subtle.ConstantTimeCompare(sess.Credential, id) != 1 {
			return false
		}
		at := s.sessions.clock.at(now)
		expiry := minTime(at.Add(passkeyLife), sess.Created.Add(passkeyMaxLife))
		renewed := expiry.After(sess.deadline())
		if renewed {
			sess.Used, sess.Expires = maxTime(at.Truncate(time.Minute), sess.Used), expiry
		}
		sess.Assertion = s.sessionAssertionLocked(now, at)
		s.sessions.active[sess.Hash] = sess
		if saved, _ := s.persistSessionsLocked(); !saved {
			s.pruneHeld(now, "")
			return false
		}
		if renewed {
			// Round up for the cookie; the server enforces the exact deadline.
			maxAge := int((expiry.Sub(at) + time.Second - 1) / time.Second)
			s.sessionCookie(w, sessionID(r, s.origin), expiry, maxAge)
		}
	}
	return true
}

// Observe the live window only after verification. The sequence prevents an
// assertion from another window qualifying after a clock rollback or a tie.
func (s *Site) sessionAssertionLocked(now, at time.Time) *sessionAssertion {
	a := &sessionAssertion{At: at}
	if j, ok := s.journal.(windowJournal); ok && s.canOpenWindow() {
		if w, err := j.Window(now); err == nil && w != nil {
			a.At, a.Window = maxTime(at, w.OpenedAt), w.Sequence
		}
	}
	return a
}

// An approve-all assertion also witnesses the window it just durably opened.
// The browser's approval lock spans the commit and this update, so a competing
// browser cannot replace that window here. A socket peer can only end it.
func (s *Site) noteOpenedSessionWindowLocked(sess session) {
	if sess.Kind != viaPasskey || sess.Assertion == nil {
		return
	}
	now := s.now()
	a := s.sessionAssertionLocked(now, s.sessions.clock.at(now))
	if a.Window == 0 || !a.At.Before(sess.deadline()) {
		return
	}
	sess.Assertion = a
	s.sessions.active[sess.Hash] = sess
	if saved, _ := s.persistSessionsLocked(); !saved {
		// The window remains committed, but no live session can use this proof.
		s.pruneHeld(now, "")
	}
}

func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

func maxTime(a, b time.Time) time.Time {
	if a.After(b) {
		return a
	}
	return b
}
