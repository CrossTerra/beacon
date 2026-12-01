package review

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"net/http"
	"slices"
	"strings"
	"time"
)

const (
	safariPhone = "Safari on iPhone"
	safariPad   = "Safari on iPad"
	safari      = "Safari"
	chrome      = "Chrome"
	firefox     = "Firefox"
	edge        = "Edge"
	other       = "Other browser"
)

// Display hints only. User agents are untrusted and never retained.
func browserLabel(ua string) string {
	has := func(s string) bool { return strings.Contains(ua, s) }
	switch {
	case has("Edg/") || has("EdgiOS/") || has("EdgA/"):
		return edge
	case has("Firefox/") || has("FxiOS/"):
		return firefox
	case has("Chrome/") || has("CriOS/"):
		return chrome
	case has("Safari/") && has("Version/"):
		switch {
		case has("iPhone"):
			return safariPhone
		case has("iPad"):
			return safariPad
		default:
			return safari
		}
	default:
		return other
	}
}

func validBrowserLabel(label string) bool {
	switch label {
	case safariPhone, safariPad, safari, chrome, firefox, edge, other:
		return true
	}
	return false
}

// Separate the HTML row selector from the on-disk hash. Neither is a bearer
// credential, and selecting a row still requires the caller's cookie and CSRF.
func sessionSelector(hash string) string {
	sum := sha256.Sum256([]byte("beacon review sign out v1:" + hash))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

type signedInBrowser struct {
	Browser, Method, Selector string
	Created, Used             time.Time
	Current                   bool
}

func (s *Site) signedInBrowsers(current string) ([]signedInBrowser, error) {
	s.sessions.mu.Lock()
	defer s.sessions.mu.Unlock()
	if s.closing {
		return nil, errUnsignedSession
	}
	now := s.now()
	pruned, err := s.pruneCredentialsLocked()
	if err != nil {
		return nil, err
	}
	if s.pruneSessionsLocked(s.sessions.clock.at(now)) || pruned {
		saved, _ := s.persistSessionsLocked()
		s.pruneHeld(now, "")
		if !saved {
			return nil, errSessionFile
		}
	}
	if _, ok := s.sessions.active[current]; !ok {
		return nil, errUnsignedSession
	}
	rows := make([]sessionRecord, 0, len(s.sessions.active))
	for _, sess := range s.sessions.active {
		rows = append(rows, sess.sessionRecord)
	}
	slices.SortFunc(rows, func(a, b sessionRecord) int { return sessionOrder(b, a) })
	browsers := make([]signedInBrowser, 0, len(rows))
	for _, rec := range rows {
		method := "beacon open"
		if rec.Kind == viaPasskey {
			method = "Passkey"
		}
		browsers = append(browsers, signedInBrowser{rec.Browser, method, sessionSelector(rec.Hash), rec.Created, rec.Used,
			subtle.ConstantTimeCompare([]byte(rec.Hash), []byte(current)) == 1})
	}
	return browsers, nil
}

func (s *Site) signOut(w http.ResponseWriter, r *http.Request) {
	targets := r.PostForm["session"]
	if len(targets) != 1 || len(r.PostForm) != 2 || (targets[0] != "current" && targets[0] != "others" && rawToken(targets[0]) == nil) {
		http.Error(w, "sign-out refused", http.StatusBadRequest)
		return
	}
	s.sessionRequests.Lock()
	defer s.sessionRequests.Unlock()
	hash := sessionHash(sessionID(r, s.origin))
	s.sessions.mu.Lock()
	defer s.sessions.mu.Unlock()
	if s.closing {
		http.Error(w, "form refused", http.StatusForbidden)
		return
	}
	now := s.now()
	at := s.sessions.clock.at(now)
	changed := s.pruneSessionsLocked(at)
	sess, err := s.currentSessionLocked(hash, at)
	if err != nil {
		if err == errSessionBinding {
			delete(s.sessions.active, hash)
			changed = true
		}
		if changed {
			s.persistSessionsLocked()
			s.pruneHeld(now, "")
		}
		http.Error(w, "form refused", sessionErrorStatus(err, http.StatusForbidden))
		return
	}
	left := "/settings"
	clearCookie := targets[0] == "current"
	if clearCookie {
		delete(s.sessions.active, hash)
		changed = true
	} else {
		for id := range s.sessions.active {
			current := subtle.ConstantTimeCompare([]byte(id), []byte(hash)) == 1
			if targets[0] == "others" && !current || subtle.ConstantTimeCompare([]byte(targets[0]), []byte(sessionSelector(id))) == 1 {
				delete(s.sessions.active, id)
				changed = true
				clearCookie = clearCookie || current
			}
		}
		if !clearCookie {
			s.touchSessionLocked(sess, at)
		}
	}
	durable := true
	if changed {
		var saved bool
		saved, durable = s.persistSessionsLocked()
		clearCookie = clearCookie || !saved
		s.pruneHeld(now, "")
	} else {
		s.flushSessionUseLocked(at)
	}
	if clearCookie {
		s.sessionCookie(w, "", time.Unix(0, 0).UTC(), -1)
		left = "/sign-in"
	}
	if !durable {
		http.Error(w, "could not persist sign-out; run beacon sign-out --all", http.StatusServiceUnavailable)
		return
	}
	http.Redirect(w, r, left, http.StatusSeeOther)
}

// SignOutAll is called by the admitted operator socket. It invalidates unused
// codes and pending sign-ins too; only a fresh sign-in can start a session.
func (s *Site) SignOutAll() error {
	s.sessionRequests.Lock()
	defer s.sessionRequests.Unlock()
	s.sessions.mu.Lock()
	defer s.sessions.mu.Unlock()
	if s.closing {
		return errSessionFile
	}
	clear(s.sessions.active)
	clear(s.sessions.codes)
	for key, item := range s.signIns {
		// Invalidate the challenge without resetting the issuance rate limit.
		s.signIns[key] = signInChallenge{expires: item.expires}
	}
	s.pruneHeld(s.now(), "")
	if err := ForgetSessions(s.state); err != nil {
		s.logSessionEvent("review_sessions_write_failed")
		return err
	}
	return nil
}
