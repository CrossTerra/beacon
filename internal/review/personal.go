package review

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"html/template"
	"net/http"
	"slices"
	"time"

	"github.com/CrossTerra/beacon/internal/personal"
)

const personalLife = 2 * time.Minute
const personalPrepare = "/personal-restrictions/prepare"
const personalConfirm = "/personal-restrictions/confirm"

type personalHold struct {
	stem, op, nonce string
	expires         time.Time
	fromList        bool
}

func (s *Site) SetPersonalRestrictions(store personal.Store) { s.personal = store }

func (s *Site) personalChallenge(journal, session string, h personalHold) []byte {
	b, _ := json.Marshal(map[string]string{
		"kind": "personal_restriction_v1", "journal": journal, "session": session, "origin": s.origin.URL(),
		"signal_origin": s.personal.Origin, "person": s.personal.Person, "handle": s.personal.Handle,
		"stem": h.stem, "op": h.op, "nonce": h.nonce,
	})
	sum := sha256.Sum256(b)
	return sum[:]
}

func (s *Site) prunePersonalHolds(at time.Time) {
	for key, hold := range s.personalHolds {
		if _, active := s.sessions.active[key]; s.closing || !active || !at.Before(hold.expires) {
			delete(s.personalHolds, key)
		}
	}
}

func (s *Site) personalChangeAllowed(h personalHold) bool {
	confirmed, err := s.personal.Confirmed()
	if err != nil {
		return false
	}
	if h.op == "remove" {
		return slices.Contains(confirmed, h.stem)
	}
	observed, err := s.personal.Observed()
	return h.op == "confirm" && err == nil && slices.Contains(observed, h.stem) && !slices.Contains(confirmed, h.stem)
}

// Both routes use the ordinary form check and hold the session read lease.
// The short commit does local I/O only, and cannot race revocation or another
// passkey assertion within this service.
func (s *Site) changePersonalRestriction(w http.ResponseWriter, r *http.Request, sess session) {
	j, ok := s.journal.(interface{ ID() string })
	if !ok || !s.personal.Configured() || sess.Kind != viaPasskey {
		http.Error(w, "Sign in with your passkey to change a personal restriction confirmation.", http.StatusForbidden)
		return
	}
	s.sessions.mu.Lock()
	defer s.sessions.mu.Unlock()
	at := s.sessions.clock.at(s.now())
	s.prunePersonalHolds(at)
	current, err := s.currentSessionLocked(sess.Hash, at)
	if err != nil || current.Kind != viaPasskey {
		http.Error(w, "Session unavailable.", http.StatusForbidden)
		return
	}
	if r.URL.Path == personalPrepare {
		delete(s.personalHolds, sess.Hash)
		stem, op := r.PostForm["stem"], r.PostForm["op"]
		fromList := len(r.PostForm["from"]) == 1 && r.PostForm.Get("from") == "needs-you"
		if r.URL.RawQuery != "" || (len(r.PostForm) != 3 && !(fromList && len(r.PostForm) == 4)) || len(stem) != 1 || len(op) != 1 {
			http.Error(w, "Invalid restriction selection.", http.StatusBadRequest)
			return
		}
		h := personalHold{stem: stem[0], op: op[0], nonce: token(), expires: at.Add(personalLife), fromList: fromList}
		if !s.personalChangeAllowed(h) {
			http.Error(w, "Restriction selection no longer available. Return to Needs you.", http.StatusConflict)
			return
		}
		if s.personalHolds == nil {
			s.personalHolds = make(map[string]personalHold)
		}
		s.personalHolds[sess.Hash] = h
		options, _ := json.Marshal(map[string]string{
			"nonce": h.nonce, "id": base64.RawURLEncoding.EncodeToString(sess.Credential), "rpId": s.signInRP().ID,
			"challenge": base64.RawURLEncoding.EncodeToString(s.personalChallenge(j.ID(), sess.Hash, h)),
		})
		rowExpiry(w, h.expires, func() time.Time { return s.sessions.clock.at(s.now()) })
		render(w, "personal-confirm", http.StatusOK, struct {
			Origin, Handle, Stem, CSRF string
			Remove                     bool
			Options                    template.JS
		}{s.personal.Origin, s.personal.Handle, h.stem, sess.csrf, h.op == "remove", template.JS(options)})
		return
	}
	if r.URL.RawQuery != "" || len(r.PostForm) != 6 || !assertionFormFields(r.PostForm) {
		http.Error(w, "Passkey assertion required.", http.StatusBadRequest)
		return
	}
	h, ok := s.personalHolds[sess.Hash]
	if !ok || subtle.ConstantTimeCompare([]byte(h.nonce), []byte(r.PostForm.Get("nonce"))) != 1 {
		http.Error(w, "Restriction confirmation expired. Return to Needs you.", http.StatusConflict)
		return
	}
	delete(s.personalHolds, sess.Hash)
	if !s.verifyPresenceAssertion(r, s.personalChallenge(j.ID(), sess.Hash, h), current.Credential) {
		http.Error(w, "Passkey assertion refused. Return to Needs you.", http.StatusUnauthorized)
		return
	}
	at = s.sessions.clock.at(s.now())
	if !at.Before(h.expires) || !at.Before(current.deadline()) || r.Context().Err() != nil || !s.personalChangeAllowed(h) {
		http.Error(w, "Restriction confirmation no longer available. Return to Needs you.", http.StatusConflict)
		return
	}
	if err := s.personal.SetConfirmed(h.stem, h.op == "confirm"); err != nil {
		http.Error(w, "Beacon could not confirm the local save. Check Needs you before trying again.", http.StatusServiceUnavailable)
		return
	}
	for key, other := range s.personalHolds {
		if other.stem == h.stem {
			delete(s.personalHolds, key)
		}
	}
	back := "/#needs-you"
	if h.fromList {
		back = "/#row-restriction-" + h.stem
	}
	returnAfterRow(w, r, back, "Local confirmation saved.")
}

type personalCards struct {
	Waiting, Confirmed []string
	CanChange          bool
	Unavailable        bool
	CSRF               string
}

func (s *Site) personalCards(sess session) personalCards {
	cards := personalCards{CanChange: sess.Kind == viaPasskey, CSRF: sess.csrf}
	if s.personal.Configured() {
		confirmed, err := s.personal.Confirmed()
		if err != nil {
			cards.Unavailable = true
			return cards
		}
		cards.Confirmed = confirmed
		observed, err := s.personal.Observed()
		cards.Unavailable = err != nil
		if err == nil {
			for _, stem := range observed {
				if !slices.Contains(confirmed, stem) {
					cards.Waiting = append(cards.Waiting, stem)
				}
			}
		}
	}
	return cards
}
