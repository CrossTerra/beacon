package review

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"html/template"
	"net/http"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
)

// A message to the work loop needs a passkey (DEC-113): one presence assertion binds the exact text, the
// delivery and the loop's session.
const workLoopMessageLife = 5 * time.Minute

type workLoopHold struct {
	nonce, text, delivery, loop, session string
	expires                              time.Time
}

type workLoopMessagePage struct {
	Text, Delivery string
	Options        template.JS
	CSRF           string
}

func (s *Site) workLoopChallenge(journalID, sessionHash string, h workLoopHold) ([]byte, error) {
	text := sha256.Sum256([]byte(h.text))
	b, err := approval.Canonical(approval.Object{
		"v": int64(1), "kind": "work_loop_message", "origin": s.origin.URL(), "instance": journalID,
		"session": sessionHash, "nonce": h.nonce, "loop": h.loop, "opencode_session": h.session,
		"delivery": h.delivery, "text_sha256": hex.EncodeToString(text[:]),
	})
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(b)
	return sum[:], nil
}

func (s *Site) prepareWorkLoopMessage(w http.ResponseWriter, r *http.Request, sess session) {
	j, ok := s.journal.(interface{ ID() string })
	if !ok || s.actions.WorkLoop == nil || s.actions.SendWorkLoopMessage == nil || s.actions.RecordWorkLoopMessage == nil {
		http.NotFound(w, r)
		return
	}
	if sess.Kind != viaPasskey {
		http.Error(w, "Sign in with your passkey to message the work loop.", http.StatusForbidden)
		return
	}
	text, delivery := r.PostForm.Get("text"), r.PostForm.Get("delivery")
	if len(r.PostForm["text"]) != 1 || len(r.PostForm["delivery"]) != 1 || !approval.ValidWorkLoopMessage(text, delivery) {
		http.Error(w, "Write a message of at most 4,000 characters and choose Steer or Queue.", http.StatusBadRequest)
		return
	}
	v := s.actions.WorkLoop()
	if v.Session == "" || v.State == "" || v.State == "stopped" {
		http.Error(w, "The work loop is not running.", http.StatusConflict)
		return
	}
	s.sessions.mu.Lock()
	defer s.sessions.mu.Unlock()
	if s.closing {
		http.Error(w, "Message unavailable.", http.StatusServiceUnavailable)
		return
	}
	hold := workLoopHold{nonce: token(), text: text, delivery: delivery, loop: v.Proposal, session: v.Session}
	challenge, err := s.workLoopChallenge(j.ID(), sess.Hash, hold)
	if err != nil {
		http.Error(w, "Passkey challenge unavailable.", http.StatusServiceUnavailable)
		return
	}
	options, _ := json.Marshal(map[string]string{
		"nonce": hold.nonce, "id": base64.RawURLEncoding.EncodeToString(sess.Credential),
		"challenge": base64.RawURLEncoding.EncodeToString(challenge), "rpId": s.signInRP().ID,
	})
	hold.expires = s.sessions.clock.at(s.now()).Add(workLoopMessageLife)
	if s.workLoopHolds == nil {
		s.workLoopHolds = make(map[string]workLoopHold)
	}
	s.workLoopHolds[sess.Hash] = hold
	render(w, "work-loop-message", http.StatusOK, workLoopMessagePage{Text: text, Delivery: delivery, Options: template.JS(options), CSRF: sess.csrf})
}

func (s *Site) sendWorkLoopMessage(w http.ResponseWriter, r *http.Request, sess session) {
	j, ok := s.journal.(interface{ ID() string })
	if !ok || s.actions.SendWorkLoopMessage == nil || s.actions.RecordWorkLoopMessage == nil {
		http.NotFound(w, r)
		return
	}
	if sess.Kind != viaPasskey || r.URL.RawQuery != "" || len(r.PostForm) != 6 || !assertionFormFields(r.PostForm) {
		http.Error(w, "Passkey assertion required.", http.StatusBadRequest)
		return
	}
	hold, status := s.commitWorkLoopMessage(r, j.ID(), sess.Hash)
	if status != http.StatusOK {
		workLoopResult(w, status, "Message not sent. Start again from the Work loop page with a fresh passkey assertion.")
		return
	}
	// The journal holds the message before the only post; a failed post is recorded and never retried.
	if err := s.actions.SendWorkLoopMessage(hold.session, hold.text, hold.delivery); err != nil {
		workLoopResult(w, http.StatusBadGateway, "The work loop did not accept the message. It was recorded but not delivered; Beacon will not retry it.")
		return
	}
	http.Redirect(w, r, "/work-loop", http.StatusSeeOther)
}

func (s *Site) commitWorkLoopMessage(r *http.Request, journalID, hash string) (workLoopHold, int) {
	s.sessions.mu.Lock()
	defer s.sessions.mu.Unlock()
	now := s.now()
	sess, err := s.currentSessionLocked(hash, s.sessions.clock.at(now))
	if err != nil || sess.Kind != viaPasskey {
		return workLoopHold{}, http.StatusForbidden
	}
	hold, ok := s.workLoopHolds[hash]
	if !ok || subtle.ConstantTimeCompare([]byte(hold.nonce), []byte(r.PostForm.Get("nonce"))) != 1 {
		return workLoopHold{}, http.StatusConflict
	}
	delete(s.workLoopHolds, hash) // one attempt, even if the assertion or send fails
	challenge, err := s.workLoopChallenge(journalID, hash, hold)
	if err != nil || !s.verifyPresenceAssertion(r, challenge, sess.Credential) {
		return workLoopHold{}, http.StatusUnauthorized
	}
	at := s.now()
	sessionAt := s.sessions.clock.at(at)
	if !sessionAt.Before(hold.expires) || !sessionAt.Before(sess.deadline()) || r.Context().Err() != nil {
		return workLoopHold{}, http.StatusConflict
	}
	if v := s.actions.WorkLoop(); v.Session != hold.session || v.Proposal != hold.loop || v.State == "stopped" {
		return workLoopHold{}, http.StatusConflict
	}
	if err := s.actions.RecordWorkLoopMessage(hold.text, hold.delivery, at); err != nil {
		return workLoopHold{}, http.StatusServiceUnavailable
	}
	return hold, http.StatusOK
}

func workLoopResult(w http.ResponseWriter, status int, message string) {
	render(w, "work-loop-result", status, message)
}
