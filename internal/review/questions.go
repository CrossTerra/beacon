package review

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"html/template"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
)

const answerLife = approval.ClaimReviewLifetime

type questionHold struct {
	nonce   string
	expires time.Time
	answer  approval.FrozenQuestionAnswer
	version string // version shown by the row, not an additional challenge field
}

func questionVersion(q approval.OpenQuestion) string {
	b, _ := json.Marshal(q)
	sum := sha256.Sum256(b)
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

type questionJournal interface {
	ID() string
	RecordQuestionAnswer(time.Time) error
}

type questionConfirmation struct {
	Question approval.OpenQuestion
	Preview  []approval.QuestionAnswerPreview
	Options  template.JS
	CSRF     string
	expires  time.Time
}

// SetQuestionAnswers binds the synchronous answer sender before serving.
func (s *Site) SetQuestionAnswers(
	send func(context.Context, approval.FrozenQuestionAnswer, []byte, time.Time) approval.QuestionSendResult, remove func(string)) {
	s.sendAnswer, s.removeQuestion = send, remove
}

// Indices select the exact original labels from this immutable question. No
// label, header, target URL, or canonical hash is supplied by the browser.
func questionSelections(q approval.OpenQuestion, form url.Values) []approval.QuestionSelection {
	answers := make([]approval.QuestionSelection, len(q.Prompts))
	fields := 2 // csrf and question
	if len(form["version"]) == 1 {
		fields++
	}
	for i, p := range q.Prompts {
		custom := form["custom-"+strconv.Itoa(i)]
		if len(custom) != 1 {
			return nil
		}
		fields++
		answers[i].Custom = strings.ReplaceAll(custom[0], "\r\n", "\n") // HTML form line endings
		if selected, ok := form["option-"+strconv.Itoa(i)]; ok {
			fields++
			if len(selected) == 1 && selected[0] == "" && !p.Multiple && len(p.Options) > 0 {
				continue // the radio form's custom-only option
			}
			if len(selected) > len(p.Options) {
				return nil
			}
			for _, raw := range selected {
				n, err := strconv.Atoi(raw)
				if err != nil || n < 0 || n >= len(p.Options) || strconv.Itoa(n) != raw {
					return nil
				}
				answers[i].Selected = append(answers[i].Selected, p.Options[n].Label)
			}
		}
	}
	if len(form) != fields {
		return nil
	}
	return answers
}

func (s *Site) prepareAnswer(w http.ResponseWriter, r *http.Request, sess session) {
	j, ok := s.journal.(questionJournal)
	if !ok || s.questions == nil || s.sendAnswer == nil || sess.Kind != viaPasskey {
		http.Error(w, "Sign in with your passkey to answer in Beacon.", http.StatusForbidden)
		return
	}
	if err := s.questionCapability.Require("question_answer"); err != nil {
		questionResult(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	page, status, message := s.freezeAnswer(r, sess, j.ID())
	if status != http.StatusOK {
		questionResult(w, status, message)
		return
	}
	rowExpiry(w, page.expires, s.reviewSessionTime)
	render(w, "question-confirm", http.StatusOK, page)
}

func (s *Site) freezeAnswer(r *http.Request, sess session, journalID string) (questionConfirmation, int, string) {
	// This route holds a session read lease through publication (no external I/O).
	s.sessions.mu.Lock()
	defer s.sessions.mu.Unlock()
	delete(s.questionHolds, sess.Hash)
	if s.closing {
		return questionConfirmation{}, http.StatusServiceUnavailable, "Answer unavailable."
	}
	at := s.sessions.clock.at(s.now())
	if !at.Before(sess.deadline()) {
		return questionConfirmation{}, http.StatusForbidden, "Sign in with your passkey to answer in Beacon."
	}
	ids := r.PostForm["question"]
	if r.URL.RawQuery != "" || len(ids) != 1 || !approval.ValidID(ids[0], "evt") {
		return questionConfirmation{}, http.StatusBadRequest, "Question unavailable."
	}
	list, available := s.questions()
	for _, q := range list {
		if !available || q.ID != ids[0] || !q.Answerable || q.Sealed {
			continue
		}
		version := r.PostForm.Get("version")
		if r.PostForm.Has("version") && version != questionVersion(q) {
			return questionConfirmation{}, http.StatusConflict, "This question changed since you opened it."
		}
		answer, preview, err := approval.FreezeQuestionAnswer(q, questionSelections(q, r.PostForm))
		if err != nil {
			return questionConfirmation{}, http.StatusBadRequest, "Choose an option or enter custom text for each question. Use at most 4,000 characters per custom answer."
		}
		hold := questionHold{nonce: token(), answer: answer, version: version}
		challenge, err := s.answerChallenge(journalID, sess.Hash, hold)
		if err != nil {
			return questionConfirmation{}, http.StatusServiceUnavailable, "Passkey challenge unavailable."
		}
		options, _ := json.Marshal(map[string]string{
			"nonce": hold.nonce, "id": base64.RawURLEncoding.EncodeToString(sess.Credential),
			"challenge": base64.RawURLEncoding.EncodeToString(challenge), "rpId": s.signInRP().ID,
		})
		if s.questionHolds == nil {
			s.questionHolds = make(map[string]questionHold)
		}
		hold.expires = s.sessions.clock.at(s.now()).Add(answerLife)
		s.questionHolds[sess.Hash] = hold
		return questionConfirmation{q, preview, template.JS(options), sess.csrf, hold.expires}, http.StatusOK, ""
	}
	return questionConfirmation{}, http.StatusConflict, "This question is no longer available to answer in Beacon."
}

func (s *Site) answerChallenge(journalID, sessionHash string, hold questionHold) ([]byte, error) {
	b, err := approval.Canonical(approval.Object{
		"v": int64(1), "kind": "question_answer", "origin": s.origin.URL(), "instance": journalID,
		"session": sessionHash, "nonce": hold.nonce, "answer_hash": hold.answer.Hash(),
	})
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(b)
	return sum[:], nil
}

// Caller holds sessions.mu. Revocation, replacement, expiry and successful
// consumption all discard the frozen answer bytes.
func (s *Site) pruneQuestionHolds(at time.Time) {
	if len(s.questionHolds) == 0 {
		return
	}
	at = s.sessions.clock.at(at)
	for key, hold := range s.questionHolds {
		if _, active := s.sessions.active[key]; s.closing || !active || !at.Before(hold.expires) {
			delete(s.questionHolds, key)
		}
	}
}

func (s *Site) commitAnswer(r *http.Request, j questionJournal, hash string) (questionHold, []byte, time.Time, int) {
	s.sessions.mu.Lock()
	defer s.sessions.mu.Unlock()
	now := s.now()
	s.pruneQuestionHolds(now)
	sess, err := s.currentSessionLocked(hash, s.sessions.clock.at(now))
	if err != nil || sess.Kind != viaPasskey {
		return questionHold{}, nil, time.Time{}, http.StatusForbidden
	}
	hold, ok := s.questionHolds[hash]
	if !ok || subtle.ConstantTimeCompare([]byte(hold.nonce), []byte(r.PostForm.Get("nonce"))) != 1 {
		return questionHold{}, nil, time.Time{}, http.StatusConflict
	}
	delete(s.questionHolds, hash) // one attempt, even if the assertion or send fails
	challenge, err := s.answerChallenge(j.ID(), hash, hold)
	if err != nil || !s.verifyPresenceAssertion(r, challenge, sess.Credential) {
		return questionHold{}, nil, time.Time{}, http.StatusUnauthorized
	}
	at := s.now()
	sessionAt := s.sessions.clock.at(at)
	if !sessionAt.Before(hold.expires) || !sessionAt.Before(sess.deadline()) || r.Context().Err() != nil {
		return questionHold{}, nil, time.Time{}, http.StatusConflict
	}
	if hold.version != "" {
		list, available := s.questions()
		current := false
		for _, q := range list {
			if q.ID == hold.answer.ID() {
				current = available && questionVersion(q) == hold.version
				break
			}
		}
		if !current {
			return questionHold{}, nil, time.Time{}, http.StatusConflict
		}
	}
	if err := j.RecordQuestionAnswer(at); err != nil {
		return questionHold{}, nil, time.Time{}, http.StatusServiceUnavailable
	}
	return hold, sess.Credential, at, http.StatusOK
}

func (s *Site) finishAnswer(w http.ResponseWriter, r *http.Request, sess session) {
	j, ok := s.journal.(questionJournal)
	if !ok || s.sendAnswer == nil || sess.Kind != viaPasskey {
		http.Error(w, "Sign in with your passkey to answer in Beacon.", http.StatusForbidden)
		return
	}
	if r.URL.RawQuery != "" || len(r.PostForm) != 6 || !assertionFormFields(r.PostForm) {
		http.Error(w, "Passkey assertion required.", http.StatusBadRequest)
		return
	}
	if err := s.questionCapability.Require("question_answer"); err != nil {
		questionResult(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	hold, credential, at, status := s.commitAnswer(r, j, sess.Hash)
	if status != http.StatusOK {
		questionResult(w, status, "Answer not sent. Start again from Needs you and use a fresh passkey assertion.")
		return
	}
	// Verification, counter persistence and the local marker precede the only
	// possible write. No session lock is held over the vault read or HTTP send.
	result := s.sendAnswer(r.Context(), hold.answer, credential, at)
	if s.removeQuestion != nil && (result == approval.QuestionAnswered || result == approval.QuestionClosed) {
		s.removeQuestion(hold.answer.ID())
	}
	switch result {
	case approval.QuestionAnswered:
		back := ""
		if hold.version != "" {
			back = "/#row-" + hold.answer.ID()
		}
		if !returnAfterRow(w, r, back, "Answered.") {
			questionResult(w, http.StatusOK, "Answered.")
		}
	case approval.QuestionClosed:
		questionResult(w, http.StatusConflict, "This question was already answered, dismissed or withdrawn.")
	case approval.QuestionNotSent:
		questionResult(w, http.StatusServiceUnavailable, "Not sent, try again. Beacon did not get confirmation. Check Signal before retrying: it may already have your answer.")
	default:
		questionResult(w, http.StatusBadGateway, "Signal refused this answer. Check the question in Signal.")
	}
}

func questionResult(w http.ResponseWriter, status int, message string) {
	render(w, "question-result", status, message)
}
