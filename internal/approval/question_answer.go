package approval

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

// ClaimReviewLifetime is Beacon's local one-use challenge lifetime. It is
// not a guarantee about the receiving server's clock or acceptance window.
const ClaimReviewLifetime = 2 * time.Minute

func claimAssertion(credential []byte, at time.Time) Object {
	keyHash := sha256.Sum256(credential)
	return Object{"credential_sha256": hex.EncodeToString(keyHash[:]), "at": timestamp(at)}
}

// Signal uses JavaScript trim and counts UTF-16 code units, not Go runes.
func trimQuestionAnswer(s string) string {
	return strings.TrimFunc(s, func(r rune) bool {
		switch r {
		case '\t', '\n', '\v', '\f', '\r', ' ', '\u00a0', '\u1680', '\u2028', '\u2029', '\u202f', '\u205f', '\u3000', '\ufeff':
			return true
		}
		return r >= '\u2000' && r <= '\u200a'
	})
}

func questionTextFits(s string, maxUnits int) bool {
	if !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		maxUnits--
		if r > 0xffff {
			maxUnits--
		}
	}
	return maxUnits >= 0
}

func (p questionPrompt) validForAnswer() bool {
	valid := func(s string, limit int) bool { return s == trimQuestionAnswer(s) && questionTextFits(s, limit) }
	if !valid(p.Header, 30) || !valid(p.Question, 4000) {
		return false
	}
	seen := make(map[string]bool, len(p.Options))
	for _, o := range p.Options {
		if o.Label == "" || !valid(o.Label, 60) || !valid(o.Description, 200) || seen[o.Label] {
			return false
		}
		seen[o.Label] = true
	}
	return true
}

type QuestionSelection struct {
	Selected []string `json:"selected"`
	Custom   string   `json:"custom,omitempty"`
}

type QuestionAnswerPreview struct {
	Header string
	QuestionSelection
}

// FrozenQuestionAnswer holds immutable, normalized wire bytes and their Signal
// hash. Only the in-memory, one-use review challenge retains this value.
type FrozenQuestionAnswer struct {
	id, hash string
	wire     json.RawMessage
}

func (f FrozenQuestionAnswer) ID() string   { return f.id }
func (f FrozenQuestionAnswer) Hash() string { return f.hash }

var errQuestionAnswer = errors.New("invalid question answer")

func FreezeQuestionAnswer(q OpenQuestion, selections []QuestionSelection) (FrozenQuestionAnswer, []QuestionAnswerPreview, error) {
	if !q.Answerable || q.Sealed || !ValidID(q.ID, "evt") || len(q.Prompts) == 0 || len(q.Prompts) != len(selections) {
		return FrozenQuestionAnswer{}, nil, errQuestionAnswer
	}
	preview := make([]QuestionAnswerPreview, len(selections))
	wire := make([]QuestionSelection, len(selections))
	for i, p := range q.Prompts {
		a := selections[i]
		a.Custom = trimQuestionAnswer(a.Custom)
		if !questionTextFits(a.Custom, 4000) || len(a.Selected) == 0 && a.Custom == "" || len(a.Selected) > len(p.Options) ||
			!p.Multiple && len(a.Selected) > 1 {
			return FrozenQuestionAnswer{}, nil, errQuestionAnswer
		}
		seen := make(map[string]bool, len(a.Selected))
		for _, label := range a.Selected {
			if seen[label] || !slices.ContainsFunc(p.Options, func(o questionOption) bool { return o.Label == label }) {
				return FrozenQuestionAnswer{}, nil, errQuestionAnswer
			}
			seen[label] = true
		}
		// Custom-only still sends an empty array, never null.
		a.Selected = append([]string{}, a.Selected...)
		wire[i], preview[i] = a, QuestionAnswerPreview{Header: p.Header, QuestionSelection: a}
	}
	hash, err := digest(questionAnswerStatement(q.ID, preview))
	if err != nil {
		return FrozenQuestionAnswer{}, nil, errQuestionAnswer
	}
	b, err := json.Marshal(wire)
	if err != nil {
		return FrozenQuestionAnswer{}, nil, errQuestionAnswer
	}
	return FrozenQuestionAnswer{id: q.ID, hash: hash, wire: b}, preview, nil
}

func questionAnswerStatement(id string, preview []QuestionAnswerPreview) Object {
	answers := make([]any, 0, len(preview))
	for _, a := range preview {
		labels := make([]any, 0, len(a.Selected))
		for _, label := range a.Selected {
			labels = append(labels, label)
		}
		answer := Object{"header": a.Header, "selected": labels}
		if a.Custom != "" {
			answer["custom"] = a.Custom
		}
		answers = append(answers, answer)
	}
	return Object{"question": id, "answers": answers}
}

type QuestionSendResult uint8

const (
	QuestionNotSent QuestionSendResult = iota // no confirmation; a lost reply can hide a successful write
	QuestionAnswered
	QuestionClosed
	QuestionRefused
)

// PostQuestionAnswer sends the frozen answer once, outside ordered record
// delivery. The frozen payload can only come from an unsealed question, and
// the POST asks for no read-back. Signal sees a claim by the app, not the
// WebAuthn assertion itself.
func PostQuestionAnswer(ctx context.Context, origin string, authorize func(http.Header), answer FrozenQuestionAnswer, credential []byte, at time.Time) QuestionSendResult {
	if capabilityPolicy(ctx).Gate.Require("question_answer") != nil {
		return QuestionNotSent
	}
	host, err := QuestionEgress(origin)
	if err != nil || authorize == nil || !ValidID(answer.id, "evt") || len(answer.wire) == 0 || len(credential) == 0 || at.IsZero() {
		return QuestionRefused
	}
	assertion := claimAssertion(credential, at)
	assertion["answer_hash"] = answer.hash
	b, err := json.Marshal(map[string]any{
		"answers": answer.wire, "via": "approval_app", "assertion": assertion,
	})
	if err != nil {
		return QuestionRefused
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	r, err := http.NewRequestWithContext(ctx, http.MethodPost, origin+openQuestionsPath+"/"+answer.id, bytes.NewReader(b))
	if err != nil || ctx.Err() != nil {
		return QuestionNotSent
	}
	r.GetBody = nil // no automatic replay, including after an ambiguous reply
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("User-Agent", signalAppUserAgent())
	authorize(r.Header)
	client := signalSingleRequestClient(host)
	defer client.CloseIdleConnections()
	res, err := client.Do(r)
	if err != nil {
		return QuestionNotSent
	}
	defer res.Body.Close() // Only the terminal status is needed; never expose the body.
	if res.StatusCode == http.StatusNotFound {
		capabilityPolicy(ctx).Observe404("question_answer")
	}
	switch {
	case res.StatusCode == http.StatusCreated:
		return QuestionAnswered
	case res.StatusCode == http.StatusConflict:
		return QuestionClosed
	case res.StatusCode >= 500 || res.StatusCode == http.StatusTooManyRequests:
		return QuestionNotSent
	default:
		return QuestionRefused
	}
}
