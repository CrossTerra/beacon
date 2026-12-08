package approval

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	PlaybookDispositions = "playbook_dispositions"
	PlaybookDecline      = "playbook_decline"
	PlaybookWithdraw     = "playbook_withdraw"
)

// Dispositions have no legacy fallback: a compatible server must explicitly
// advertise them, even if the existing owner inbox is already available.
func (c SignalCapabilities) MissingPlaybookDispositions() string {
	if c.Unknown() {
		return "playbook.dispositions"
	}
	return c.MissingFor(PlaybookDispositions)
}

func playbookDispositionsAvailable(ctx context.Context) bool {
	gate := capabilityPolicy(ctx).Gate
	return gate != nil && gate().MissingPlaybookDispositions() == ""
}

type PlaybookOwnDraft struct {
	ID, Scope, Title, Author, Hash string
}

func parsePlaybookOwnDrafts(raw json.RawMessage) ([]PlaybookOwnDraft, error) {
	var rows []json.RawMessage
	if json.Unmarshal(raw, &rows) != nil || rows == nil || len(rows) > PlaybookBatchMax {
		return nil, errPlaybook
	}
	drafts := make([]PlaybookOwnDraft, 0, len(rows))
	seen := make(map[string]bool, len(rows))
	for _, row := range rows {
		o, err := ParseObject(row)
		if err != nil {
			return nil, errPlaybook
		}
		id, _ := o["id"].(string)
		scope, _ := o["scope"].(string)
		title, titleOK := o["title"].(string)
		author, _ := o["author"].(string)
		hash, _ := o["proposal_sha256"].(string)
		if !(PlaybookRef{ID: id, Hash: hash}).valid() || !ValidID(author, "act") || PlaybookSubject(scope) == "" ||
			!titleOK || seen[id] || o["status"] != "proposed, not a rule" || o["proposer"] != author {
			return nil, errPlaybook
		}
		seen[id] = true
		drafts = append(drafts, PlaybookOwnDraft{id, scope, limitQuestionText(title, 64), author, hash})
	}
	return drafts, nil
}

// FrozenPlaybookDecision contains only the binding and the server-supplied
// author IDs needed to check the exact reviewed drafts again before sending.
type FrozenPlaybookDecision struct {
	kind, scope, hash, reason string
	refs                      []PlaybookRef
	authors                   map[string]string
}

func (f FrozenPlaybookDecision) Kind() string        { return f.kind }
func (f FrozenPlaybookDecision) Scope() string       { return f.scope }
func (f FrozenPlaybookDecision) Hash() string        { return f.hash }
func (f FrozenPlaybookDecision) Reason() string      { return f.reason }
func (f FrozenPlaybookDecision) Refs() []PlaybookRef { return slices.Clone(f.refs) }

func (f FrozenPlaybookDecision) Matches(drafts []PlaybookDraft) bool {
	if len(drafts) != len(f.refs) || len(drafts) == 0 {
		return false
	}
	for i, d := range drafts {
		if d.Scope != f.scope || d.Ref() != f.refs[i] || d.Proposer != f.authors[d.ID] {
			return false
		}
	}
	return true
}

// NormalizePlaybookReason trims the public reason using the same whitespace
// rules as other server claims. The limit is Unicode scalars, not UTF-16 units.
func NormalizePlaybookReason(reason string) (string, bool) {
	reason = trimClaimText(reason)
	return reason, utf8.ValidString(reason) && !strings.ContainsRune(reason, 0) && utf8.RuneCountInString(reason) <= 500
}

func FreezePlaybookDecision(kind, scope string, drafts []PlaybookDraft, reason string) (FrozenPlaybookDecision, error) {
	if PlaybookSubject(scope) == "" || len(drafts) == 0 || len(drafts) > PlaybookBatchMax ||
		(kind != PlaybookDecline && (kind != PlaybookWithdraw || len(drafts) != 1 || reason != "")) {
		return FrozenPlaybookDecision{}, errPlaybook
	}
	reason, ok := NormalizePlaybookReason(reason)
	if !ok {
		return FrozenPlaybookDecision{}, errPlaybook
	}
	f := FrozenPlaybookDecision{kind: kind, scope: scope, reason: reason, authors: make(map[string]string, len(drafts))}
	for _, d := range drafts {
		ref := d.Ref()
		if !ref.valid() || d.Scope != scope || !ValidID(d.Proposer, "act") || f.authors[d.ID] != "" {
			return FrozenPlaybookDecision{}, errPlaybook
		}
		f.refs = append(f.refs, ref)
		f.authors[d.ID] = d.Proposer
	}
	slices.SortFunc(f.refs, func(a, b PlaybookRef) int { return strings.Compare(a.ID, b.ID) })
	statement := f.fields()
	statement["v"], statement["subject"], statement["kind"] = int64(1), PlaybookSubject(scope), strings.Replace(kind, "_", ".", 1)
	hash, err := digest(statement)
	f.hash = hash
	return f, err
}

func (f FrozenPlaybookDecision) fields() Object {
	if f.kind == PlaybookWithdraw {
		return Object{"proposal": f.refs[0].ID, "proposal_sha256": f.refs[0].Hash}
	}
	m := Object{"proposals": playbookBatchStatement(f.refs), "reason": nil}
	if f.reason != "" {
		m["reason"] = f.reason
	}
	return m
}

type PlaybookDecisionResult struct {
	Result PlaybookSendResult
	Code   string // only fixed refusal codes
}

// Decide sends one frozen claim. The review nonce is the event key suffix;
// this client does not replay even if the server's reply is lost.
func (c *SignalPlaybook) Decide(ctx context.Context, f FrozenPlaybookDecision, reviewNonce string, credential []byte, at time.Time) PlaybookDecisionResult {
	notSent := PlaybookDecisionResult{Result: PlaybookNotSent}
	if !playbookDispositionsAvailable(ctx) || f.Hash() == "" || len(credential) == 0 || at.IsZero() || reviewNonce == "" {
		return notSent
	}
	eventType := "instruction.declined"
	if f.Kind() == PlaybookWithdraw {
		eventType = "instruction.withdrawn"
	}
	assertion := claimAssertion(credential, at)
	assertion["decision_sha256"] = f.Hash()
	metadata := f.fields()
	metadata["via"], metadata["assertion"] = "approval_app", assertion
	b, err := json.Marshal(Object{
		"subject": PlaybookSubject(f.Scope()), "type": eventType, "key": "beacon:review:" + reviewNonce, "metadata": metadata,
	})
	if err != nil {
		return notSent
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	res, err := c.request(ctx, http.MethodPost, playbookEventsPath, b)
	if err == errPlaybook {
		return notSent
	}
	if err != nil {
		return PlaybookDecisionResult{Result: PlaybookUnconfirmed}
	}
	defer res.Body.Close()
	switch {
	case res.StatusCode == http.StatusCreated:
		return PlaybookDecisionResult{Result: PlaybookDecided}
	case res.StatusCode >= 500 || res.StatusCode == http.StatusTooManyRequests:
		return PlaybookDecisionResult{Result: PlaybookUnconfirmed}
	case res.StatusCode == http.StatusNotFound:
		capabilityPolicy(ctx).Observe404(PlaybookDispositions)
	}
	result := PlaybookDecisionResult{Result: PlaybookRefused}
	if res.StatusCode == http.StatusConflict {
		result.Result = PlaybookConflict
	}
	var problem struct{ Error struct{ Code string } }
	raw, err := io.ReadAll(io.LimitReader(res.Body, 8193))
	if err == nil && len(raw) <= 8192 && json.Unmarshal(raw, &problem) == nil {
		switch code := problem.Error.Code; code {
		case "proposal_not_open", "proposal_hash_mismatch", "decision_hash_mismatch", "assertion_time", "forbidden", "not_found":
			result.Code = code
		}
	}
	return result
}
