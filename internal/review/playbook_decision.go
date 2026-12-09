package review

import (
	"html/template"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
)

const (
	playbookDeclinePath  = "/playbook/decline/prepare"
	playbookWithdrawPath = "/playbook/withdraw/prepare"
)

type decisionJournal interface {
	RecordDecisionAssertion(string, time.Time) error
}

type playbookDecisionPage struct {
	Scope, Reason, CSRF, Button string
	Drafts                      []approval.PlaybookDraft
	Options                     template.JS
}

func (p *Playbook) supportsDispositions() bool {
	return p.Decide != nil && p.Capability != nil && p.missing(approval.PlaybookDispositions) == ""
}

func (p *Playbook) dispositions(inbox approval.PlaybookInbox) bool {
	return p.supportsDispositions() && inbox.OwnDrafts != nil
}

func (s *Site) showOwnDrafts(w http.ResponseWriter, r *http.Request) {
	if s.playbook == nil {
		http.NotFound(w, r)
		return
	}
	sess, err := s.lookupSessionWithReadLease(r)
	if err != nil {
		s.readSessionError(w, r, err)
		return
	}
	if !s.playbook.supportsDispositions() {
		http.NotFound(w, r)
		return
	}
	inbox, ok := s.playbook.Inbox()
	if !ok || inbox.OwnDrafts == nil {
		playbookResult(w, http.StatusServiceUnavailable, "Could not check your drafts. Reload after the next check.")
		return
	}
	if r.Method == http.MethodHead {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		return
	}
	if r.URL.RawQuery != "" {
		id := r.URL.Query().Get("draft")
		if r.URL.RawQuery != "draft="+id || !approval.ValidID(id, "evt") || r.Header.Get("Beacon-Fragment") != "row" {
			http.NotFound(w, r)
			return
		}
		for _, own := range inbox.OwnDrafts {
			if own.ID != id || approval.PlaybookSubject(own.Scope) == "" || s.playbook.Drafts == nil {
				continue
			}
			drafts, err := s.readPlaybookDrafts(w, r, own.Scope, []string{id}, false)
			s.sessionRequests.RLock()
			defer s.sessionRequests.RUnlock()
			if _, sessionErr := s.lookupSession(r); sessionErr != nil {
				s.readSessionError(w, r, sessionErr)
				return
			}
			if err == nil && len(drafts) == 1 && drafts[0].ID == id && drafts[0].Scope == own.Scope && drafts[0].Hash == own.Hash && drafts[0].Proposer == own.Author && s.playbook.supportsDispositions() {
				render(w, "draft-row-preview", http.StatusOK, draftRowDetail{PlaybookDraft: drafts[0], CSRF: sess.csrf, From: "mine", CanWithdraw: sess.Kind == viaPasskey})
				return
			}
			http.Error(w, "This draft changed or could not be loaded.", http.StatusConflict)
			return
		}
		http.NotFound(w, r)
		return
	}
	s.sessionRequests.RLock()
	defer s.sessionRequests.RUnlock()
	if _, err := s.lookupSession(r); err != nil {
		s.readSessionError(w, r, err)
		return
	}
	render(w, "playbook-mine", http.StatusOK, struct {
		Drafts      []approval.PlaybookOwnDraft
		CSRF        string
		CanWithdraw bool
	}{inbox.OwnDrafts, sess.csrf, sess.Kind == viaPasskey})
}

const decisionChanged = "A draft is no longer open or no longer matches your review. No decision sent. Review the current drafts and start again."

func (s *Site) preparePlaybookDecision(w http.ResponseWriter, r *http.Request, sess session) {
	j, ok := s.journal.(playbookJournal)
	_, recordsDecision := s.journal.(decisionJournal)
	if !ok || !recordsDecision || s.playbook == nil || sess.Kind != viaPasskey {
		http.Error(w, "Sign in with your passkey to decide on drafts.", http.StatusForbidden)
		return
	}
	if !s.playbook.supportsDispositions() {
		playbookResult(w, http.StatusServiceUnavailable, "Draft decisions are not available from this server.")
		return
	}
	withdraw := r.URL.Path == playbookWithdrawPath
	scope := r.PostForm.Get("scope")
	if r.URL.RawQuery != "" || len(r.PostForm["scope"]) != 1 || approval.PlaybookSubject(scope) == "" ||
		len(r.PostForm["reason"]) > 1 || withdraw && (len(r.PostForm["selected"]) != 1 || r.PostForm.Has("reason")) {
		http.Error(w, "Invalid draft selection.", http.StatusBadRequest)
		return
	}
	for key := range r.PostForm {
		switch key {
		case "selected", "reason", "scope", "csrf", "from":
		default:
			http.Error(w, "Invalid draft selection.", http.StatusBadRequest)
			return
		}
	}
	reason, ok := approval.NormalizePlaybookReason(r.PostForm.Get("reason"))
	if !ok {
		http.Error(w, "Enter a valid public reason of at most 500 characters.", http.StatusBadRequest)
		return
	}
	inbox, ok := s.playbook.Inbox()
	if !ok || inbox.OwnDrafts == nil {
		playbookResult(w, http.StatusServiceUnavailable, "Could not check the draft inbox. Reload after the next check.")
		return
	}
	var asks []approval.PlaybookAsk
	if !withdraw {
		asks = playbookAsks(inbox, scope)
	} else {
		id, hash, _ := strings.Cut(r.PostForm.Get("selected"), "/")
		for _, d := range inbox.OwnDrafts {
			if d.Scope == scope && d.ID == id && d.Hash == hash {
				asks = append(asks, approval.PlaybookAsk{ID: d.ID, Proposer: d.Author})
				break
			}
		}
		if len(asks) == 0 {
			playbookResult(w, http.StatusConflict, decisionChanged)
			return
		}
	}
	ids, hashes, _, ok := playbookSelection(asks, r.PostForm["selected"], nil)
	if !ok {
		playbookResult(w, http.StatusBadRequest, "Select up to 50 distinct open drafts in one scope. If a draft is gone, review the current list again.")
		return
	}
	hold, cleanup, err := s.beginPlaybookHold(sess)
	if err != nil {
		http.Error(w, "Session unavailable.", http.StatusForbidden)
		return
	}
	defer cleanup()
	drafts, err := s.readPlaybookDrafts(w, r, scope, ids, false)
	if err != nil || len(drafts) != len(ids) {
		playbookResult(w, http.StatusConflict, decisionChanged)
		return
	}
	for i, d := range drafts {
		if d.Scope != scope || d.ID != ids[i] || d.Hash != hashes[d.ID] ||
			!slices.ContainsFunc(asks, func(a approval.PlaybookAsk) bool { return a.ID == d.ID && a.Proposer == d.Proposer }) {
			playbookResult(w, http.StatusConflict, decisionChanged)
			return
		}
	}
	kind, button := approval.PlaybookDecline, "Decline with passkey"
	if withdraw {
		kind, button = approval.PlaybookWithdraw, "Withdraw with passkey"
	}
	hold.decision, err = approval.FreezePlaybookDecision(kind, scope, drafts, reason)
	if err != nil {
		playbookResult(w, http.StatusBadRequest, "Invalid draft decision.")
		return
	}
	hold.returnTo = draftReturn(r, scope, ids)
	s.publishPlaybookHold(w, r, sess, j, hold, playbookPage{}, nil, &playbookDecisionPage{
		Scope: scope, Drafts: drafts, Reason: hold.decision.Reason(), CSRF: sess.csrf, Button: button,
	})
}

func (s *Site) finishPlaybookDecision(w http.ResponseWriter, r *http.Request, hold playbookHold, credential []byte, at time.Time) {
	if !s.playbook.supportsDispositions() {
		playbookResult(w, http.StatusServiceUnavailable, "Draft decisions are no longer available. No decision sent.")
		return
	}
	result := s.playbook.Decide(hold.decision, hold.nonce, credential, at)
	switch result.Result {
	case approval.PlaybookDecided:
		message := "The server declined the selected drafts."
		if hold.decision.Kind() == approval.PlaybookWithdraw {
			message = "The server withdrew the draft."
		}
		if !returnAfterRow(w, r, hold.returnTo, message) {
			playbookResult(w, http.StatusOK, message)
		}
		return
	case approval.PlaybookNotSent:
		playbookResult(w, http.StatusServiceUnavailable, "No decision sent. Review the current drafts and try again with a fresh passkey assertion.")
		return
	case approval.PlaybookDraftChanged:
		playbookResult(w, http.StatusConflict, decisionChanged)
		return
	case approval.PlaybookUnconfirmed:
		playbookResult(w, http.StatusServiceUnavailable, "Beacon did not get confirmation. Check whether the drafts are still open before trying again; the server may already have recorded the decision.")
		return
	}
	status, message := http.StatusBadGateway, "The server refused the decision."
	if result.Result == approval.PlaybookConflict {
		status, message = http.StatusConflict, "The server refused the decision because the draft state changed."
	}
	switch result.Code {
	case "proposal_not_open":
		message = "The server says a selected draft is no longer open."
	case "proposal_hash_mismatch", "decision_hash_mismatch":
		message = "The server could not match the decision to your exact review."
	case "assertion_time":
		message = "The server says the passkey confirmation time is out of range. Check your clock."
	case "forbidden":
		message = "The server did not allow this paired app to decide on these drafts. Check your pairing and access."
	case "not_found":
		message = "The server could not find the draft or no longer makes it available."
	}
	playbookResult(w, status, message+" Review the current drafts before making a new decision.")
}
