package review

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
)

const playbookLife = approval.ClaimReviewLifetime

// Playbook is separate from the local proposal journal, socket, batch and
// window actions. There is no resolver, write token or dispatch under a window.
type Playbook struct {
	Inbox         func() (approval.PlaybookInbox, bool)
	Capability    func(string) string
	Preview       func(context.Context, string, []string) ([]approval.PlaybookDraft, error)
	Drafts        func(context.Context, string, []string) ([]approval.PlaybookDraft, error)
	Confirm       func(approval.FrozenPlaybookBatch, []byte, time.Time) approval.PlaybookSendResult
	OpenFYI       func(context.Context, string) (approval.ReleaseFYIDetail, error)
	RecentFYIs    func() []approval.ReleaseFYI // browser only; never part of the polled inbox
	Restore       func(context.Context, string, int64, string, string, bool) (approval.PlaybookRestoreReview, error)
	Owners        func(context.Context, string, string, string, string, bool) (approval.PlaybookOwnerReview, error)
	ConfirmChange func(approval.FrozenPlaybookChange, []byte, time.Time) approval.PlaybookChangeResult
	Decide        func(approval.FrozenPlaybookDecision, string, []byte, time.Time) approval.PlaybookDecisionResult
}

func (p *Playbook) missing(feature string) string {
	if p.Capability == nil {
		return ""
	}
	return p.Capability(feature)
}

func (p *Playbook) unsupported(w http.ResponseWriter, feature string) bool {
	if name := p.missing(feature); name != "" {
		playbookResult(w, http.StatusServiceUnavailable, approval.MissingCapability(name).Error())
		return true
	}
	return false
}

type playbookJournal interface {
	ID() string
	RecordPlaybookConfirmation(time.Time) error
}

type playbookHold struct {
	nonce    string
	expires  time.Time                    // zero while the selection is being prepared
	batch    approval.FrozenPlaybookBatch // empty until the selection has been re-read
	change   approval.FrozenPlaybookChange
	decision approval.FrozenPlaybookDecision
	returnTo string // presentation only
}

type draftRowDetail struct {
	approval.PlaybookDraft
	CSRF, From                          string
	CanPublish, CanDecline, CanWithdraw bool
}

func draftControls(draft approval.PlaybookDraft, csrf, from string, publish, decline, withdraw bool) draftRowDetail {
	return draftRowDetail{draft, csrf, from, publish, decline, withdraw}
}

func draftTitle(draft approval.PlaybookDraft) string {
	for _, item := range []*approval.PlaybookItem{draft.Diff.After, draft.Diff.Before} {
		if item != nil && item.Title != "" {
			return item.Title
		}
	}
	return "Playbook draft"
}

type playbookPage struct {
	Scope, CSRF, SignalURL string
	Drafts                 []approval.PlaybookDraft
	Expected, More         int
	Incomplete             string
	CanConfirm             bool
	CanDecline             bool
	Dispositions           bool
	CanRestore             bool
	Button                 string
	Options                template.JS
}

func (s *Site) SetPlaybook(p Playbook) {
	s.playbook = &p
	s.playbookBusy = make(chan struct{}, 2)
	s.playbookHolds = make(map[string]playbookHold)
}

// No review request can choose where to read. Only current owner-queue IDs
// in the requested scope are eligible, including when a form is forged.
func playbookAsks(inbox approval.PlaybookInbox, scope string) []approval.PlaybookAsk {
	var asks []approval.PlaybookAsk
	for _, ask := range inbox.Asks {
		if ask.Scope == scope {
			asks = append(asks, ask)
		}
	}
	return asks
}

func (s *Site) readPlaybookDrafts(w http.ResponseWriter, r *http.Request, scope string, ids []string, preview bool) ([]approval.PlaybookDraft, error) {
	budget := approval.PlaybookDraftTimeout
	if preview {
		// Give a newly started service flight time to return a partial result
		// after its own deadline, while still bounding this caller's wait.
		budget += 2 * time.Second
	} else {
		select {
		case s.playbookBusy <- struct{}{}:
			defer func() { <-s.playbookBusy }()
		default:
			return nil, context.DeadlineExceeded
		}
	}
	deadline, err := reviewWorkDeadline(w, budget)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithDeadline(r.Context(), deadline)
	defer cancel()
	if preview {
		return s.playbook.Preview(ctx, scope, ids)
	}
	return s.playbook.Drafts(ctx, scope, ids)
}

func (s *Site) showPlaybook(w http.ResponseWriter, r *http.Request) {
	scope := strings.TrimPrefix(r.URL.Path, "/playbook/")
	var draftID string
	row := r.Header.Get("Beacon-Fragment") == "row"
	if r.URL.RawQuery != "" {
		// Read-only preview; never select a different ceremony or grant authority.
		draftID = r.URL.Query().Get("draft")
		if r.URL.RawQuery != "draft="+draftID || !approval.ValidID(draftID, "evt") || !row && r.Header.Get("Beacon-Preview") != "draft" {
			http.NotFound(w, r)
			return
		}
	}
	if s.playbook == nil || approval.PlaybookSubject(scope) == "" {
		http.NotFound(w, r)
		return
	}
	sess, err := s.lookupSessionWithReadLease(r)
	if err != nil {
		s.readSessionError(w, r, err)
		return
	}
	if r.Method == http.MethodHead {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		return
	}
	inbox, ok := s.playbook.Inbox()
	if !ok {
		if s.playbook.unsupported(w, "playbook_inbox") {
			return
		}
		playbookResult(w, http.StatusServiceUnavailable, "Playbook inbox unavailable. Try again after the next check.")
		return
	}
	page := playbookPage{Scope: scope, CSRF: sess.csrf, SignalURL: inbox.SignalURL,
		More: inbox.MoreAsks[scope], CanConfirm: sess.Kind == viaPasskey && s.playbook.missing("playbook_batch") == "", CanRestore: s.playbook.Restore != nil && s.playbook.missing("playbook_restore") == ""}
	status := http.StatusOK
	asks := playbookAsks(inbox, scope)
	if draftID != "" && !slices.ContainsFunc(asks, func(ask approval.PlaybookAsk) bool { return ask.ID == draftID }) {
		http.NotFound(w, r)
		return
	}
	// An explicit re-review must not reuse the cached version that just lost
	// its freshness check. Re-read only this eligible draft, on the existing
	// metered path, not the surrounding batch.
	fresh := draftID != "" && row && r.Header.Get("Beacon-Preview") == "fresh" && s.playbook.Drafts != nil
	if len(asks) != 0 {
		ids := make([]string, 0, len(asks))
		for _, ask := range asks {
			if !fresh || ask.ID == draftID {
				ids = append(ids, ask.ID)
			}
		}
		page.Expected = len(ids)
		page.Drafts, err = s.readPlaybookDrafts(w, r, scope, ids, !fresh)
		if r.Context().Err() != nil {
			return
		}
		if err != nil || len(page.Drafts) != len(ids) {
			status = http.StatusServiceUnavailable
			page.Incomplete = "The draft review did not finish. Confirmation is unavailable. Reload this page to try again."
			if errors.Is(err, approval.ErrPlaybookItemMismatch) {
				status, page.Incomplete = http.StatusConflict, playbookItemMismatch
			}
			page.CanConfirm = false
		}
	}
	// Don't hold revocation behind Signal or an unattended vault open. Only
	// render these drafts if this browser is still signed in when reads finish.
	s.sessionRequests.RLock()
	defer s.sessionRequests.RUnlock()
	if _, err := s.lookupSession(r); err != nil {
		s.readSessionError(w, r, err)
		return
	}
	if draftID != "" {
		// Share the existing bounded scope preview and its invalidation/budget.
		// Only the requested draft's content crosses the browser boundary.
		for _, draft := range page.Drafts {
			if draft.ID == draftID && draft.Scope == scope {
				if row {
					if fresh && !slices.ContainsFunc(asks, func(a approval.PlaybookAsk) bool { return a.ID == draft.ID && a.Proposer == draft.Proposer }) {
						break
					}
					complete := page.Incomplete == ""
					render(w, "draft-row-preview", http.StatusOK, draftRowDetail{PlaybookDraft: draft, CSRF: sess.csrf, From: "needs-you",
						CanPublish: page.CanConfirm && s.playbook.missing("playbook_batch") == "", CanDecline: complete && sess.Kind == viaPasskey && s.playbook.dispositions(inbox)})
					return
				}
				render(w, "playbook-draft-fragment", http.StatusOK, draft)
				return
			}
		}
		http.Error(w, "Draft preview unavailable", http.StatusServiceUnavailable)
		return
	}
	page.Dispositions = s.playbook.dispositions(inbox)
	page.CanDecline = page.Dispositions && sess.Kind == viaPasskey && page.Incomplete == ""
	render(w, "playbook-review", status, page)
}

func playbookSelection(asks []approval.PlaybookAsk, idsAndHashes, ticks []string) ([]string, map[string]string, map[string]bool, bool) {
	if len(idsAndHashes) == 0 || len(idsAndHashes) > approval.PlaybookBatchMax || len(ticks) > approval.PlaybookBatchMax {
		return nil, nil, nil, false
	}
	ids := make([]string, 0, len(idsAndHashes))
	hashes, read := make(map[string]string), make(map[string]bool)
	for _, selected := range idsAndHashes {
		id, hash, found := strings.Cut(selected, "/")
		if !found || len(hash) != len("sha256:")+64 || hashes[id] != "" || !slices.ContainsFunc(asks, func(a approval.PlaybookAsk) bool { return a.ID == id }) {
			return nil, nil, nil, false
		}
		ids = append(ids, id)
		hashes[id] = hash
	}
	for _, id := range ticks {
		// Ticking a source without selecting its draft is harmless.
		if hashes[id] != "" {
			read[id] = true
		}
	}
	return ids, hashes, read, true
}

func (s *Site) preparePlaybook(w http.ResponseWriter, r *http.Request, sess session) {
	j, ok := s.journal.(playbookJournal)
	if !ok || s.playbook == nil || sess.Kind != viaPasskey {
		http.Error(w, "Sign in with your passkey to confirm playbook changes.", http.StatusForbidden)
		return
	}
	hold, cleanup, err := s.beginPlaybookHold(sess)
	if err != nil {
		http.Error(w, "Session unavailable.", http.StatusForbidden)
		return
	}
	defer cleanup()
	scope := r.PostForm.Get("scope")
	if r.URL.RawQuery != "" || len(r.PostForm["scope"]) != 1 || approval.PlaybookSubject(scope) == "" {
		http.Error(w, "Choose one playbook scope.", http.StatusBadRequest)
		return
	}
	for key := range r.PostForm {
		switch key {
		case "selected", "read", "scope", "csrf", "from":
		default:
			http.Error(w, "Invalid playbook selection.", http.StatusBadRequest)
			return
		}
	}
	inbox, available := s.playbook.Inbox()
	if s.playbook.unsupported(w, "playbook_batch") {
		return
	}
	if !available {
		playbookResult(w, http.StatusServiceUnavailable, "Playbook inbox unavailable.")
		return
	}
	ids, hashes, read, ok := playbookSelection(playbookAsks(inbox, scope), r.PostForm["selected"], r.PostForm["read"])
	if !ok {
		playbookResult(w, http.StatusBadRequest, "Select up to 50 distinct open drafts in one scope.")
		return
	}
	drafts, err := s.readPlaybookDrafts(w, r, scope, ids, false)
	if errors.Is(err, approval.ErrPlaybookItemMismatch) {
		playbookResult(w, http.StatusConflict, playbookItemMismatch)
		return
	}
	if err != nil || len(drafts) != len(ids) {
		playbookResult(w, http.StatusConflict, fmt.Sprintf("Re-read %d of %d selected drafts, but the review did not finish. No claim sent. Return to Needs you and review again.", len(drafts), len(ids)))
		return
	}
	for i, d := range drafts {
		if d.ID != ids[i] || d.Hash != hashes[d.ID] {
			playbookResult(w, http.StatusConflict, "A selected draft no longer matches your review. Return to Needs you and review again.")
			return
		}
		if d.OutsideDerived() && !read[d.ID] {
			playbookResult(w, http.StatusBadRequest, "Tick “I read the source” for each selected outside-derived draft after reading its sources.")
			return
		}
	}
	hold.batch, err = approval.FreezePlaybookBatch(scope, drafts, read)
	if err != nil {
		playbookResult(w, http.StatusBadRequest, "Choose distinct drafts that do not change the same existing item.")
		return
	}
	hold.returnTo = draftReturn(r, scope, ids)
	s.publishPlaybookHold(w, r, sess, j, hold, playbookPage{Scope: scope, Drafts: drafts, CSRF: sess.csrf, Button: "Confirm and publish with passkey"}, nil, nil)
}

// Reserve before I/O. A second selection (including a different claim kind)
// replaces the first even if the new selection fails.
func (s *Site) beginPlaybookHold(sess session) (playbookHold, func(), error) {
	s.sessions.mu.Lock()
	defer s.sessions.mu.Unlock()
	_, err := s.currentSessionLocked(sess.Hash, s.sessions.clock.at(s.now()))
	hold := playbookHold{nonce: token()}
	if err == nil {
		s.playbookHolds[sess.Hash] = hold
	}
	return hold, func() {
		s.sessions.mu.Lock()
		defer s.sessions.mu.Unlock()
		current := s.playbookHolds[sess.Hash]
		if current.nonce == hold.nonce && current.expires.IsZero() {
			delete(s.playbookHolds, sess.Hash)
		}
	}, err
}

func (s *Site) publishPlaybookHold(w http.ResponseWriter, r *http.Request, sess session, j playbookJournal, hold playbookHold, batch playbookPage, change *playbookChangePage, decision *playbookDecisionPage) {
	challenge, err := s.playbookChallenge(j.ID(), sess.Hash, hold)
	if err != nil {
		playbookResult(w, http.StatusServiceUnavailable, "Passkey challenge unavailable.")
		return
	}
	options, _ := json.Marshal(map[string]any{
		"nonce": hold.nonce, "id": base64.RawURLEncoding.EncodeToString(sess.Credential),
		"challenge": base64.RawURLEncoding.EncodeToString(challenge), "rpId": s.signInRP().ID,
		"timeout": playbookLife.Milliseconds(),
	})
	s.sessionRequests.RLock()
	defer s.sessionRequests.RUnlock()
	if hold.decision.Hash() != "" && s.playbook.unsupported(w, approval.PlaybookDispositions) {
		return
	}
	s.sessions.mu.Lock()
	_, err = s.currentSessionLocked(sess.Hash, s.sessions.clock.at(s.now()))
	current := s.playbookHolds[sess.Hash]
	ok := err == nil && r.Context().Err() == nil && current.nonce == hold.nonce
	if ok {
		// Start the assertion window at publication, not at the start of draft I/O.
		hold.expires = s.sessions.clock.at(s.now()).Add(playbookLife)
		s.playbookHolds[sess.Hash] = hold
	}
	s.sessions.mu.Unlock()
	if !ok {
		playbookResult(w, http.StatusConflict, "Review expired or replaced. Start again from Needs you.")
		return
	}
	rowExpiry(w, hold.expires, s.reviewSessionTime)
	if change != nil {
		change.Options = template.JS(options)
		render(w, "playbook-change-confirm", http.StatusOK, change)
		return
	}
	if decision != nil {
		decision.Options = template.JS(options)
		name := "playbook-decline-confirm"
		if hold.decision.Kind() == approval.PlaybookWithdraw {
			name = "playbook-withdraw-confirm"
		}
		render(w, name, http.StatusOK, decision)
		return
	}
	batch.Options = template.JS(options)
	render(w, "playbook-confirm", http.StatusOK, batch)
}

func (s *Site) playbookChallenge(journalID, sessionHash string, hold playbookHold) ([]byte, error) {
	binding := approval.Object{
		"v": int64(1), "kind": "playbook_confirm", "origin": s.origin.URL(), "instance": journalID,
		"session": sessionHash, "nonce": hold.nonce, "scope": hold.batch.Scope(),
		"batch_sha256": hold.batch.Hash(), "sources_read": hold.batch.SourcesRead(),
	}
	if hold.change.Hash() != "" {
		binding["kind"], binding["scope"] = hold.change.Kind(), hold.change.Scope()
		delete(binding, "batch_sha256")
		binding["claim_sha256"], binding["sources_read"] = hold.change.Hash(), hold.change.SourcesRead()
	}
	if hold.decision.Hash() != "" {
		binding = approval.Object{
			"v": int64(1), "kind": hold.decision.Kind(), "origin": s.origin.URL(), "instance": journalID,
			"session": sessionHash, "nonce": hold.nonce, "decision_sha256": hold.decision.Hash(),
		}
	}
	b, err := approval.Canonical(binding)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(b)
	return sum[:], nil
}

// Caller holds sessions.mu. A sign-out or replacement cannot leave a usable
// confirmation behind. Nothing carries over from a sign-in or window assertion.
func (s *Site) prunePlaybookHolds(at time.Time) {
	at = s.sessions.clock.at(at)
	for key, hold := range s.playbookHolds {
		if _, active := s.sessions.active[key]; s.closing || !active || (!hold.expires.IsZero() && !at.Before(hold.expires)) {
			delete(s.playbookHolds, key)
		}
	}
}

func (s *Site) authorizePlaybook(r *http.Request, j playbookJournal, hash string) (playbookHold, []byte, time.Time, int) {
	s.sessions.mu.Lock()
	defer s.sessions.mu.Unlock()
	now := s.now()
	s.prunePlaybookHolds(now)
	sess, err := s.currentSessionLocked(hash, s.sessions.clock.at(now))
	if err != nil || sess.Kind != viaPasskey {
		return playbookHold{}, nil, time.Time{}, http.StatusForbidden
	}
	hold, ok := s.playbookHolds[hash]
	if !ok || (hold.batch.Hash() == "" && hold.change.Hash() == "" && hold.decision.Hash() == "") || subtle.ConstantTimeCompare([]byte(hold.nonce), []byte(r.PostForm.Get("nonce"))) != 1 {
		return playbookHold{}, nil, time.Time{}, http.StatusConflict
	}
	delete(s.playbookHolds, hash) // one attempt, even if verification or send fails
	if hold.decision.Hash() != "" && s.playbook.missing(approval.PlaybookDispositions) != "" {
		return playbookHold{}, nil, time.Time{}, http.StatusServiceUnavailable
	}
	challenge, err := s.playbookChallenge(j.ID(), hash, hold)
	if err != nil || !s.verifyPresenceAssertion(r, challenge, sess.Credential) {
		return playbookHold{}, nil, time.Time{}, http.StatusUnauthorized
	}
	at := s.now()
	sessionAt := s.sessions.clock.at(at)
	if !sessionAt.Before(hold.expires) || !sessionAt.Before(sess.deadline()) || r.Context().Err() != nil {
		return playbookHold{}, nil, time.Time{}, http.StatusConflict
	}
	if hold.decision.Hash() != "" {
		marker, ok := j.(decisionJournal)
		if !ok || marker.RecordDecisionAssertion(hold.decision.Kind(), at) != nil {
			return playbookHold{}, nil, time.Time{}, http.StatusServiceUnavailable
		}
	} else if err := j.RecordPlaybookConfirmation(at); err != nil {
		return playbookHold{}, nil, time.Time{}, http.StatusServiceUnavailable
	}
	return hold, sess.Credential, at, http.StatusOK
}

func (s *Site) finishPlaybook(w http.ResponseWriter, r *http.Request, sess session) {
	j, ok := s.journal.(playbookJournal)
	if !ok || s.playbook == nil || sess.Kind != viaPasskey {
		http.Error(w, "Sign in with your passkey to confirm playbook changes.", http.StatusForbidden)
		return
	}
	if r.URL.RawQuery != "" || len(r.PostForm) != 6 || !assertionFormFields(r.PostForm) {
		http.Error(w, "Passkey assertion required.", http.StatusBadRequest)
		return
	}
	if !s.confirming.TryLock() {
		playbookResult(w, http.StatusServiceUnavailable, "Another playbook confirmation is in progress. No claim sent. Return to your review and try again when it finishes.")
		return
	}
	defer s.confirming.Unlock()
	if _, err := reviewWorkDeadline(w, approval.PlaybookDraftTimeout+approval.PlaybookClaimTimeout); err != nil {
		playbookResult(w, http.StatusServiceUnavailable, "Could not start playbook confirmation. No claim sent.")
		return
	}
	hold, credential, at, status := s.authorizePlaybook(r, j, sess.Hash)
	if status != http.StatusOK {
		playbookResult(w, status, "No claim sent. Start again from Needs you and use a fresh passkey assertion.")
		return
	}
	// The count and a content-free journal marker were stored before I/O.
	// This send belongs to the service now, not to the browser request. No
	// auto-retry, outbox or fallback key.
	if hold.decision.Hash() != "" {
		if len(hold.decision.Refs()) != 1 {
			w = fullPageWriter(w)
		}
		s.finishPlaybookDecision(w, r, hold, credential, at)
		return
	}
	if hold.change.Hash() != "" {
		w = fullPageWriter(w)
		feature := "playbook_owners"
		if hold.change.Kind() == "playbook.restored" {
			feature = "playbook_restore"
		}
		if s.playbook.unsupported(w, feature) {
			return
		}
		s.finishPlaybookChange(w, hold.change, credential, at)
		return
	}
	if len(hold.batch.Refs()) != 1 {
		w = fullPageWriter(w)
	}
	if s.playbook.unsupported(w, "playbook_batch") {
		return
	}
	switch s.playbook.Confirm(hold.batch, credential, at) {
	case approval.PlaybookPublished:
		if !returnAfterRow(w, r, hold.returnTo, "Published in one release.") {
			playbookResult(w, http.StatusOK, "Signal published the selected drafts in one release.")
		}
	case approval.PlaybookNotSent:
		playbookResult(w, http.StatusServiceUnavailable, "No claim sent. Start again from Needs you and use a fresh passkey assertion.")
	case approval.PlaybookDraftChanged:
		playbookResult(w, http.StatusConflict, "A draft changed after preparation. No claim sent. Return to Needs you and review again.")
	case approval.PlaybookConflict:
		playbookResult(w, http.StatusConflict, "Signal refused the batch because its state conflicts with the review. Return to Needs you and review again.")
	case approval.PlaybookRefused:
		playbookResult(w, http.StatusBadGateway, "Signal refused this batch. Check ownership and review the current drafts in Signal.")
	default:
		playbookResult(w, http.StatusServiceUnavailable, "Beacon did not get confirmation. Check Signal before trying again: it may already have published the batch.")
	}
}

const playbookItemMismatch = "Signal draft change.item does not match diff.after. No selection can be confirmed from this review."

func playbookResult(w http.ResponseWriter, status int, message string) {
	render(w, "playbook-result", status, message)
}
