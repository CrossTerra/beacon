package review

import (
	"context"
	"errors"
	"io"
	"net/http"
	"slices"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/keychain"
	"github.com/CrossTerra/beacon/internal/passkey"
)

// A DispatchTurn holds the approval dispatcher for one review request. Release is idempotent and
// does nothing once Approve, ApproveWindow, Save or SaveSlot has taken the turn.
type DispatchTurn interface{ Release() }

// Actions are installed before serving. Without them the desk can show and decline proposals, not approve them.
type Actions struct {
	Supports func(approval.Action) bool
	Resolve  func(context.Context, approval.Proposal) (approval.Resolved, error)
	// Reserve waits for the dispatcher that approvals, window openings and settings saves share, until
	// ctx ends. Review reserves before it takes a held assertion, with ctx bounded by that assertion's
	// expiry, and passes the turn to one Approve, Save or SaveSlot call. An approval or save that
	// waited records no window proof. Nil does not wait.
	Reserve func(context.Context) (DispatchTurn, error)
	// TryReserve takes the dispatcher only if it is free now. Window opening and renewal use only
	// this and never wait; an approval or save tries it first and waits through Reserve only if it
	// fails. Nil does not reserve, and an approval or save then counts as waiting.
	TryReserve func() (DispatchTurn, bool)
	// Approve is only called with the exact held snapshots and key from the verified assertion. The
	// callback must not keep the vault key or attach it to work that outlives this request.
	Approve           func(turn DispatchTurn, items []approval.Frozen, credentialID, batchChallenge, key []byte, pin io.Closer) error
	BeforeUnseal      func(approval.Frozen) error // after verifying the assertion, before opening the write vault
	ApproveWindow     func(turn DispatchTurn, items []approval.Frozen, credentialID, challenge, key []byte, pins []io.Closer, grant approval.WindowGrant) error
	RetryWindow       func(string)
	WindowUnavailable string
	ReadBack          func(context.Context, approval.View) error
	CanReadBack       func(approval.Action) bool
	Targets           []CredentialTarget
	Save              func(context.Context, DispatchTurn, string, keychain.Secret, keychain.Secret, []byte) error
	CredentialTargets func() []CredentialTarget
	SaveSlot          func(context.Context, DispatchTurn, string, keychain.Secret, []byte) error
	ProviderStatus    func() string
	Checkouts         []Checkout
	RunModels         []string
	CanStopRun        func(string) bool
	StopRun           func(string) error
}

func (s *Site) SetActions(actions Actions) { s.actions = actions }

func (s *Site) decline(w http.ResponseWriter, r *http.Request) {
	ids, notes := r.PostForm["id"], r.PostForm["note"]
	if len(ids) != 1 || !approval.ValidID(ids[0], "apr") {
		http.NotFound(w, r)
		return
	}
	if len(notes) > 1 {
		http.Error(w, "submit at most one decline note", http.StatusBadRequest)
		return
	}
	version, valid := displayedVersion(r)
	if !valid {
		http.Error(w, "Invalid review version.", http.StatusBadRequest)
		return
	}
	id := ids[0]
	back := "/p/" + id
	if r.PostForm.Get("from") == "needs-you" {
		back = "/#needs-you"
	}
	switch err := s.declinePendingVersion(id, r.PostForm.Get("note"), version); {
	case err == nil:
		if !rowResult(w, "Declined.") {
			http.Redirect(w, r, back, http.StatusSeeOther)
		}
	case errors.Is(err, approval.ErrNotFound):
		http.NotFound(w, r)
	case errors.Is(err, approval.Invalid("/note")):
		http.Error(w, "decline note is invalid or too long", http.StatusBadRequest)
	case errors.Is(err, approval.ErrTransition):
		http.Error(w, "proposal is no longer pending", http.StatusConflict)
	case errors.Is(err, approval.ErrStale):
		http.Error(w, "This request changed or is no longer waiting for a decision.", http.StatusConflict)
	default:
		http.Error(w, "decline unavailable", http.StatusServiceUnavailable)
	}
}

func (s *Site) declinePendingVersion(id, note string, version int64) error {
	// Serialize with publishing a frozen review and committing an approval. A review of a
	// batch containing this proposal is no longer usable, regardless of which session held it.
	s.sessions.mu.Lock()
	defer s.sessions.mu.Unlock()
	decline := s.journal.Decline
	if version != 0 {
		j, ok := s.journal.(interface {
			DeclineVersion(string, string, int64, time.Time) error
		})
		if !ok {
			return approval.ErrStale
		}
		decline = func(id, note string, at time.Time) error { return j.DeclineVersion(id, note, version, at) }
	}
	if err := decline(id, note, s.now()); err != nil {
		return err
	}
	for nonce, h := range s.held {
		if slices.ContainsFunc(h.items, func(f approval.Frozen) bool { return f.ID == id }) {
			s.dropHeldLocked(nonce)
			h.close()
		}
	}
	return nil
}

func (s *Site) supports(a approval.Action) bool {
	return s.actions.Resolve != nil && (s.actions.Supports == nil || s.actions.Supports(a))
}

func (s *Site) canReadBack(a approval.Action) bool {
	return s.actions.ReadBack != nil && s.supports(a) && (s.actions.CanReadBack == nil || s.actions.CanReadBack(a))
}

func (s *Site) readBack(w http.ResponseWriter, r *http.Request, sess session) {
	if s.actions.ReadBack == nil {
		http.NotFound(w, r)
		return
	}
	id := r.PostForm.Get("id")
	if !approval.ValidID(id, "apr") {
		http.NotFound(w, r)
		return
	}
	v, _, err := s.journal.Get(id, s.now())
	if errors.Is(err, approval.ErrNotFound) {
		http.NotFound(w, r)
		return
	}
	if err == nil && !s.canReadBack(v.Type) {
		http.NotFound(w, r)
		return
	}
	if err == nil && v.Type == approval.Rules && sess.Kind != viaPasskey {
		http.Error(w, "Sign in with your passkey before checking a rules outcome.", http.StatusForbidden)
		return
	}
	if err == nil && v.Status == "outcome_unknown" {
		err = s.actions.ReadBack(r.Context(), v)
	}
	if err != nil {
		refused(w, "Read outcome", err)
		return
	}
	http.Redirect(w, r, "/p/"+id, http.StatusSeeOther)
}

type CredentialTarget struct {
	Service, Origin, Account, Workspace string
	Slot, Kind, Status                  string
}
type Checkout struct{ Name, Path string }

func (s *Site) hasSettings() bool {
	return s.state != ""
}

func (s *Site) settingsPage(w http.ResponseWriter, sess session, saved bool) {
	entries, err := s.signedInBrowsers(sess.Hash)
	if err != nil {
		http.Error(w, "session unavailable", sessionErrorStatus(err, http.StatusForbidden))
		return
	}
	targets := s.actions.Targets
	if s.actions.CredentialTargets != nil {
		targets = s.actions.CredentialTargets()
	}
	var providerStatus string
	if s.actions.ProviderStatus != nil {
		providerStatus = s.actions.ProviderStatus()
	}
	render(w, "settings", http.StatusOK, struct {
		Targets        []CredentialTarget
		Checkouts      []Checkout
		CSRF           string
		Saved          bool
		Browsers       []signedInBrowser
		Google         bool
		ProviderStatus string
	}{targets, s.actions.Checkouts, sess.csrf, saved, entries, s.google != nil, providerStatus})
}

func stoppableRun(v approval.View) bool {
	return v.Type == approval.Run && (v.Status == "executed" || v.Status == "outcome_unknown" && v.RunPGID > 1)
}

// A signed-in session may stop an existing run; it cannot start or approve one.
func (s *Site) stopRun(w http.ResponseWriter, r *http.Request) {
	id := r.PostForm.Get("id")
	if s.actions.StopRun == nil || !approval.ValidID(id, "apr") {
		http.NotFound(w, r)
		return
	}
	v, _, err := s.journal.Get(id, s.now())
	if err == nil && !stoppableRun(v) {
		err = approval.ErrTransition
	}
	if err == nil {
		err = s.actions.StopRun(id)
	}
	if err != nil {
		refused(w, "Stop run", err)
		return
	}
	http.Redirect(w, r, "/p/"+id, http.StatusSeeOther)
}

func (s *Site) changeCredentials(w http.ResponseWriter, r *http.Request) {
	if s.actions.Save == nil {
		http.NotFound(w, r)
		return
	}
	if r.URL.Path == "/settings/begin" {
		selection, ok := s.beginSelection(r)
		if !ok {
			http.Error(w, "passkey unavailable", http.StatusUnauthorized)
			return
		}
		var target *CredentialTarget
		for _, t := range s.actions.Targets {
			if t.Service == r.PostForm.Get("service") {
				target = &t
				break
			}
		}
		if target == nil {
			http.NotFound(w, r)
			return
		}
		creds, err := passkey.List(s.state)
		if err != nil || len(creds) == 0 {
			refused(w, "Save credentials", approval.Refusal{Code: "no_passkey"})
			return
		}
		page := ceremonyPage{Action: "/settings/save", Title: "Save provider credentials", Button: "Save with passkey", Target: target}
		s.challenge(w, creds[0], selection, held{target: target.Service}, page, func(instance string, nonce []byte) ([]byte, error) {
			return passkey.SettingsChallenge(s.origin.URL(), instance, nonce, target.Service, target.Origin, target.Account, target.Workspace)
		})
		return
	}
	turn, ok := s.awaitDispatcher(w, r, saveSettings, "Save credentials")
	if !ok {
		return
	}
	if turn != nil {
		defer turn.Release()
	}
	// The wait above held no lease. Hold one through the save and its response, as other
	// session-only routes do, so revocation cannot interleave with them.
	s.sessionRequests.RLock()
	defer s.sessionRequests.RUnlock()
	if _, err := s.lookupSession(r); err != nil {
		http.Error(w, "form refused", sessionErrorStatus(err, http.StatusForbidden))
		return
	}
	item, key := s.openAssertion(w, r, saveSettings)
	if key == nil {
		return
	}
	defer item.close()
	defer clear(key)
	isSlot := slices.ContainsFunc(s.actions.Targets, func(t CredentialTarget) bool { return t.Service == item.target && t.Slot != "" })
	if isSlot && s.actions.SaveSlot != nil {
		token, err := keychain.ActionSlotToken(r.PostForm)
		delete(r.Form, "slot_token")
		defer token.Clear()
		if err != nil {
			refused(w, "Save credential", approval.Refusal{Code: "credential_unavailable"})
			return
		}
		if err := s.actions.SaveSlot(r.Context(), turn, item.target, token, key); err != nil {
			refused(w, "Save credential", err)
			return
		}
		if sess, err := s.lookupSession(r); err == nil {
			s.settingsPage(w, sess, true)
		} else {
			http.Error(w, "session unavailable", sessionErrorStatus(err, http.StatusForbidden))
		}
		return
	}
	read, write, err := keychain.ActionTokens(r.PostForm)
	delete(r.Form, "read_token")
	delete(r.Form, "write_token")
	defer read.Clear()
	defer write.Clear()
	if err != nil {
		refused(w, "Save credentials", approval.Refusal{Code: "credential_unavailable"})
		return
	}
	if err := s.actions.Save(r.Context(), turn, item.target, read, write, key); err != nil {
		refused(w, "Save credentials", err)
		return
	}
	sess, err := s.lookupSession(r)
	if err != nil {
		http.Error(w, "session unavailable", sessionErrorStatus(err, http.StatusForbidden))
		return
	}
	s.settingsPage(w, sess, true)
}
