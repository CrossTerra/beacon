package review

import (
	"context"
	"errors"
	"io"
	"net/http"
	"slices"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/commandgate"
	"github.com/CrossTerra/beacon/internal/keychain"
	"github.com/CrossTerra/beacon/internal/passkey"
)

// ApprovalPin carries the directory pin and queue notice from a server-held review.
// QueueIfBusy is true only when the frozen card offered to queue the run.
type ApprovalPin struct {
	Pin         io.Closer
	QueueIfBusy bool
}

// Actions are installed before serving. Without them the desk can show and decline proposals, not approve them.
type Actions struct {
	Supports func(approval.Action) bool
	Resolve  func(context.Context, approval.Proposal) (approval.Resolved, error)
	// DispatcherBusy peeks at the dispatcher without taking it.
	DispatcherBusy func() bool
	// Approve is only called with the exact held snapshots and key from the verified assertion. The
	// callback must not keep the vault key or attach it to work that outlives this request.
	Approve                  func(items []approval.Frozen, credentialID, batchChallenge, key []byte, pins []ApprovalPin) error
	BeforeUnseal             func(approval.Frozen) error // after verifying the assertion, before opening the write vault
	ApproveWindow            func(items []approval.Frozen, credentialID, challenge, key []byte, pins []io.Closer, grant approval.WindowGrant) error
	RetryWindow              func(string)
	WindowUnavailable        string
	ReadBack                 func(context.Context, approval.View) error
	CanReadBack              func(approval.Action) bool
	Targets                  []CredentialTarget
	Save                     func(context.Context, string, keychain.Secret, keychain.Secret, []byte) error
	CredentialTargets        func() []CredentialTarget
	CredentialStatusSnapshot func() []CredentialTarget // no vault open after a save
	SaveSlot                 func(context.Context, string, keychain.Secret, []byte) error
	ProviderStatus           func() string
	Checkouts                []Checkout
	RunModels                []string
	CanStopRun               func(string) bool
	StopRun                  func(string) error
	// Command rules for the OpenCode gate (DEC-112). SaveCommandRule is called only after a verified
	// assertion bound the rule's statement. Nil leaves the controls off.
	// The work loop (DEC-113). Nil when the owner has not configured it. StartWorkLoop records Beacon's
	// proposal to start it, which still needs a passkey; StopWorkLoop only removes authority.
	WorkLoop      func() WorkLoopView
	StartWorkLoop func() (string, error)
	StopWorkLoop  func() error
	// RecordWorkLoopMessage journals a passkey-confirmed message before SendWorkLoopMessage posts it to
	// the loop's session (DEC-114). Neither retries.
	RecordWorkLoopMessage func(text, delivery string, at time.Time) error
	SendWorkLoopMessage   func(session, text, delivery string) error
	// AllowPermit approves one frozen command permit by a click under the open window, with the session's
	// passkey credential and the window's sequence as evidence.
	AllowPermit       func(f approval.Frozen, credentialID []byte, window int64) error
	SaveCommandRule   func(commandgate.Rule) error
	CommandRules      func() ([]commandgate.Rule, map[string]int, error)
	RemoveCommandRule func(string) error
	// CancelLoop is Cancel loop for a running loop or one that needs reapproval.
	CancelLoop func(string) error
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
	if v, _, err := s.journal.Get(id, s.now()); err == nil && v.Type == approval.ReviewLoop && (v.Status == approval.LoopRunning || v.Status == "needs_reapproval") {
		if version != 0 && version != v.Version {
			return approval.ErrStale
		}
		if err := s.cancelLoop(id); err != nil {
			return err
		}
		s.dropHeld(id)
		return nil
	}
	if v, _, err := s.journal.Get(id, s.now()); err == nil && v.CheckoutWait != nil && v.CheckoutWait.Approved {
		// An approved run still queued for its checkout can be cancelled before it starts.
		j, ok := s.journal.(interface {
			CancelQueuedRun(string, int64, time.Time) error
		})
		if !ok {
			return approval.ErrTransition
		}
		return j.CancelQueuedRun(id, version, s.now())
	}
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
	s.dropHeld(id)
	return nil
}

// refuseFinal closes a pending run whose review or approve-all preflight found a refusal that
// approving cannot lift, and discards any frozen review that lists it.
func (s *Site) refuseFinal(p approval.Proposal, code string) bool {
	j, ok := s.journal.(interface {
		Refuse(string, int64, string, time.Time) error
	})
	if !ok {
		return false
	}
	s.sessions.mu.Lock()
	defer s.sessions.mu.Unlock()
	if j.Refuse(p.ID, p.Version, code, s.now()) != nil {
		return false
	}
	s.dropHeld(p.ID)
	return true
}

// dropHeld discards every frozen review that lists id. Call with the sessions lock held.
func (s *Site) dropHeld(id string) {
	for nonce, h := range s.held {
		if slices.ContainsFunc(h.items, func(f approval.Frozen) bool { return f.ID == id }) {
			delete(s.held, nonce)
			h.close()
		}
	}
}

// cancelLoop ends a loop through the engine when it is configured, which also stops its runs, or
// otherwise in the journal, where Cancel loop and every child claim take the same lock.
func (s *Site) cancelLoop(id string) error {
	if s.actions.CancelLoop != nil {
		return s.actions.CancelLoop(id)
	}
	j, ok := s.journal.(interface {
		CancelLoop(string, time.Time) (approval.CancelledLoop, error)
	})
	if !ok {
		return approval.ErrTransition
	}
	_, err := j.CancelLoop(id, s.now())
	return err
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
	if err == nil && (!s.canReadBack(v.Type) || !v.ReadBackAllowed()) {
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

func (s *Site) showSettings(w http.ResponseWriter, r *http.Request) {
	if _, err := s.lookupSessionWithReadLease(r); err != nil {
		s.readSessionError(w, r, err)
		return
	}
	targets := s.credentialTargets()
	s.sessionRequests.RLock()
	defer s.sessionRequests.RUnlock()
	sess, err := s.lookupSession(r)
	if err != nil {
		s.readSessionError(w, r, err)
		return
	}
	s.settingsPage(w, sess, targets, false)
}

func (s *Site) credentialTargets() []CredentialTarget {
	if s.actions.CredentialTargets != nil {
		return s.actions.CredentialTargets()
	}
	return s.actions.Targets
}

func (s *Site) settingsPage(w http.ResponseWriter, sess session, targets []CredentialTarget, saved bool) {
	entries, err := s.signedInBrowsers(sess.Hash)
	if err != nil {
		http.Error(w, "session unavailable", sessionErrorStatus(err, http.StatusForbidden))
		return
	}
	var providerStatus string
	if s.actions.ProviderStatus != nil {
		providerStatus = s.actions.ProviderStatus()
	}
	var rules []commandRuleRow
	var rulesErr bool
	if s.actions.CommandRules != nil {
		saved, uses, err := s.actions.CommandRules()
		rulesErr = err != nil
		for _, r := range saved {
			rules = append(rules, commandRuleRow{ID: r.ID, Summary: ruleSummary(r), Seed: r.From == "seed", From: r.From,
				Added: r.AddedAt.UTC().Format("2006-01-02 15:04 UTC"), Uses: uses[r.ID]})
		}
	}
	render(w, "settings", http.StatusOK, struct {
		Targets         []CredentialTarget
		Checkouts       []Checkout
		CSRF            string
		Saved           bool
		Browsers        []signedInBrowser
		Google          bool
		ProviderStatus  string
		CommandRules    []commandRuleRow
		CommandRulesOn  bool
		CommandRulesErr bool
	}{targets, s.actions.Checkouts, sess.csrf, saved, entries, s.google != nil, providerStatus,
		rules, s.actions.CommandRules != nil, rulesErr})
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
	item, key, ok := s.openAssertion(w, r, saveSettings)
	if !ok {
		return
	}
	defer item.close()
	defer clear(key)
	showSaved := func() {
		clear(key)
		sess, err := s.lookupSession(r)
		if err != nil {
			http.Error(w, "session unavailable", sessionErrorStatus(err, http.StatusForbidden))
			return
		}
		targets := s.actions.Targets
		if s.actions.CredentialStatusSnapshot != nil {
			targets = s.actions.CredentialStatusSnapshot()
		}
		s.settingsPage(w, sess, targets, true)
	}
	isSlot := slices.ContainsFunc(s.actions.Targets, func(t CredentialTarget) bool { return t.Service == item.target && t.Slot != "" })
	if isSlot && s.actions.SaveSlot != nil {
		token, err := keychain.ActionSlotToken(r.PostForm)
		delete(r.Form, "slot_token")
		defer token.Clear()
		if err != nil {
			refused(w, "Save credential", approval.Refusal{Code: "credential_unavailable"})
			return
		}
		if err := s.actions.SaveSlot(r.Context(), item.target, token, key); err != nil {
			refusedAfterUse(w, "Save credential", err, reviewAgain(item))
			return
		}
		token.Clear()
		showSaved()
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
	if err := s.actions.Save(r.Context(), item.target, read, write, key); err != nil {
		refusedAfterUse(w, "Save credentials", err, reviewAgain(item))
		return
	}
	read.Clear()
	write.Clear()
	showSaved()
}
