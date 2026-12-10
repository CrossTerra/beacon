package review

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"html/template"
	"io"
	"maps"
	"net/http"
	"strings"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/passkey"
	"github.com/CrossTerra/beacon/internal/webauthn"
)

type held struct {
	selection
	challenge        []byte
	credential       []byte
	items            []approval.Frozen
	target           string // nonempty only for a separate settings assertion
	google           string // Google setup generation, never a generic credential save
	disconnectGoogle bool
	window           *approval.WindowGrant
	expires          time.Time
	gone             chan struct{} // closed when the published hold is removed
	pin              io.Closer
	pins             []io.Closer
	fromList         bool // presentation only; never used to authorize a write
}

type operation uint8

const (
	approveOneOrBatch operation = iota
	approveWindow
	saveSettings
	saveGoogle
	disconnectGoogle
)

func (h held) operation() operation {
	if h.disconnectGoogle {
		return disconnectGoogle
	}
	if h.google != "" {
		return saveGoogle
	}
	if h.target != "" {
		return saveSettings
	}
	if h.window != nil {
		return approveWindow
	}
	return approveOneOrBatch
}

func (o operation) label() string {
	switch o {
	case saveSettings:
		return "Save credentials"
	case saveGoogle:
		return "Save Google grants"
	}
	return "Approve actions"
}

func (h held) close() {
	closePins(h.pins)
	if h.pin != nil {
		_ = h.pin.Close()
	}
}

type selection struct {
	sid      string
	revision uint64
	csrf     string // used only when rendering the selection, never held
}

type approvalCard struct {
	Type approval.Action
	approval.Frozen
	AccountLabel, DestinationLabel string
	Destination, Facts, Fields     []field
	Exact, CSRF                    string
	SlackPreview                   *slackPreview
	RulesReview                    *approval.RulesReview
	GmailReview                    *approval.GmailReview
	FromList                       bool
}

// Allow ten actions averaging six seconds, or two averaging thirty on a busy machine.
// Each provider still has its own shorter allowance; this caps the whole resolve loop.
const freezeDeadline = 60 * time.Second
const runResolveDeadline = 12 * time.Second

var errFreezeDeadline = errors.New("freeze deadline")

func freezeStopped(w http.ResponseWriter, ctx context.Context) bool {
	if ctx.Err() == nil {
		return false
	}
	detail := "The review was canceled."
	deadline := context.Cause(ctx) == errFreezeDeadline
	timing := approval.ReviewTimingFrom(ctx)
	if deadline {
		detail = "Checking this selection took too long. If reviewing a batch, select fewer actions at once."
	} else {
		timing.Cancelled = true
	}
	freezeRefused(w, timing, approval.Refusal{Code: "unavailable", Detail: detail}, deadline)
	return true
}

func freezeRefused(w http.ResponseWriter, timing *approval.ReviewTiming, err error, deadline bool) {
	r := reviewRefusal(err)
	timing.Refused(r.Code)
	if deadline {
		detail := strings.TrimSuffix(strings.TrimSpace(r.Detail), ".")
		r.Detail = timing.TimeoutDetail()
		if detail != "" {
			r.Detail = detail + ". " + r.Detail
		}
	}
	renderRefusal(w, "Resolve approval", r)
}

func (s *Site) freeze(w http.ResponseWriter, r *http.Request, sess session) {
	revision, ok := s.beginSelection(r)
	if !ok {
		http.Error(w, "passkey unavailable", http.StatusUnauthorized)
		return
	}
	if s.state == "" || s.actions.Resolve == nil {
		http.Error(w, "approval unavailable", http.StatusConflict)
		return
	}
	ids := r.PostForm["id"]
	if len(ids) == 0 || len(ids) > 10 {
		http.Error(w, "select one to ten actions", http.StatusBadRequest)
		return
	}
	version, valid := displayedVersion(r)
	if !valid || version != 0 && len(ids) != 1 {
		http.Error(w, "Invalid review version.", http.StatusBadRequest)
		return
	}
	selection := make(map[string]bool, len(ids))
	for _, id := range ids {
		if selection[id] || !approval.ValidID(id, "apr") {
			http.Error(w, "selection refused", http.StatusBadRequest)
			return
		}
		selection[id] = true
	}
	pending, err := s.journal.Pending(s.now())
	if err != nil {
		http.Error(w, "journal unavailable", http.StatusServiceUnavailable)
		return
	}
	// The list and challenge follow the same journal order, regardless of how the form encoded its ids.
	var proposals []approval.Proposal
	for _, p := range pending {
		if selection[p.ID] {
			if version != 0 && version != p.Version {
				http.Error(w, "This request changed since you opened it.", http.StatusConflict)
				return
			}
			if s.windowControls(p.ID, s.now(), session{}).Covered {
				http.Error(w, "This request is covered by approve-all", http.StatusConflict)
				return
			}
			if len(ids) > 1 && !p.BatchEligible() {
				http.Error(w, "This request needs its own passkey approval", http.StatusBadRequest)
				return
			}
			if p.Type == approval.Rules && sess.Kind != viaPasskey {
				http.Error(w, "Sign in with your passkey before reviewing rules.", http.StatusForbidden)
				return
			}
			if !s.supports(p.Type) {
				http.Error(w, "approval unavailable for this action", http.StatusConflict)
				return
			}
			proposals = append(proposals, p)
		}
	}
	if len(proposals) != len(ids) {
		http.Error(w, "selection no longer pending", http.StatusConflict)
		return
	}
	selected := ""
	if models, ok := r.PostForm["model"]; ok {
		if len(proposals) != 1 || proposals[0].Type != approval.Run || len(models) != 1 || models[0] == "" {
			http.Error(w, "model selection refused", http.StatusBadRequest)
			return
		}
		selected = models[0]
	}
	creds, err := passkey.List(s.state)
	if err != nil || len(creds) == 0 {
		refused(w, "Resolve approval", approval.Refusal{Code: "no_passkey"})
		return
	}
	parent, timing := approval.WithReviewTiming(r.Context())
	timing.Actions = len(proposals)
	ready := false
	defer func() { s.LogPreflight(timing, ready) }()
	deadline, err := reviewWorkDeadline(w, freezeDeadline)
	if err != nil {
		timing.Cancelled = parent.Err() != nil
		http.Error(w, "preparation unavailable", http.StatusServiceUnavailable)
		return
	}
	ctx, cancel := context.WithDeadlineCause(parent, deadline, errFreezeDeadline)
	defer cancel()
	ctx = approval.WithBoundedCredentialWait(ctx)
	item := held{fromList: len(ids) == 1 && r.PostForm.Get("from") == "needs-you"}
	defer func() { item.close() }()
	var cards []approvalCard
	var hashes []string
	for _, p := range proposals {
		if freezeStopped(w, ctx) {
			return
		}
		candidate := p
		if selected != "" {
			candidate.Params = maps.Clone(p.Params)
			candidate.Params["model"] = selected
		}
		timing.Deadline = false
		resolved, err := s.resolveSelection(ctx, candidate)
		if freezeStopped(w, ctx) {
			if resolved.Pin != nil {
				_ = resolved.Pin.Close()
			}
			return
		}
		if err != nil {
			freezeRefused(w, timing, err, timing.Deadline)
			return
		}
		if resolved.Pin != nil {
			if p.Type != approval.Run || len(proposals) != 1 {
				_ = resolved.Pin.Close()
				freezeRefused(w, timing, approval.ErrTransition, false)
				return
			}
			item.pin = resolved.Pin
		}
		f, err := resolved.Freeze(p, selected)
		if err != nil {
			freezeRefused(w, timing, err, false)
			return
		}
		b, err := approval.Canonical(f.Params)
		if err != nil {
			freezeRefused(w, timing, err, false)
			return
		}
		item.items = append(item.items, f)
		hashes = append(hashes, f.Hash)
		cards = append(cards, approvalCard{Type: p.Type, Frozen: f,
			AccountLabel: resolved.AccountLabel, DestinationLabel: resolved.DestinationLabel,
			Destination: fields(f.Destination), Facts: fields(resolved.Facts), Fields: fields(f.Params), Exact: string(b),
			SlackPreview: slackDraft(p.Type, f.Params), RulesReview: resolved.RulesReview, GmailReview: resolved.GmailReview, FromList: item.fromList})
	}
	if freezeStopped(w, ctx) {
		return
	}
	page := ceremonyPage{Action: "/approve", Title: "Approve these frozen actions", Button: "Approve with passkey", Cards: cards}
	if item.fromList {
		page.ReturnTo = "/#row-" + ids[0]
	}
	ready = s.challenge(w, creds[0], revision, item, page, func(instance string, nonce []byte) ([]byte, error) {
		return passkey.ApprovalChallenge(s.origin.URL(), instance, nonce, hashes)
	})
	item.pin = nil // challenge either owns it now or has closed it
}

func (s *Site) resolveSelection(ctx context.Context, p approval.Proposal) (approval.Resolved, error) {
	if p.Type == approval.Merge || p.Type == approval.PRCreate || p.Type == approval.Post || p.Type == approval.GmailSend {
		return s.actions.Resolve(ctx, p)
	}
	// Local run resolution has no deadline of its own and cannot join a batch.
	ctx, cancel := context.WithTimeout(ctx, runResolveDeadline)
	defer cancel()
	resolved, err := s.actions.Resolve(ctx, p)
	if ctx.Err() == context.DeadlineExceeded {
		if resolved.Pin != nil {
			_ = resolved.Pin.Close()
		}
		return approval.Resolved{}, approval.Refusal{Code: "unavailable", Detail: "Checking the local run took too long."}
	}
	return resolved, err
}

func (s *Site) buildHold(cred passkey.Stored, rev selection, item held, instance string,
	build func(instance string, nonce []byte) ([]byte, error)) (string, held, template.JS, error) {
	nonce := make([]byte, 32)
	rand.Read(nonce)
	challenge, err := build(instance, nonce)
	if err != nil {
		return "", held{}, "", err
	}
	key := base64.RawURLEncoding.EncodeToString(nonce)
	// Only the server's held operation selects the consumer. Disconnect needs
	// verified presence but no PRF or write-vault key.
	options := map[string]string{
		"kind": "assert", "rpId": rpID(s.origin.Host()), "nonce": key,
		"challenge": base64.RawURLEncoding.EncodeToString(challenge),
		"salt":      base64.RawURLEncoding.EncodeToString(cred.Salt), "id": base64.RawURLEncoding.EncodeToString(cred.ID),
	}
	if item.disconnectGoogle {
		options["kind"] = "presence"
		delete(options, "salt")
	}
	opts, err := json.Marshal(options)
	item.selection, item.challenge, item.credential = rev, challenge, cred.ID
	item.selection.csrf = ""
	return key, item, template.JS(opts), err
}

func (s *Site) challenge(w http.ResponseWriter, cred passkey.Stored, rev selection, item held, page ceremonyPage,
	build func(instance string, nonce []byte) ([]byte, error)) bool {
	defer func() { item.close() }()
	j, ok := s.journal.(interface{ ID() string })
	if !ok {
		http.Error(w, "passkey unavailable", http.StatusServiceUnavailable)
		return false
	}
	at := s.now()
	key, hold, opts, err := s.buildHold(cred, rev, item, j.ID(), build)
	if err != nil {
		http.Error(w, "passkey unavailable", http.StatusInternalServerError)
		return false
	}
	s.sessionRequests.RLock()
	defer s.sessionRequests.RUnlock()
	s.sessions.mu.Lock()
	_, ok = s.currentHold(hold, s.now())
	if !ok {
		s.sessions.mu.Unlock()
		http.Error(w, "selection no longer current", http.StatusConflict)
		return false
	}
	// Resolution runs outside the lock. Do not publish a fresh hold for a proposal
	// that was declined (or otherwise stopped being pending) during that work.
	for _, f := range item.items {
		v, _, err := s.journal.Get(f.ID, at)
		if err != nil || !v.Approvable() || v.Version != f.Version {
			s.sessions.mu.Unlock()
			http.Error(w, "selection no longer pending", http.StatusConflict)
			return false
		}
	}
	if s.held == nil {
		s.held = make(map[string]held)
	}
	if item.google != "" {
		s.pruneGoogleLocked(s.now(), "")
		if p := s.googlePending; p == nil || p.id != item.google || p.grant == nil {
			s.sessions.mu.Unlock()
			http.Error(w, "Google setup is no longer current", http.StatusConflict)
			return false
		}
		for nonce, old := range s.held {
			if old.google == item.google {
				s.dropHeldLocked(nonce)
			}
		}
	}
	if item.disconnectGoogle {
		for nonce, old := range s.held {
			if old.disconnectGoogle && old.sid == rev.sid {
				s.dropHeldLocked(nonce)
			}
		}
	}
	// Journal checks can sweep expired proposals to disk; start the ceremony after those checks.
	hold.expires = s.now().Add(2 * time.Minute)
	hold.gone = make(chan struct{})
	s.held[key] = hold
	item.pin, item.pins = nil, nil
	s.sessions.mu.Unlock()
	page.JSON, page.CSRF = opts, rev.csrf
	for i := range page.Cards {
		page.Cards[i].CSRF = rev.csrf
	}
	name := "ceremony"
	if item.window != nil {
		name = "approve-all"
	}
	rowExpiry(w, hold.expires, s.now)
	return render(w, name, http.StatusOK, page)
}

// Revoke as soon as an authenticated selection begins, including one that cannot resolve.
func (s *Site) beginSelection(r *http.Request) (selection, bool) {
	value := sessionID(r, s.origin)
	id := sessionHash(value)
	s.sessions.mu.Lock()
	defer s.sessions.mu.Unlock()
	at := s.now()
	sess, err := s.currentSessionLocked(id, s.sessions.clock.at(at))
	if err != nil {
		return selection{}, false
	}
	s.pruneHeld(at, id)
	sess.revision++
	s.sessions.active[id] = sess
	return selection{sid: id, revision: sess.revision, csrf: csrfToken(value)}, true
}

func (s *Site) currentSelection(rev selection, at time.Time) (session, bool) {
	sess, err := s.currentSessionLocked(rev.sid, s.sessions.clock.at(at))
	return sess, err == nil && sess.revision == rev.revision
}

// Disconnect is independent of the selection revision that controls setup and approvals.
// A save invalidates pending disconnects so they cannot revoke a newly saved grant.
func (s *Site) currentHold(h held, at time.Time) (session, bool) {
	if h.disconnectGoogle {
		sess, err := s.currentSessionLocked(h.sid, s.sessions.clock.at(at))
		return sess, err == nil && sess.Kind == viaPasskey
	}
	return s.currentSelection(h.selection, at)
}

// pruneHeld runs with sessions.mu held. An empty sid prunes expired items only.
func (s *Site) pruneHeld(at time.Time, sid string) {
	s.pruneQuestionHolds(at)
	s.prunePlaybookHolds(at)
	s.prunePersonalHolds(s.sessions.clock.at(at))
	s.pruneGoogleLocked(at, sid)
	if len(s.googleDevices) != 0 {
		s.pruneGoogleDevicesLocked(s.sessions.clock.at(at))
	}
	for k, h := range s.held {
		if _, current := s.currentHold(h, at); !current || !h.disconnectGoogle && h.sid == sid || !at.Before(h.expires) {
			s.dropHeldLocked(k)
			h.close()
		}
	}
}

func (s *Site) ExpireChallenges(at time.Time) {
	s.sessions.mu.Lock()
	defer s.sessions.mu.Unlock()
	if s.closing {
		return
	}
	sessionAt := s.sessions.clock.at(at)
	if s.pruneSessionsLocked(sessionAt) {
		s.persistSessionsLocked()
	} else {
		s.flushSessionUseLocked(sessionAt)
	}
	s.pruneHeld(at, "")
}

func (s *Site) CloseChallenges() {
	s.sessions.mu.Lock()
	defer s.sessions.mu.Unlock()
	s.closing = true
	s.pruneHeld(s.now(), "")
}

// heldChallenge finds this session's live hold for op. Only takeChallenge removes it.
func (s *Site) heldChallenge(r *http.Request, op operation, take bool) (held, bool) {
	at := s.now()
	key, sid := r.PostForm.Get("nonce"), sessionHash(sessionID(r, s.origin))
	s.sessions.mu.Lock()
	defer s.sessions.mu.Unlock()
	s.pruneHeld(at, "")
	item, ok := s.held[key]
	if !ok || subtle.ConstantTimeCompare([]byte(item.sid), []byte(sid)) != 1 || op != item.operation() {
		return held{}, false
	}
	if take {
		s.dropHeldLocked(key)
	}
	return item, true
}

func (s *Site) takeChallenge(r *http.Request, op operation) (held, bool) {
	return s.heldChallenge(r, op, true)
}

func challengeRefused(w http.ResponseWriter) {
	http.Error(w, "passkey challenge refused: the review expired, was replaced, or is no longer current", http.StatusConflict)
}

const (
	dispatcherBusyDetail = "Beacon was busy with approve-all or another approval until this passkey approval expired. " +
		"The approval was not used and nothing changed. Review it again"
	dispatcherStoppedDetail = "Beacon stopped before it could use this passkey approval. The approval was not used"
	selectionChangedDetail  = "This request changed or is no longer pending. The approval was not used and nothing changed"
	windowChangedDetail     = "Approve-all was opened or renewed while this waited. The approval was not used and nothing changed. Review it again"
	windowBusyDetail        = "Beacon is busy with approve-all or another approval. Approve-all was not opened and the passkey " +
		"approval was not used. Try again in a moment"
)

var (
	errHoldGone         = errors.New("hold removed")
	errSelectionChanged = errors.New("selection changed")
	errWindowChanged    = errors.New("window opened")
)

// windowSeen is the approve-all window, by sequence, that was live when an assertion was
// verified before waiting for the dispatcher. The zero value means it was not observed.
type windowSeen struct {
	observed bool
	sequence int64
}

// awaitDispatcher reserves the approval dispatcher before the held assertion is taken, so a
// refusal here leaves the assertion unused. Only an assertion that verifies against the exact
// hold still published for a current selection of this session and operation, for requests the
// journal can still approve at their frozen versions, waits.
//
// Admission is registered under the session lock: the checks, the hold's removal signal and the
// journal's change signal are taken together, so a sign-out, new selection, other submission,
// withdrawal or window opening at any later point, including during response setup, ends the
// wait at once with the assertion unused. The wait itself holds no session lock or lease, and
// ends at one absolute deadline, the hold's original expiry. Waiting does not extend the hold:
// openAssertion checks it again, with the selection, the requests and the window observed here,
// before the assertion is used, and commitApproval checks its expiry before committing.
// A nil turn with true reserves nothing: either approvals here do not share a dispatcher, or
// openAssertion will refuse (and use up) the assertion as before, and an approval or save
// without a turn is refused.
func (s *Site) awaitDispatcher(w http.ResponseWriter, r *http.Request, op operation, label string) (DispatchTurn, windowSeen, bool) {
	if s.actions.Reserve == nil {
		return nil, windowSeen{}, true
	}
	key := r.PostForm.Get("nonce")
	item, ok := s.heldChallenge(r, op, false)
	if !ok {
		challengeRefused(w)
		return nil, windowSeen{}, false
	}
	creds, err := passkey.List(s.state)
	if err != nil {
		return nil, windowSeen{}, true
	}
	// Take the change signal before the checks, so no change after them is missed.
	changes := s.journalChanges()
	s.sessions.mu.Lock()
	now := s.now()
	hold, published := s.heldPublishedLocked(key, item, now)
	verified := published && s.assertionVerifies(r, item, creds)
	approvable := verified && s.heldStillApprovable(item, now)
	var seen windowSeen
	var deadline time.Time
	if approvable {
		seen = s.windowSeen(now)
		// One absolute deadline at the hold's original expiry; later stalls cannot move it.
		deadline = time.Now().Add(item.expires.Sub(s.now()))
	}
	s.sessions.mu.Unlock()
	switch {
	case !published:
		challengeRefused(w)
		return nil, windowSeen{}, false
	case !verified:
		return nil, windowSeen{}, true
	case !approvable:
		refused(w, label, approval.Refusal{Code: "selection_changed", Detail: selectionChangedDetail})
		return nil, windowSeen{}, false
	}
	ctx, cancel := context.WithDeadline(r.Context(), deadline)
	defer cancel()
	wait, stop := context.WithCancelCause(ctx)
	defer stop(nil)
	go s.watchAdmitted(wait, stop, hold.gone, changes, item, seen)
	// The listener's WriteTimeout would end a long wait; allow the wait, then the usual budget.
	if setWriteDeadline(w, deadline.Add(writeTimeout)) != nil {
		http.Error(w, "approval unavailable", http.StatusServiceUnavailable)
		return nil, windowSeen{}, false
	}
	var turn DispatchTurn
	if wait.Err() == nil {
		turn, err = s.actions.Reserve(wait)
	} else {
		err = wait.Err()
	}
	if err != nil {
		switch cause := context.Cause(wait); {
		case errors.Is(cause, errHoldGone):
			challengeRefused(w)
		case errors.Is(cause, errSelectionChanged):
			refused(w, label, approval.Refusal{Code: "selection_changed", Detail: selectionChangedDetail})
		case errors.Is(cause, errWindowChanged):
			refused(w, label, approval.Refusal{Code: "selection_changed", Detail: windowChangedDetail})
		case r.Context().Err() == nil && errors.Is(ctx.Err(), context.DeadlineExceeded):
			refused(w, label, approval.Refusal{Code: "busy", Detail: dispatcherBusyDetail})
		default:
			refused(w, label, approval.Refusal{Code: "unavailable", Detail: dispatcherStoppedDetail})
		}
		return nil, windowSeen{}, false
	}
	if !s.now().Before(item.expires) {
		turn.Release()
		refused(w, label, approval.Refusal{Code: "busy", Detail: dispatcherBusyDetail})
		return nil, windowSeen{}, false
	}
	if responseWriteBudget(w, writeTimeout) != nil {
		turn.Release()
		http.Error(w, "approval unavailable", http.StatusServiceUnavailable)
		return nil, windowSeen{}, false
	}
	return turn, seen, true
}

// watchAdmitted ends an admitted wait as soon as its hold is removed, or a journal change makes
// a request unapprovable or records a window opening since the assertion was verified. It only
// shortens the wait: openAssertion makes the authoritative checks under the session lock.
func (s *Site) watchAdmitted(ctx context.Context, stop context.CancelCauseFunc, gone, changes <-chan struct{}, item held, seen windowSeen) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-gone:
			stop(errHoldGone)
			return
		case <-changes:
			changes = s.journalChanges()
			if !s.heldStillApprovable(item, s.now()) {
				stop(errSelectionChanged)
				return
			}
			if s.windowReplaced(seen, s.now()) {
				stop(errWindowChanged)
				return
			}
		}
	}
}

// journalChanges is closed after the journal's next durable action. Nil never fires.
func (s *Site) journalChanges() <-chan struct{} {
	if j, ok := s.journal.(interface{ Changes() <-chan struct{} }); ok {
		return j.Changes()
	}
	return nil
}

// tryDispatcher takes the dispatcher for a window opening or renewal only if it is free now.
// Opening or renewing does not wait: a queued opening could race with End now or beacon lock.
// It takes the dispatcher before the held assertion, so busy leaves the assertion unused.
func (s *Site) tryDispatcher(w http.ResponseWriter) (DispatchTurn, bool) {
	if s.actions.TryReserve == nil {
		return nil, true
	}
	turn, ok := s.actions.TryReserve()
	if !ok {
		refused(w, "Approve actions", approval.Refusal{Code: "busy", Detail: windowBusyDetail})
		return nil, false
	}
	return turn, true
}

// heldPublishedLocked runs with sessions.mu held. It returns the hold key still names if that is
// the same hold, for a current selection, before its expiry.
func (s *Site) heldPublishedLocked(key string, item held, now time.Time) (held, bool) {
	h, ok := s.held[key]
	if !ok || subtle.ConstantTimeCompare(h.challenge, item.challenge) != 1 {
		return held{}, false
	}
	_, current := s.currentHold(h, now)
	return h, current && now.Before(h.expires)
}

// dropHeldLocked runs with sessions.mu held. It unpublishes a hold and ends any wait admitted on it.
func (s *Site) dropHeldLocked(key string) {
	h, ok := s.held[key]
	if !ok {
		return
	}
	delete(s.held, key)
	if h.gone != nil {
		close(h.gone)
	}
}

// heldStillApprovable reads the journal, as publishing the hold did, and writes nothing beyond
// the expiry sweep every journal read makes. The final checks at commit are unchanged.
func (s *Site) heldStillApprovable(item held, at time.Time) bool {
	for _, f := range item.items {
		v, _, err := s.journal.Get(f.ID, at)
		if err != nil || !v.Approvable() || v.Version != f.Version {
			return false
		}
	}
	return true
}

// windowSeen records the live window, if any, when an assertion is verified.
func (s *Site) windowSeen(now time.Time) windowSeen {
	seen := windowSeen{observed: true}
	if j, ok := s.journal.(windowJournal); ok && s.canOpenWindow() {
		if w, err := j.Window(now); err == nil && w != nil {
			seen.sequence = w.Sequence
		}
	}
	return seen
}

// windowReplaced reports whether a window other than the one live at verification is now open.
// A window that only ended is not a replacement; with none live, the assertion is no window's proof.
func (s *Site) windowReplaced(seen windowSeen, now time.Time) bool {
	if !seen.observed {
		return false
	}
	current := s.windowSeen(now).sequence
	return current != 0 && current != seen.sequence
}

func assertionField(r *http.Request, name string) []byte {
	b, err := base64.RawURLEncoding.Strict().DecodeString(r.PostForm.Get(name))
	if err != nil {
		return nil
	}
	return b
}

// assertionVerifies checks the submitted assertion against a hold without using it: it records
// no sign count, renews no session and leaves the hold in place. Only openAssertion uses it.
func (s *Site) assertionVerifies(r *http.Request, item held, creds []passkey.Stored) bool {
	id := assertionField(r, "credential_id")
	rp := webauthn.RelyingParty{ID: rpID(s.origin.Host()), Origin: s.origin.URL()}
	for _, cred := range creds {
		if subtle.ConstantTimeCompare(cred.ID, id) == 1 && subtle.ConstantTimeCompare(item.credential, id) == 1 {
			_, err := webauthn.VerifyAssertion(rp, item.challenge, cred.Credential(), id,
				assertionField(r, "client_data_json"), assertionField(r, "authenticator_data"), assertionField(r, "signature"))
			return err == nil
		}
	}
	return false
}

// openAssertion takes the hold and uses its assertion. Under the session lock it checks the
// selection and the hold's expiry before verifying, and the expiry again where the sign count
// is published, so an assertion is never used after its hold expired. After a wait (seen is
// observed) it also refuses, unused, a request that became unapprovable or a window opened or
// renewed since the assertion was verified, so no proof is credited to a replacement window.
func (s *Site) openAssertion(w http.ResponseWriter, r *http.Request, op operation, seen windowSeen) (held, []byte) {
	item, ok := s.takeChallenge(r, op)
	if !ok {
		challengeRefused(w)
		return held{}, nil
	}
	defer func() { item.close() }()
	creds, err := passkey.List(s.state)
	if err != nil {
		http.Error(w, "passkey assertion refused", http.StatusConflict)
		return held{}, nil
	}
	raw := func(name string) []byte { return assertionField(r, name) }
	id := raw("credential_id")
	rp := webauthn.RelyingParty{ID: rpID(s.origin.Host()), Origin: s.origin.URL()}
	for _, cred := range creds {
		if subtle.ConstantTimeCompare(cred.ID, id) != 1 || subtle.ConstantTimeCompare(item.credential, id) != 1 {
			continue
		}
		// Do not let a window opening overtake verification and make an
		// assertion for an earlier window look fresh for its replacement.
		s.sessions.mu.Lock()
		now := s.now()
		if _, live := s.currentHold(item, now); !live || !now.Before(item.expires) {
			s.sessions.mu.Unlock()
			http.Error(w, "selection no longer current", http.StatusConflict)
			return held{}, nil
		}
		if seen.observed {
			detail := ""
			if !s.heldStillApprovable(item, now) {
				detail = selectionChangedDetail
			} else if s.windowReplaced(seen, now) {
				detail = windowChangedDetail
			}
			if detail != "" {
				s.sessions.mu.Unlock()
				refused(w, op.label(), approval.Refusal{Code: "selection_changed", Detail: detail})
				return held{}, nil
			}
		}
		assertion, err := webauthn.VerifyAssertion(rp, item.challenge, cred.Credential(), id,
			raw("client_data_json"), raw("authenticator_data"), raw("signature"))
		// Verification takes time. Decide freshness again where the sign count is published,
		// and renew the session from that same instant.
		used := s.now()
		_, live := s.currentHold(item, used)
		fresh := live && used.Before(item.expires)
		verified := err == nil && fresh && passkey.NoteSignCount(s.state, id, assertion.SignCount) == nil
		current := verified && s.noteSessionAssertionAtLocked(w, r, item, id, used)
		s.sessions.mu.Unlock()
		if err == nil && !fresh {
			http.Error(w, "selection no longer current", http.StatusConflict)
			return held{}, nil
		}
		if !verified {
			break
		}
		if !current {
			http.Error(w, "selection no longer current", http.StatusConflict)
			return held{}, nil
		}
		if op == approveOneOrBatch && len(item.items) == 1 && s.actions.BeforeUnseal != nil {
			if err := s.actions.BeforeUnseal(item.items[0]); err != nil {
				refused(w, "Approve actions", err)
				return held{}, nil
			}
		}
		prf := raw("prf_output")
		delete(r.PostForm, "prf_output")
		delete(r.Form, "prf_output")
		defer clear(prf)
		key, err := passkey.OpenVault(s.state, id, prf, rp.Origin)
		if errors.Is(err, passkey.ErrReset) {
			http.Error(w, "stop beacon serve and run beacon setup --reset-passkeys", http.StatusConflict)
			return held{}, nil
		}
		if err == nil {
			s.sessions.mu.Lock()
			_, current := s.currentSelection(item.selection, s.now())
			s.sessions.mu.Unlock()
			if !current {
				clear(key)
				http.Error(w, "selection no longer current", http.StatusConflict)
				return held{}, nil
			}
			authorized := item
			item.pin, item.pins = nil, nil
			return authorized, key
		}
		break
	}
	http.Error(w, "passkey assertion refused", http.StatusUnauthorized)
	return held{}, nil
}

func (s *Site) consume(w http.ResponseWriter, r *http.Request, op operation) {
	var turn DispatchTurn
	var seen windowSeen
	ok := true
	if op == approveWindow {
		turn, ok = s.tryDispatcher(w)
	} else {
		turn, seen, ok = s.awaitDispatcher(w, r, op, "Approve actions")
	}
	if !ok {
		return
	}
	if turn != nil {
		defer turn.Release()
	}
	item, key := s.openAssertion(w, r, op, seen)
	if key == nil {
		return
	}
	defer item.close()
	defer clear(key)
	if err := s.commitApproval(item, key, turn); err != nil {
		refused(w, "Approve actions", err)
		return
	}
	if op == approveOneOrBatch && len(item.items) == 1 && rowResult(w, "Approval recorded. Check the request for its outcome.") {
		return
	}
	if item.fromList && len(item.items) == 1 {
		http.Redirect(w, r, "/#row-"+item.items[0].ID, http.StatusSeeOther)
		return
	}
	render(w, "submitted", http.StatusOK, item.items)
}

// A new selection and a verified assertion must agree on which operation won.
// Hold the same lock as beginSelection until the approval is durable. The handler
// may unseal credentials here, but launches and provider writes happen off this lock.
// The caller reserved the dispatcher (turn) before taking the assertion; nothing here waits.
func (s *Site) commitApproval(item held, key []byte, turn DispatchTurn) error {
	s.sessions.mu.Lock()
	defer s.sessions.mu.Unlock()
	at := s.now()
	sess, current := s.currentSelection(item.selection, at)
	if !current || !at.Before(item.expires) {
		return approval.ErrStale
	}
	if item.window != nil {
		if !s.canOpenWindow() || len(item.items) > approval.ApproveAllLimit {
			return approval.ErrTransition
		}
		if err := s.actions.ApproveWindow(turn, item.items, item.credential, item.challenge, key, item.pins, *item.window); err != nil {
			return err
		}
		s.noteOpenedSessionWindowLocked(sess)
		return nil
	}
	batchChallenge := []byte(nil)
	if len(item.items) > 1 {
		batchChallenge = item.challenge
	}
	if s.actions.Approve != nil {
		return s.actions.Approve(turn, item.items, item.credential, batchChallenge, key, item.pin)
	}
	// A trusted resolver with no dispatcher can only record an approval.
	j, ok := s.journal.(interface {
		ApproveAll([]approval.Frozen, []byte, []byte, time.Time) error
	})
	if !ok {
		return approval.ErrTransition
	}
	return j.ApproveAll(item.items, item.credential, batchChallenge, at)
}

func refused(w http.ResponseWriter, operation string, err error) {
	renderRefusal(w, operation, reviewRefusal(err))
}

func reviewRefusal(err error) approval.Refusal {
	r := approval.Refusal{Code: "unavailable"}
	_ = errors.As(err, &r)
	if errors.Is(err, approval.ErrStale) || errors.Is(err, approval.ErrTransition) {
		r.Code = "selection_changed"
	}
	return r
}

func renderRefusal(w http.ResponseWriter, operation string, r approval.Refusal) {
	render(w, "refused", http.StatusConflict, struct {
		Operation string
		approval.Refusal
	}{operation, r})
}
