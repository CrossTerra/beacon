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
	"strconv"
	"strings"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/commandgate"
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
	// presence marks an approval of command permits only: verified presence, no PRF or write vault (DEC-112).
	presence bool
	// rule is the command rule the assertion also binds, saved once the approval is recorded.
	rule        *commandgate.Rule
	window      *approval.WindowGrant
	expires     time.Time
	pin         io.Closer
	pins        []io.Closer
	queueIfBusy []bool // item order; only true if its frozen card displays the queue notice
	fromList    bool   // presentation only; never used to authorize a write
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
	HubSpotReview                  *approval.HubSpotReview
	FromList                       bool
	Loop                           *loopStatement
	Command                        *commandView
	QueueIfBusy                    bool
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
	listed, validListed := listedVersions(r, ids)
	if !valid || version != 0 && len(ids) != 1 || !validListed {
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
			if version != 0 && version != p.Version || listed != nil && listed[p.ID] != p.Version {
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
	if resumes := resumeCount(proposals); len(proposals) > 1 && resumes != 0 && resumes != len(proposals) {
		http.Error(w, "Resume interrupted runs separately from other requests", http.StatusBadRequest)
		return
	}
	permits := permitCount(proposals)
	if permits != 0 && permits != len(proposals) {
		http.Error(w, "Allow commands separately from other requests", http.StatusBadRequest)
		return
	}
	selected := ""
	if models, ok := r.PostForm["model"]; ok {
		if len(proposals) != 1 || proposals[0].Type != approval.Run || len(models) != 1 || models[0] == "" ||
			proposals[0].BeaconResume && models[0] != proposals[0].Params["model"] {
			http.Error(w, "model selection refused", http.StatusBadRequest)
			return
		}
		selected = models[0]
	}
	var loopBuilder, loopReviewer string
	if _, b := r.PostForm["builder_model"]; b || r.PostForm.Has("reviewer_model") {
		ok := len(proposals) == 1
		if ok {
			loopBuilder, loopReviewer, ok = s.loopSelection(r, proposals[0])
		}
		if !ok {
			http.Error(w, "model selection refused", http.StatusBadRequest)
			return
		}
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
	// Command permits and the work loop's start are approved with a presence assertion (DEC-112, DEC-113).
	presence := permits != 0 || len(proposals) == 1 && proposals[0].Type.PresenceApproved()
	item := held{fromList: len(ids) == 1 && r.PostForm.Get("from") == "needs-you", presence: presence}
	like := r.PostForm.Get("like") == "1"
	if like && (len(proposals) != 1 || permits != 1 || s.actions.SaveCommandRule == nil) {
		http.Error(w, "Only one command can be allowed like this at a time", http.StatusBadRequest)
		return
	}
	var likePage *likeView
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
		if p.Type == approval.ReviewLoop {
			// Freeze starts no model check: resolution reads only recorded passes (DEC-105).
			candidate = loopCandidate(p, loopBuilder, loopReviewer)
		}
		timing.Deadline = false
		resolved, err := s.resolveSelection(ctx, candidate)
		if freezeStopped(w, ctx) {
			if resolved.Pin != nil {
				_ = resolved.Pin.Close()
			}
			return
		}
		if code, final := approval.FinalRunRefusal(err); final && p.Type == approval.Run {
			// Approving cannot lift this refusal, so the request does not stay waiting on a passkey.
			r := approval.Refusal{Code: code, Detail: approval.PreflightExplanation(code)}
			if s.refuseFinal(p, code) {
				r.Detail += " Beacon closed this request; it was not approved or attempted"
			}
			freezeRefused(w, timing, r, false)
			return
		}
		if err != nil {
			freezeRefused(w, timing, err, timing.Deadline)
			return
		}
		if resolved.Pin != nil {
			if p.Type != approval.Run || len(proposals) != 1 && !p.BeaconResume {
				_ = resolved.Pin.Close()
				freezeRefused(w, timing, approval.ErrTransition, false)
				return
			}
			if len(proposals) == 1 {
				item.pin = resolved.Pin
			}
		}
		if len(proposals) > 1 {
			item.pins = append(item.pins, resolved.Pin) // in item order; nil for provider actions
		}
		var f approval.Frozen
		if p.Type == approval.ReviewLoop {
			f, err = resolved.FreezeLoop(p, loopBuilder, loopReviewer)
		} else {
			f, err = resolved.Freeze(p, selected)
		}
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
		queueIfBusy := p.Type == approval.Run && resolved.Pin != nil && resolved.Busy != nil
		item.queueIfBusy = append(item.queueIfBusy, queueIfBusy)
		hashes = append(hashes, f.Hash)
		cards = append(cards, approvalCard{Type: p.Type, Frozen: f,
			AccountLabel: resolved.AccountLabel, DestinationLabel: resolved.DestinationLabel,
			Destination: fields(f.Destination), Facts: fields(resolved.Facts), Fields: fields(f.Params), Exact: string(b),
			SlackPreview: slackDraft(p.Type, f.Params), RulesReview: resolved.RulesReview, GmailReview: resolved.GmailReview, HubSpotReview: resolved.HubSpotReview, FromList: item.fromList, QueueIfBusy: queueIfBusy})
		if p.Type == approval.ReviewLoop {
			cards[len(cards)-1].Loop = loopView(nil, &f)
		}
		if p.Type == approval.CommandPermit {
			cards[len(cards)-1].Command = commandDisplay(f.Params)
			if len(proposals) == 1 && s.actions.SaveCommandRule != nil {
				var refusal string
				likePage, refusal = s.likeRule(r, sess, p, f, like, &item)
				if refusal != "" {
					http.Error(w, refusal, http.StatusBadRequest)
					return
				}
			}
		}
	}
	if freezeStopped(w, ctx) {
		return
	}
	page := ceremonyPage{Action: "/approve", Title: "Approve these frozen actions", Button: "Approve with passkey", Cards: cards}
	if item.presence && permits == 0 {
		page.Title, page.Button = "Start the work loop", "Start with passkey"
	} else if item.presence {
		page.Title, page.Button = "Allow these commands once", "Allow with passkey"
		if len(cards) == 1 {
			page.Title = "Allow this command once"
		}
		if item.rule != nil {
			page.Title = "Allow commands like this"
		}
		page.Like = likePage
	}
	if item.fromList {
		page.ReturnTo = "/#row-" + ids[0]
	}
	ready = s.challenge(w, creds[0], revision, item, page, func(instance string, nonce []byte) ([]byte, error) {
		if item.rule != nil {
			return passkey.PermitRuleChallenge(s.origin.URL(), instance, nonce, hashes[0], item.rule.Statement())
		}
		return passkey.ApprovalChallenge(s.origin.URL(), instance, nonce, hashes)
	})
	item.pin, item.pins = nil, nil // challenge either owns them now or has closed them
}

func resumeCount(proposals []approval.Proposal) int {
	n := 0
	for _, p := range proposals {
		if p.BeaconResume {
			n++
		}
	}
	return n
}

// listedVersions reads the versions a Resume interrupted runs card displayed, one
// "id:version" per selected id. Nil means the form listed none.
func listedVersions(r *http.Request, ids []string) (map[string]int64, bool) {
	values, present := r.PostForm["listed"]
	if !present {
		return nil, true
	}
	if len(values) != len(ids) {
		return nil, false
	}
	out := make(map[string]int64, len(values))
	for _, value := range values {
		id, raw, ok := strings.Cut(value, ":")
		v, err := strconv.ParseInt(raw, 10, 64)
		if !ok || err != nil || v <= 0 || !approval.ValidID(id, "apr") || out[id] != 0 {
			return nil, false
		}
		out[id] = v
	}
	for _, id := range ids {
		if out[id] == 0 {
			return nil, false
		}
	}
	return out, true
}

func (s *Site) resolveSelection(ctx context.Context, p approval.Proposal) (approval.Resolved, error) {
	if p.Type == approval.Merge || p.Type == approval.PRCreate || p.Type == approval.Post || p.Type == approval.GmailSend || p.Type == approval.HubSpotDraft {
		return s.actions.Resolve(ctx, p)
	}
	// Local run resolution has no deadline of its own. Only Beacon's resume runs join a batch.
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
	if item.disconnectGoogle || item.presence {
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
				delete(s.held, nonce)
			}
		}
	}
	if item.disconnectGoogle {
		for nonce, old := range s.held {
			if old.disconnectGoogle && old.sid == rev.sid {
				delete(s.held, nonce)
			}
		}
	}
	// Journal checks can sweep expired proposals to disk; start the ceremony after those checks.
	hold.expires = s.now().Add(2 * time.Minute)
	s.held[key] = hold
	item.pin, item.pins = nil, nil
	s.sessions.mu.Unlock()
	page.JSON, page.CSRF = opts, rev.csrf
	if op := hold.operation(); s.actions.DispatcherBusy != nil && (op == approveOneOrBatch || op == approveWindow || op == saveSettings) {
		page.Again = reviewAgain(hold)
		page.Busy = s.actions.DispatcherBusy()
	}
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
			delete(s.held, k)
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

func (s *Site) takeChallenge(r *http.Request, op operation) (held, bool) {
	at := s.now()
	key, sid := r.PostForm.Get("nonce"), sessionHash(sessionID(r, s.origin))
	s.sessions.mu.Lock()
	defer s.sessions.mu.Unlock()
	s.pruneHeld(at, "")
	item, ok := s.held[key]
	if !ok || subtle.ConstantTimeCompare([]byte(item.sid), []byte(sid)) != 1 || op != item.operation() {
		return held{}, false
	}
	delete(s.held, key)
	return item, true
}

// openAssertion verifies the assertion and, except for a presence-only approval of command permits,
// opens the write vault. ok is false after it has written the refusal.
func (s *Site) openAssertion(w http.ResponseWriter, r *http.Request, op operation) (authorized held, key []byte, ok bool) {
	item, ok := s.takeChallenge(r, op)
	if !ok {
		http.Error(w, "passkey challenge refused: the review expired, was replaced, or is no longer current", http.StatusConflict)
		return held{}, nil, false
	}
	defer func() { item.close() }()
	creds, err := passkey.List(s.state)
	if err != nil {
		http.Error(w, "passkey assertion refused", http.StatusConflict)
		return held{}, nil, false
	}
	raw := func(name string) []byte {
		b, err := base64.RawURLEncoding.Strict().DecodeString(r.PostForm.Get(name))
		if err != nil {
			return nil
		}
		return b
	}
	id := raw("credential_id")
	rp := webauthn.RelyingParty{ID: rpID(s.origin.Host()), Origin: s.origin.URL()}
	for _, cred := range creds {
		if subtle.ConstantTimeCompare(cred.ID, id) != 1 || subtle.ConstantTimeCompare(item.credential, id) != 1 {
			continue
		}
		// Do not let a window opening overtake verification and make an
		// assertion for an earlier window look fresh for its replacement.
		s.sessions.mu.Lock()
		assertion, err := webauthn.VerifyAssertion(rp, item.challenge, cred.Credential(), id,
			raw("client_data_json"), raw("authenticator_data"), raw("signature"))
		verified := err == nil && passkey.NoteSignCount(s.state, id, assertion.SignCount) == nil
		current := verified && s.noteSessionAssertionLocked(w, r, item, id)
		s.sessions.mu.Unlock()
		if !verified {
			break
		}
		if !current {
			http.Error(w, "selection no longer current", http.StatusConflict)
			return held{}, nil, false
		}
		if item.presence {
			// The hold was built from command permits alone, for the approval route only. The
			// dispatcher refuses an approval without a vault key unless every item is a permit.
			if op != approveOneOrBatch || item.window != nil {
				break
			}
			s.sessions.mu.Lock()
			_, current := s.currentSelection(item.selection, s.now())
			s.sessions.mu.Unlock()
			if !current {
				http.Error(w, "selection no longer current", http.StatusConflict)
				return held{}, nil, false
			}
			authorized := item
			item.pin, item.pins = nil, nil
			return authorized, nil, true
		}
		if op == approveOneOrBatch && len(item.items) == 1 && s.actions.BeforeUnseal != nil {
			if err := s.actions.BeforeUnseal(item.items[0]); err != nil {
				refused(w, "Approve actions", err)
				return held{}, nil, false
			}
		}
		prf := raw("prf_output")
		delete(r.PostForm, "prf_output")
		delete(r.Form, "prf_output")
		defer clear(prf)
		key, err := passkey.OpenVault(s.state, id, prf, rp.Origin)
		if errors.Is(err, passkey.ErrReset) {
			http.Error(w, "stop beacon serve and run beacon setup --reset-passkeys", http.StatusConflict)
			return held{}, nil, false
		}
		if err == nil {
			s.sessions.mu.Lock()
			_, current := s.currentSelection(item.selection, s.now())
			s.sessions.mu.Unlock()
			if !current {
				clear(key)
				http.Error(w, "selection no longer current", http.StatusConflict)
				return held{}, nil, false
			}
			authorized := item
			item.pin, item.pins = nil, nil
			return authorized, key, true
		}
		break
	}
	http.Error(w, "passkey assertion refused", http.StatusUnauthorized)
	return held{}, nil, false
}

func permitCount(proposals []approval.Proposal) int {
	n := 0
	for _, p := range proposals {
		if p.Type == approval.CommandPermit {
			n++
		}
	}
	return n
}

// Routes that need the dispatcher. ServeHTTP peeks at it before the session is used or
// the hold taken, so a busy refusal leaves the assertion unused. The dispatcher can still
// become busy before the route tries to take it, which returns busy after use.
var dispatcherRoutes = map[string]string{"/approve": "Approve actions", "/window/approve": "Approve actions", "/settings/save": "Save credentials"}

// dispatcherBusy links back to where the review started. The browser starts a new review
// and passkey prompt; the kept hold is not reused.
func dispatcherBusy(w http.ResponseWriter, r *http.Request, operation string) {
	again := r.PostForm.Get("again")
	if !validReviewAgain(again) {
		again = map[string]string{"/approve": "/#needs-you", "/window/approve": "/", "/settings/save": "/settings"}[r.URL.Path]
	}
	renderRefusalAgain(w, operation, approval.Refusal{Code: "busy",
		Detail: "Beacon is busy. Your passkey was not used and nothing was recorded; start the review again in a moment"}, again)
}

// reviewAgain is where a review that needs the dispatcher can be started again.
func reviewAgain(h held) string {
	switch {
	case h.target != "":
		return "/settings"
	case h.window != nil:
		return "/"
	case len(h.items) == 1 && h.fromList:
		return "/#row-" + h.items[0].ID
	case len(h.items) == 1:
		return "/p/" + h.items[0].ID
	}
	return "/#needs-you"
}

func validReviewAgain(path string) bool {
	switch path {
	case "/", "/#needs-you", "/settings":
		return true
	}
	if id, ok := strings.CutPrefix(path, "/p/"); ok {
		return approval.ValidID(id, "apr")
	}
	id, ok := strings.CutPrefix(path, "/#row-")
	return ok && approval.ValidID(id, "apr")
}

func (s *Site) consume(w http.ResponseWriter, r *http.Request, op operation) {
	item, key, ok := s.openAssertion(w, r, op)
	if !ok {
		return
	}
	defer item.close()
	defer clear(key)
	if err := s.commitApproval(item, key); err != nil {
		refusedAfterUse(w, "Approve actions", err, reviewAgain(item))
		return
	}
	if item.rule != nil {
		// The permit is approved either way; the rule is saved only after its approval was recorded.
		if err := s.actions.SaveCommandRule(*item.rule); err != nil {
			renderRefusal(w, "Save the command rule", approval.Refusal{Code: "rule_not_saved",
				Detail: "The command was allowed once, but the rule was not saved. Allow the next one like this again"})
			return
		}
		if op == approveOneOrBatch && len(item.items) == 1 && rowResult(w, "Allowed, and the rule is saved.") {
			return
		}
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
func (s *Site) commitApproval(item held, key []byte) error {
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
		if err := s.actions.ApproveWindow(item.items, item.credential, item.challenge, key, item.pins, *item.window); err != nil {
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
		pins := item.pins
		if len(item.items) == 1 {
			pins = []io.Closer{item.pin}
		}
		reviewed := make([]ApprovalPin, len(pins))
		for i, pin := range pins {
			reviewed[i] = ApprovalPin{Pin: pin, QueueIfBusy: i < len(item.queueIfBusy) && item.queueIfBusy[i]}
		}
		return s.actions.Approve(item.items, item.credential, batchChallenge, key, reviewed)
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
	renderRefusalAgain(w, operation, r, "")
}

// refusedAfterUse links a busy refusal, which can follow the peek if the dispatcher was
// taken in between, to the same place as one refused by the peek.
func refusedAfterUse(w http.ResponseWriter, operation string, err error, again string) {
	r := reviewRefusal(err)
	if approval.IsCheckoutBusy(err) {
		r.Detail = "The checkout became busy after review. Nothing was approved; start a new review to see the queue notice"
	} else if r.Code != "busy" {
		again = ""
	}
	renderRefusalAgain(w, operation, r, again)
}

// again, when set, links to where the review can be started again.
func renderRefusalAgain(w http.ResponseWriter, operation string, r approval.Refusal, again string) {
	render(w, "refused", http.StatusConflict, struct {
		Operation string
		approval.Refusal
		Again string
	}{operation, r, again})
}
