package review

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/passkey"
)

const prepareDeadline = 12 * time.Second
const prepareRetry = 25 * time.Millisecond
const prepareBusyReason = "Beacon was busy. Press Approve all again to include this request."

type windowExclusion struct {
	ID     string
	Type   approval.Action
	Reason string
}
type windowBar struct {
	Window                  *approval.OpenWindow
	CSRF                    string
	Preparing, Over         int
	Until, Remaining, Ended string
	Filter                  int64
	Unavailable             string
}

type windowJournal interface {
	Window(time.Time) (*approval.OpenWindow, error)
	EndWindow(int64, time.Time) error
}

func (s *Site) canOpenWindow() bool { return s.mac && s.actions.ApproveWindow != nil }

func (s *Site) windowBar(at time.Time, csrf string, pending int) *windowBar {
	if !s.canOpenWindow() {
		if s.mac && s.actions.WindowUnavailable != "" {
			return &windowBar{Unavailable: s.actions.WindowUnavailable}
		}
		return nil
	}
	n := min(pending, approval.ApproveAllLimit)
	bar := &windowBar{CSRF: csrf, Preparing: n, Over: pending - n}
	if j, ok := s.journal.(windowJournal); ok {
		bar.Window, _ = j.Window(at)
	}
	bar.Until = at.Add(approval.WindowLifetime).Local().Format("15:04 MST")
	if bar.Window != nil {
		bar.Until = bar.Window.Expiry().Local().Format("15:04 MST")
		bar.Remaining = bar.Window.Expiry().Sub(at.Round(0)).Round(time.Minute).String()
	} else if j, ok := s.journal.(interface {
		LastWindowEnd(time.Time) (approval.WindowEvent, bool)
	}); ok {
		if e, ok := j.LastWindowEnd(at); ok {
			bar.Ended = "Approve-all ended " + e.At.Local().Format("15:04 MST") + ": " + windowEndLabel(e.End) + "."
		}
	}
	return bar
}

func (s *Site) endWindow(w http.ResponseWriter, r *http.Request) {
	j, ok := s.journal.(windowJournal)
	n, err := strconv.ParseInt(r.PostForm.Get("sequence"), 10, 64)
	if !ok || err != nil || n <= 0 || len(r.PostForm["sequence"]) != 1 {
		http.NotFound(w, r)
		return
	}
	if err := j.EndWindow(n, s.now()); err != nil {
		refused(w, "End approval window", err)
		return
	}
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func closePins(pins []io.Closer) {
	for _, pin := range pins {
		if pin != nil {
			_ = pin.Close()
		}
	}
}

type frozenWindowCard struct {
	card   approvalCard
	pin    io.Closer
	reason string
	timing *approval.ReviewTiming // nil if the item was not resolved
}

func (s *Site) resolveWindowCard(ctx context.Context, p approval.Proposal) (result frozenWindowCard) {
	if !p.WindowEligible() || !s.supports(p.Type) {
		return frozenWindowCard{reason: "Did not resolve"}
	}
	// Each worker records into its own item; the sheet merges them afterwards.
	ctx, timing := approval.WithReviewTiming(ctx)
	defer func() { result.timing = timing }()
	ctx, cancel := context.WithTimeout(ctx, s.prepareTimeout)
	defer cancel()
	r, err := s.resolveWindowWithSlot(ctx, p)
	keep := false
	defer func() {
		if !keep && r.Pin != nil {
			_ = r.Pin.Close()
		}
	}()
	if code, final := approval.FinalRunRefusal(err); final && p.Type == approval.Run {
		s.refuseFinal(p, code)
		return frozenWindowCard{reason: "Refused: " + approval.PreflightExplanation(code) + " Beacon closed this request."}
	}
	if err != nil || ctx.Err() != nil {
		if errors.Is(err, approval.ErrReadSlotBusy) {
			return frozenWindowCard{reason: prepareBusyReason}
		}
		var refusal approval.Refusal
		if errors.As(err, &refusal) && refusal.Code != "" {
			return frozenWindowCard{reason: windowNotReadyMessage(refusal.Code)}
		}
		return frozenWindowCard{reason: "Did not resolve"}
	}
	if (r.Pin != nil) != (p.Type == approval.Run) {
		return frozenWindowCard{reason: "Did not resolve"}
	}
	if r.Busy != nil {
		return frozenWindowCard{reason: "Checkout in use. Approve it on its own to queue it until the checkout is free."}
	}
	f, err := r.Freeze(p, "") // never take a model edit from the form
	if err != nil || ctx.Err() != nil {
		return frozenWindowCard{reason: "Did not resolve"}
	}
	exact, err := approval.Canonical(f.Params)
	if err != nil {
		return frozenWindowCard{reason: "Did not resolve"}
	}
	card := approvalCard{Type: p.Type, Frozen: f, AccountLabel: r.AccountLabel, DestinationLabel: r.DestinationLabel,
		Destination: fields(f.Destination), Facts: fields(r.Facts), Fields: fields(f.Params), Exact: string(exact), SlackPreview: slackDraft(p.Type, f.Params)}
	if ctx.Err() != nil {
		return frozenWindowCard{reason: "Did not resolve"}
	}
	keep = true
	return frozenWindowCard{pin: r.Pin, card: card}
}

func (s *Site) resolveWindowWithSlot(ctx context.Context, p approval.Proposal) (approval.Resolved, error) {
	var err error
	for ctx.Err() == nil {
		var r approval.Resolved
		r, err = s.actions.Resolve(ctx, p)
		if !errors.Is(err, approval.ErrReadSlotBusy) {
			return r, err
		}
		// Slot contention occurs before provider reads. Never retain a pin or publish a
		// hold while waiting; a busy read quota is not retried here.
		if r.Pin != nil {
			_ = r.Pin.Close()
		}
		timer := time.NewTimer(prepareRetry)
		select {
		case <-ctx.Done():
		case <-timer.C:
		}
		timer.Stop()
	}
	if err == nil {
		err = ctx.Err()
	}
	return approval.Resolved{}, err
}

func (s *Site) prepareWindow(w http.ResponseWriter, r *http.Request) {
	// Bound provider work globally as well as per sheet. A second sheet cannot consume the same budget.
	if !s.preparing.TryLock() {
		refused(w, "Prepare approvals", approval.Refusal{Code: "busy"})
		return
	}
	defer s.preparing.Unlock()
	rev, ok := s.beginSelection(r)
	if !ok {
		http.Error(w, "passkey unavailable", http.StatusUnauthorized)
		return
	}
	creds, err := passkey.List(s.state)
	if err != nil || len(creds) == 0 {
		refused(w, "Prepare approvals", approval.Refusal{Code: "no_passkey"})
		return
	}
	pending, err := s.journal.Pending(s.now())
	if err != nil {
		http.Error(w, "journal unavailable", http.StatusServiceUnavailable)
		return
	}
	page := ceremonyPage{Action: "/window/approve", Title: "Approve all for 3 hours", Button: "Approve with passkey"}
	var item held
	defer func() { item.close() }()
	exclude := func(p approval.Proposal, reason string) {
		page.Excluded = append(page.Excluded, windowExclusion{p.ID, p.Type, reason})
	}
	seen := make(map[string]bool, len(pending))
	pending = slices.DeleteFunc(pending, func(p approval.Proposal) bool {
		if p.WindowEligible() && p.Status == "pending" {
			return false
		}
		// An explicit request for individual review stays on Needs you, not this sheet.
		if !p.ApprovalRequired {
			exclude(p, "Needs its own passkey approval")
		}
		seen[p.ID] = true
		return true
	})
	n := min(len(pending), approval.ApproveAllLimit)
	results := make([]frozenWindowCard, n)
	issued := false
	if n > 0 {
		// One review_preflight line covers the items this sheet resolves.
		_, timing := approval.WithReviewTiming(r.Context())
		timing.Actions = n
		defer func() {
			for i := range results {
				if results[i].timing != nil {
					timing.Merge(results[i].timing)
				}
			}
			timing.Cancelled = !issued && r.Context().Err() != nil
			s.LogPreflight(timing, issued)
		}()
	}
	// The normal HTTP write deadline is for a single review. This sheet can take one
	// deadline per pair; extend only this response, not the listener's other routes.
	if _, err := reviewWorkDeadline(w, time.Duration((n+1)/2)*s.prepareTimeout); err != nil {
		http.Error(w, "preparation unavailable", http.StatusServiceUnavailable)
		return
	}
	jobs := make(chan int, n)
	for i := range n {
		jobs <- i
	}
	close(jobs)
	var workers sync.WaitGroup
	for range min(n, 2) {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for i := range jobs {
				results[i] = s.resolveWindowCard(r.Context(), pending[i])
			}
		}()
	}
	workers.Wait()
	defer func() {
		for _, result := range results {
			if result.pin != nil {
				_ = result.pin.Close()
			}
		}
	}()
	current, err := s.journal.Pending(s.now())
	if err != nil {
		http.Error(w, "journal unavailable", http.StatusServiceUnavailable)
		return
	}
	live := make(map[string]int64, len(current))
	for _, p := range current {
		live[p.ID] = p.Version
	}
	checkouts := map[string]bool{}
	var hashes []string
	for i, p := range pending {
		seen[p.ID] = true
		if i >= n {
			exclude(p, "Over the approval cap")
			continue
		}
		result := &results[i]
		if result.reason != "" {
			exclude(p, result.reason)
			continue
		}
		if live[p.ID] != p.Version {
			exclude(p, "No longer pending")
			continue
		}
		if p.Type == approval.Run {
			id, _ := result.card.Frozen.Destination["checkout_id"].(string)
			if checkouts[id] {
				exclude(p, "Another included run uses this checkout")
				continue
			}
			checkouts[id] = true
		}
		page.Cards = append(page.Cards, result.card)
		item.items = append(item.items, result.card.Frozen)
		item.pins = append(item.pins, result.pin)
		result.pin = nil
		hashes = append(hashes, result.card.Hash)
	}
	for _, p := range current {
		if !p.ApprovalRequired && !seen[p.ID] {
			exclude(p, "Arrived during preparation")
		}
	}
	if r.Context().Err() != nil {
		return
	}
	grant := approval.NewWindowGrant(s.now())
	item.window = &grant
	until := grant.Expiry().Local().Format("15:04 MST")
	page.WindowText = "Approve eligible requests from this Mac’s login session, and allow the commands agents ask to run, until " + until + "."
	if len(hashes) > 0 {
		page.WindowText = fmt.Sprintf("Approve these %d, eligible requests from this Mac’s login session, and the commands agents ask to run, until %s.", len(hashes), until)
	}
	issued = s.challenge(w, creds[0], rev, item, page, func(instance string, nonce []byte) ([]byte, error) {
		return passkey.ApproveAllChallenge(s.origin.URL(), instance, nonce, hashes, grant)
	})
	item.pins = nil // challenge has taken ownership or closed the pins
}

type pendingWindowControls struct {
	Covered, Retry bool
	Message, Code  string
	Rechecking     string
	RetryRefused   string
}

const windowRetryRefusal = "Sign in again with your passkey, or end the window and approve this request individually."

func (s *Site) windowControls(id string, at time.Time, sess session) pendingWindowControls {
	if !s.canOpenWindow() {
		return pendingWindowControls{}
	}
	j, ok := s.journal.(interface {
		WindowRequest(string, time.Time) (approval.View, approval.WindowStatus, error)
	})
	if !ok {
		return pendingWindowControls{}
	}
	p, v, err := j.WindowRequest(id, at)
	if err != nil {
		return pendingWindowControls{}
	}
	if v.Covered {
		if v.RetryFor > 0 {
			text := "Re-checking (mergeability)"
			if v.NotReady == "busy" {
				text = "Re-checking (Beacon is busy)"
			}
			return pendingWindowControls{Covered: true, Rechecking: text, Message: text + " while approve-all is open."}
		}
		if v.NotReady == approval.WindowStartLimit {
			return pendingWindowControls{Covered: true, Message: "Waiting: start limit. Beacon will try automatically while this window is open."}
		}
		if v.NotReady == approval.WindowCheckoutBusy {
			return pendingWindowControls{Covered: true, Rechecking: "Queued: checkout in use",
				Message: "Queued: checkout in use. Beacon starts this run when the checkout is free, while this window is open."}
		}
		out := pendingWindowControls{Covered: true, Message: "Covered by approve-all."}
		if v.NotReady != "" {
			out.Message = windowNotReadyMessage(v.NotReady)
			out.Code = v.NotReady
		}
		if s.actions.RetryWindow != nil {
			a := sess.Assertion
			out.Retry = sess.Kind == viaPasskey && a != nil && v.Sequence > 0 && a.Window == v.Sequence &&
				!v.OpenedAt.IsZero() && !a.At.Before(v.OpenedAt)
			if !out.Retry {
				out.RetryRefused = windowRetryRefusal
			}
		}
		return out
	}
	text := ""
	switch v.Reason {
	case "individual_approval_required":
		text = "Needs its own passkey approval."
	case "asked":
		text = "Asked for individual approval."
	case "before_open":
		text = "Arrived before or while the window was opening."
	case "run":
		text = "Proposed by a run."
	case "outside_session":
		text = "Made outside the desktop login session."
	case "binding_unavailable":
		text = "No write binding in this window."
	case "":
	default:
		text = "Could not verify the requesting process."
	}
	return pendingWindowControls{Message: text, Code: p.WindowPreflightCode}
}

func windowNotReadyMessage(code string) string {
	if explanation := approval.PreflightExplanation(code); explanation != "" {
		return "Not ready: " + explanation
	}
	// The review template renders this as escaped text, never HTML.
	return "Not ready: could not verify the request (" + code + ")."
}

func (s *Site) retryWindow(w http.ResponseWriter, r *http.Request, sess session) {
	id := r.PostForm.Get("id")
	if !approval.ValidID(id, "apr") || len(r.PostForm["id"]) != 1 {
		http.NotFound(w, r)
		return
	}
	at := s.now()
	controls := s.windowControls(id, at, sess)
	if !controls.Retry {
		if controls.RetryRefused != "" {
			s.renderDetail(w, r, sess, at, id, false, http.StatusForbidden, controls.RetryRefused)
		} else {
			http.NotFound(w, r)
		}
		return
	}
	s.actions.RetryWindow(id)
	http.Redirect(w, r, "/p/"+id, http.StatusSeeOther)
}

func windowEndLabel(reason approval.WindowEnd) string {
	switch reason {
	case approval.WindowExpired:
		return "expired"
	case approval.WindowEndedByPerson:
		return "you ended it"
	case approval.WindowLocked:
		return "locked"
	case approval.WindowRestart:
		return "Beacon restarted"
	case approval.WindowSettingsChanged:
		return "settings changed"
	case approval.WindowPasskeyReset:
		return "passkey reset"
	case approval.WindowVaultChanged:
		return "vault changed"
	case approval.WindowPairingChanged:
		return "pairing changed"
	case approval.WindowTripwire:
		return "hard start limit reached"
	case approval.WindowReplaced:
		return "replaced"
	default:
		return "ended"
	}
}
