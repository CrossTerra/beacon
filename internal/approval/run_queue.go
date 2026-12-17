package approval

import (
	"errors"
	"slices"
	"time"
)

// RunRefused is the terminal status of a run proposal whose review or approve-all preflight
// found a refusal that approving cannot lift. It was never approved or attempted.
const RunRefused = "refused"

// WindowCheckoutBusy marks a covered run waiting for its checkout. Like the start limit it
// is not a refusal: the run is queued, not waiting on a passkey or a retry deadline.
const WindowCheckoutBusy = "checkout_busy"

// RunCancelled is the reason recorded when the person cancels an approved run still queued
// for its checkout. The run never started.
const RunCancelled = "cancelled_by_person"

// StartWindowPassed is the expiry reason for an approval that did not start in ten minutes.
const StartWindowPassed = "start_window_passed"

// finalRunRefusals are the run refusals that no later state can lift: they depend only on the
// proposal's own parameters and an earlier run that can no longer change.
var finalRunRefusals = []string{"continue_unknown", "continue_other_target", "continue_no_session"}

// FinalRefusal is a refusal approving cannot lift. It unwraps to its Refusal.
type FinalRefusal struct{ Refusal }

func (e FinalRefusal) Unwrap() error { return e.Refusal }

func finalRefusal(code string) error {
	return FinalRefusal{Refusal{Code: code, Detail: continuationDetails[code]}}
}

var continuationDetails = map[string]string{
	"continue_unknown":      "The earlier run is not in this Beacon journal.",
	"continue_other_target": "The earlier run did not use this checkout and worktree.",
	"continue_no_session":   "The earlier run has no usable OpenCode session recorded.",
}

// FinalRunRefusal reports the code of a run refusal that approving cannot lift.
func FinalRunRefusal(err error) (string, bool) {
	var final FinalRefusal
	if errors.As(err, &final) && IsFinalRunRefusal(final.Code) {
		return final.Code, true
	}
	return "", false
}

// IsFinalRunRefusal reports whether a recorded preflight or refusal code is final for a run.
func IsFinalRunRefusal(code string) bool { return slices.Contains(finalRunRefusals, code) }

// CheckoutBusy is a run's checkout claimed by another run or loop. Holder is the claiming
// proposal's ID when known. It unwraps to the checkout_busy refusal.
type CheckoutBusy struct{ Holder string }

func (CheckoutBusy) Error() string { return "checkout_busy" }
func (CheckoutBusy) Unwrap() error { return Refusal{Code: "checkout_busy"} }

// IsCheckoutBusy reports a checkout_busy refusal, with or without a known holder.
func IsCheckoutBusy(err error) bool {
	var r Refusal
	return errors.As(err, &r) && r.Code == "checkout_busy"
}

// CheckoutHolderOf returns the holding proposal named by a checkout_busy refusal, if any.
func CheckoutHolderOf(err error) string {
	var b CheckoutBusy
	errors.As(err, &b)
	return b.Holder
}

// CheckoutWait describes a run queued for its checkout. Local display and status only.
type CheckoutWait struct {
	Approved     bool      // approved individually; otherwise covered by approve-all
	Holder       string    // the proposal holding the checkout, when Beacon knows it
	HolderRunner string    // its runner ID, when the holder is a run
	HolderOwner  string    // the holder's proposing run, for status ownership checks
	ApprovedAt   time.Time // earliest valid start for an individually approved run
}

// Refuse closes a pending run proposal with a final refusal found by review or approve-all
// preflight. The version is the one the preflight checked. Nothing was approved or attempted.
func (j *Journal) Refuse(id string, version int64, code string, at time.Time) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.isStopping() {
		return ErrStopping
	}
	if err := j.sweep(at); err != nil {
		return err
	}
	s := j.states[id]
	if s == nil {
		return ErrNotFound
	}
	if !IsFinalRunRefusal(code) || s.Type != Run || s.Status != "pending" || s.Loop != "" || version != 0 && s.Version != version {
		return ErrTransition
	}
	return j.action(frame{ID: id, Kind: RunRefused, Reason: code}, at)
}

// QueueApprovedRun marks an individually approved run that is waiting for its checkout.
// Both the ordinary start window and the proposal's expiry apply. Nothing here starts it.
func (j *Journal) QueueApprovedRun(id, holder string, at time.Time) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.isStopping() {
		return ErrStopping
	}
	if err := j.require(id, "approved", at); err != nil {
		return err
	}
	s := j.states[id]
	if s.Type != Run || !s.asserted || s.WindowSequence != 0 || s.Loop != "" ||
		at.Before(s.approvedAt) || !at.Before(s.ExpiresAt) {
		return ErrTransition
	}
	j.setCheckoutHolder(s, holder)
	if !s.runQueued {
		if err := j.commit(frame{Kind: "run_queued", ID: id, At: at.UnixMilli(), Reason: WindowCheckoutBusy}); err != nil {
			return err
		}
	}
	j.notify()
	return nil
}

// QueuedRunExpired reports an approved run that ran out of time waiting for its checkout.
func (v View) QueuedRunExpired() bool {
	return v.queuedRunExpired
}

func (j *Journal) foldRunQueued(e frame, s *proposalState) bool {
	if s == nil || e.Seq != 0 || e.Nonce != "" || e.Reason != WindowCheckoutBusy || s.Type != Run || s.Status != "approved" ||
		!s.asserted || s.WindowSequence != 0 || s.Loop != "" || s.runQueued || time.UnixMilli(e.At).Before(s.approvedAt) {
		return false
	}
	s.runQueued = true
	return true
}

// QueueWindowCheckout marks a covered run whose checkout is in use. It is skipped by standing
// dispatch until CheckoutReleased, and it neither waits on a passkey nor starts a retry
// deadline. The first observation writes one local audit frame.
func (j *Journal) QueueWindowCheckout(id string, attempt WindowStatus, holder string, at time.Time) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	wall, steady, err := j.sweepWindowClock(at)
	if err != nil {
		return err
	}
	s := j.states[id]
	if !attempt.Covered || s == nil || s.Type != Run || s.Peer.Window == nil || s.Peer.Window.Sequence != attempt.Sequence {
		return ErrStale
	}
	if current := j.windowStatus(s, steady); !current.Covered || !wall.Before(s.ExpiresAt) {
		return nil
	}
	if s.WindowPreflightCode != WindowCheckoutBusy {
		if err := j.commit(frame{Kind: "window_preflight", ID: id, At: wall.UnixMilli(), Reason: WindowCheckoutBusy}); err != nil {
			return err
		}
	}
	s.windowRetry = windowPreflightRetry{}
	s.windowNotReady = WindowCheckoutBusy
	j.setCheckoutHolder(s, holder)
	j.notify()
	return nil
}

// CheckoutReleased requeues covered runs waiting for a checkout, after any checkout claim was
// released. Each is checked again in proposal order; one still busy is queued again.
func (j *Journal) CheckoutReleased() {
	j.mu.Lock()
	defer j.mu.Unlock()
	changed := false
	for _, s := range j.active {
		if s.Status == "pending" && s.windowNotReady == WindowCheckoutBusy {
			s.windowNotReady = ""
			changed = true
		}
	}
	if changed {
		j.notify()
	}
}

// QueuedRuns lists approved runs waiting for their checkout, in proposal order.
func (j *Journal) QueuedRuns() []View {
	j.mu.Lock()
	defer j.mu.Unlock()
	var out []View
	for _, s := range ordered(j.active) {
		if s.Status == "approved" && s.runQueued {
			out = append(out, j.view(s))
		}
	}
	return out
}

// CancelQueuedRun ends an approved run that is still queued for its checkout. It never started.
func (j *Journal) CancelQueuedRun(id string, version int64, at time.Time) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.isStopping() {
		return ErrStopping
	}
	if err := j.sweep(at); err != nil {
		return err
	}
	s := j.states[id]
	if s == nil {
		return ErrNotFound
	}
	if s.Status != "approved" || !s.runQueued || version != 0 && s.Version != version {
		return ErrTransition
	}
	return j.transition(id, "expired", RunCancelled, at)
}

// RunnerID returns the runner ID of a run proposal, or "" for any other proposal.
func (j *Journal) RunnerID(id string) string {
	j.mu.Lock()
	defer j.mu.Unlock()
	if s := j.states[id]; s != nil && s.Type == Run {
		return s.RunnerID
	}
	return ""
}

func (j *Journal) setCheckoutHolder(s *proposalState, holder string) {
	s.checkoutHolder = ""
	if h := j.states[holder]; h != nil && h.ID != s.ID {
		s.checkoutHolder = holder
	}
}

// checkoutWait is the queued state shown for a run, or nil.
func (j *Journal) checkoutWait(s *proposalState) *CheckoutWait {
	var w CheckoutWait
	switch {
	case s.Type != Run:
		return nil
	case s.Status == "approved" && s.runQueued:
		w.Approved = true
		w.ApprovedAt = s.approvedAt
	case s.Status == "pending" && s.windowNotReady == WindowCheckoutBusy && j.window != nil && s.Peer.Window != nil &&
		s.Peer.Window.Sequence == j.window.Sequence:
	default:
		return nil
	}
	if h := j.states[s.checkoutHolder]; h != nil {
		w.Holder, w.HolderOwner = h.ID, h.Peer.RunID
		if h.Type == Run {
			w.HolderRunner = h.RunnerID
		}
	}
	return &w
}
