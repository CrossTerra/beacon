package approvalserve

import (
	"context"
	"errors"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/keychain"
	"github.com/CrossTerra/beacon/internal/supervisor"
)

// dispatchCovered runs with inFlight held, but not with the journal lock held.
func (d *dispatcher) dispatchCovered(id string, begin func(approval.Frozen, time.Time, func() bool) (approval.View, error)) error {
	v, status, err := d.j.WindowRequest(id, d.now())
	if errors.Is(err, approval.ErrNotFound) || err == nil && !status.Covered {
		return nil
	}
	if err != nil {
		return err
	}
	if status.RetryFor == 0 && status.NotReady != "" && status.NotReady != approval.WindowStartLimit {
		return nil // the retry ceiling may have elapsed since selection
	}
	// Standing dispatch checks one proposal under its existing outer deadline, including vault wait.
	budget := 12 * time.Second
	if status.RetryFor > 0 {
		budget = min(budget, status.ReadFor)
	}
	parent, timing := approval.WithReviewTiming(d.ctx)
	timing.Actions = 1
	ctx, cancel := context.WithTimeout(parent, budget)
	defer cancel()
	if status.RetryFor > 0 {
		go func() {
			for {
				changed := d.j.WindowRetryChanges(id, status.Sequence)
				if changed == nil {
					cancel()
					return
				}
				select {
				case <-changed:
				case <-ctx.Done():
					return
				}
			}
		}()
	}
	log := func(ready bool) {
		if d.logPreflight != nil {
			d.logPreflight(timing, ready)
		}
	}
	notReady := func(err error) error {
		if errors.Is(err, approval.ErrJournalIO) {
			log(false)
			return err
		}
		if code, final := approval.FinalRunRefusal(err); final && v.Type == approval.Run {
			// Approving cannot lift this refusal: close the proposal instead of waiting on a passkey.
			timing.Refused(code)
			log(false)
			return ignoreClosed(d.j.Refuse(id, v.Version, code, d.now()))
		}
		var refusal approval.Refusal
		if errors.As(err, &refusal) && refusal.Code == approval.WindowStartLimit {
			log(true)
			return d.j.RecordWindowPreflight(id, status, "", false, d.now())
		}
		code, transient := approval.WindowPreflightRefusal(err)
		timing.Refused(code)
		timing.Cancelled = d.ctx.Err() != nil || status.RetryFor > 0 && (errors.Is(ctx.Err(), context.Canceled) || budget == status.ReadFor && ctx.Err() != nil)
		log(false)
		if timing.Cancelled {
			code = ""
		} else if status.RetryFor > 0 && code == "unavailable" && (timing.Deadline || errors.Is(ctx.Err(), context.DeadlineExceeded)) {
			// An attempt timeout is not a new verdict. Keep the prior refusal
			// and advance backoff without resetting the original retry ceiling.
			code, transient = status.NotReady, true
		}
		return d.j.RecordWindowPreflight(id, status, code, transient, d.now())
	}
	h := d.handlers[v.Type]
	if h == nil {
		return notReady(approval.Refusal{Code: "not_configured"})
	}
	resolve := h.Resolve
	if standing, ok := h.(interface {
		ResolveWindow(context.Context, approval.Proposal) (approval.Resolved, error)
	}); ok {
		resolve = standing.ResolveWindow
	}
	releases := func() uint64 { return 0 }
	if runs, ok := h.(interface{ Releases() uint64 }); ok {
		releases = runs.Releases
	}
	seen := releases()
	// A covered run whose checkout is in use waits for it, outside the retry schedule.
	queue := func(holder string) error {
		timing.Refused(approval.WindowCheckoutBusy)
		log(false)
		if err := d.j.QueueWindowCheckout(id, status, holder, d.now()); err != nil {
			return ignoreClosed(err)
		}
		if releases() != seen {
			d.j.CheckoutReleased() // released while this check ran: check it again now
		}
		return nil
	}
	resolved, err := resolve(ctx, v.Proposal)
	if resolved.Pin != nil {
		defer resolved.Pin.Close()
	}
	if err != nil || ctx.Err() != nil {
		return notReady(err)
	}
	if resolved.Busy != nil {
		return queue(resolved.Busy.Holder)
	}
	f, err := resolved.Freeze(v.Proposal, "")
	if err != nil {
		return notReady(err)
	}
	if v.Type == approval.Run {
		run, ok := h.(interface {
			Reserve(*approval.Frozen, *supervisor.Directory) (func(), error)
		})
		pin, _ := resolved.Pin.(*supervisor.Directory)
		if !ok || pin == nil {
			return notReady(approval.ErrStale)
		}
		release, err := run.Reserve(&f, pin)
		if approval.IsCheckoutBusy(err) {
			return queue(approval.CheckoutHolderOf(err))
		}
		if err != nil {
			return notReady(err)
		}
		defer release()
	} else if b, ok := h.(interface{ MatchesWindowBinding(*approval.Frozen) bool }); !ok || !b.MatchesWindowBinding(&f) || resolved.Pin != nil {
		return notReady(approval.ErrStale)
	}
	if ctx.Err() != nil {
		return notReady(ctx.Err())
	}
	var secret keychain.Secret
	defer func() { secret.Clear() }()
	var job *deferredMerge
	var prepareErr error
	started, err := begin(f, d.now(), func() bool {
		if ctx.Err() != nil {
			return false
		}
		if v.Type == approval.Run {
			return true
		}
		cred := d.custody[windowTokenAction(v.Type)] // journal lock serializes with window destruction
		if cred.copy == nil {
			return false
		}
		secret = cred.copy()
		if v.WhenReady() {
			job, prepareErr = d.prepareDeferredMerge(f, h, secret)
			return prepareErr == nil
		}
		return !secret.Empty()
	})
	if err != nil {
		if job != nil {
			job.close()
		}
		if prepareErr != nil {
			return notReady(prepareErr)
		}
		return notReady(err)
	}
	log(true) // the durable start also records a successful retry
	if job != nil {
		d.launchDeferredMerge(job)
		return nil
	}
	return d.runStarted(h, started, secret)
}

// ignoreClosed drops the errors of a proposal that changed or a journal that is stopping.
func ignoreClosed(err error) error {
	if errors.Is(err, approval.ErrTransition) || errors.Is(err, approval.ErrStale) || errors.Is(err, approval.ErrStopping) ||
		errors.Is(err, approval.ErrNotFound) {
		return nil
	}
	return err
}

func (d *dispatcher) windowLoop(wake <-chan struct{}) error {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		select {
		case <-d.ctx.Done():
			return nil
		case <-wake:
		case <-t.C: // a rolling slot or the dispatcher may now be free
		}
		if err := d.drainWindowDispatch(); err != nil {
			return err
		}
		if err := d.drainWindowPermits(); err != nil {
			return err
		}
	}
}

// drainWindowPermits allows, without a click, each command permit proposed while approve-all is open
// (DEC-124), until approve-all's permit limits are reached. A permit it cannot allow waits for the person.
func (d *dispatcher) drainWindowPermits() error {
	h := d.handlers[approval.CommandPermit]
	if h == nil {
		return nil
	}
	for d.ctx.Err() == nil {
		id, window, err := d.j.NextWindowPermit(d.now())
		if err != nil || id == "" {
			return err
		}
		v, _, err := d.j.Get(id, d.now())
		if err != nil {
			return nil
		}
		resolved, err := h.Resolve(d.ctx, v.Proposal)
		if err != nil {
			return nil
		}
		f, err := resolved.Freeze(v.Proposal, "")
		if err != nil {
			return nil
		}
		if !d.inFlight.TryLock() {
			return nil // keep its place; the next tick tries again
		}
		token, err := h.Unlock(&f, nil)
		if err == nil {
			err = d.j.ApprovePermitUnderWindow(f, window, d.now())
		}
		if err != nil {
			d.inFlight.Unlock()
			if errors.Is(err, approval.ErrJournalIO) {
				return err
			}
			return nil
		}
		err = d.dispatch([]readyAction{{f.ID, h, token}})
		d.inFlight.Unlock()
		if err != nil && !errors.Is(err, approval.ErrStopping) {
			return err
		}
	}
	return nil
}

func (d *dispatcher) drainWindowDispatch() error {
	for d.ctx.Err() == nil {
		id, err := d.j.NextWindowDispatch(d.now())
		if err != nil || id == "" {
			return err
		}
		if !d.inFlight.TryLock() {
			return nil // keep its queue position; do not starve confirmed reviews
		}
		err = d.dispatchCovered(id, d.j.BeginWindowDispatch)
		d.inFlight.Unlock()
		if err != nil && !errors.Is(err, approval.ErrStopping) {
			return err
		}
	}
	return nil
}
