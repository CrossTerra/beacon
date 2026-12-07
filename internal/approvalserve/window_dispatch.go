package approvalserve

import (
	"context"
	"errors"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/keychain"
	"github.com/CrossTerra/beacon/internal/supervisor"
)

func (d *dispatcher) windowDispatch(id string) error {
	return d.windowDispatchWith(id, d.j.BeginWindowDispatch)
}

func (d *dispatcher) windowDispatchWith(id string, begin func(approval.Frozen, time.Time, func() bool) (approval.View, error)) error {
	if d.ctx.Err() != nil {
		return approval.ErrStopping
	}
	if !d.inFlight.TryLock() {
		d.j.MarkWindowNotReady(id, "busy", d.now())
		return nil
	}
	defer d.inFlight.Unlock()
	v, status, err := d.j.WindowRequest(id, d.now())
	if errors.Is(err, approval.ErrNotFound) || err == nil && !status.Covered {
		return nil
	}
	if err != nil {
		return err
	}
	h := d.handlers[v.Type]
	if h == nil {
		d.j.MarkWindowNotReady(id, "unavailable", d.now())
		return nil
	}
	// Standing dispatch checks one proposal under its existing outer deadline, including vault wait.
	ctx, cancel := context.WithTimeout(d.ctx, 12*time.Second)
	defer cancel()
	resolved, err := h.Resolve(ctx, v.Proposal)
	if resolved.Pin != nil {
		defer resolved.Pin.Close()
	}
	notReady := func(err error) error {
		if errors.Is(err, approval.ErrJournalIO) {
			return err
		}
		code := "unavailable"
		var refusal approval.Refusal
		if errors.As(err, &refusal) {
			switch refusal.Code {
			case "checks_not_green", "changes_requested", "head_moved", "base_changed", "pr_exists", "head_missing", "base_missing", "checkout_busy", "checkout_changed", "busy":
				code = refusal.Code
			}
		}
		d.j.MarkWindowNotReady(id, code, d.now())
		return nil
	}
	if err != nil || ctx.Err() != nil {
		return notReady(err)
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
	if job != nil {
		d.launchDeferredMerge(job)
	}
	if job != nil {
		return nil
	}
	return d.runStarted(h, started, secret)
}

func (d *dispatcher) windowLoop(ids <-chan string) error {
	for {
		select {
		case <-d.ctx.Done():
			return nil
		case id := <-ids:
			if err := d.windowDispatch(id); err != nil && !errors.Is(err, approval.ErrStopping) {
				return err
			}
		}
	}
}
