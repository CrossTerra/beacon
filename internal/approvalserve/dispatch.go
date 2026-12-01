package approvalserve

import (
	"context"
	"errors"
	"io"
	"sync"
	"sync/atomic"
	"time"

	"github.com/CrossTerra/beacon/internal/actionexec"
	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/keychain"
	"github.com/CrossTerra/beacon/internal/review"
	"github.com/CrossTerra/beacon/internal/supervisor"
)

type dispatcher struct {
	ctx          context.Context
	j            *approval.Journal
	now          func() time.Time
	handlers     map[approval.Action]actionexec.Handler
	inFlight     sync.Mutex // one confirmed batch or settings change at a time
	failed       chan error
	windowState  func() (approval.WindowGuard, error)
	savingTokens atomic.Bool
	// retryFirst are ids whose last automatic read was refused by the recovery quota. They are
	// served before older unknowns on the next pass so a full budget cannot starve them.
	retryFirst []string
}

func newDispatcher(ctx context.Context, j *approval.Journal, now func() time.Time, handlers map[approval.Action]actionexec.Handler) *dispatcher {
	return &dispatcher{ctx: ctx, j: j, now: now, handlers: handlers, failed: make(chan error, 1)}
}

func (d *dispatcher) controls(p *actionexec.Providers) review.Actions {
	var targets []review.CredentialTarget
	for _, t := range p.Targets() {
		targets = append(targets, review.CredentialTarget(t))
	}
	return review.Actions{
		Supports: func(a approval.Action) bool { return d.handlers[a] != nil },
		Resolve: func(ctx context.Context, p approval.Proposal) (approval.Resolved, error) {
			if h := d.handlers[p.Type]; h != nil {
				return h.Resolve(ctx, p)
			}
			return approval.Resolved{}, approval.Refusal{Code: "not_configured"}
		},
		Approve: d.submit, ReadBack: d.readBack, Targets: targets,
		ApproveWindow: d.submitWindow,
		CanReadBack:   func(a approval.Action) bool { _, ok := d.handlers[a].(actionexec.ReadBack); return ok },
		Save: func(ctx context.Context, service string, read, write keychain.Secret, key []byte) error {
			if !d.inFlight.TryLock() {
				return approval.Refusal{Code: "busy"}
			}
			defer d.inFlight.Unlock()
			if d.ctx.Err() != nil || d.j.Expire(d.now()) != nil {
				return approval.ErrStopping
			}
			return d.saveTokens(func() error { return p.Save(ctx, service, read, write, key) })
		},
	}
}

func (d *dispatcher) saveTokens(save func() error) error {
	d.savingTokens.Store(true)
	defer d.savingTokens.Store(false)
	if err := save(); err != nil {
		return err
	}
	return d.j.RecordLocal("settings_changed", d.now())
}

func (d *dispatcher) submit(items []approval.Frozen, credentialID, challenge, key []byte, pin io.Closer) error {
	return d.submitAsserted(items, credentialID, challenge, key, pin, nil)
}

func (d *dispatcher) submitWindow(item approval.Frozen, credentialID, key []byte, pin io.Closer, grant approval.WindowGrant) error {
	defer clear(key)
	return d.submitAsserted([]approval.Frozen{item}, credentialID, nil, key, pin, &grant)
}

// Both assertion routes use the same dispatch path. Check every exact binding and unseal its write
// token before approving anything. The worker gets only scoped credentials, never the vault key.
func (d *dispatcher) submitAsserted(items []approval.Frozen, credentialID, challenge, key []byte, pin io.Closer, grant *approval.WindowGrant) error {
	if d.ctx.Err() != nil || len(credentialID) == 0 || len(key) != 32 || len(items) == 0 || len(items) > 10 {
		return approval.ErrTransition
	}
	if !d.inFlight.TryLock() {
		return approval.Refusal{Code: "busy"}
	}
	type dispatchKey struct {
		action                     approval.Action
		origin, account, workspace string
	}
	secrets := make(map[dispatchKey]keychain.Secret)
	work := make([]readyAction, 0, len(items))
	var releaseReservation func()
	var destroyWindow func()
	clearAndRelease := func() {
		if releaseReservation != nil {
			releaseReservation()
		}
		for _, s := range secrets {
			s.Clear()
		}
		d.inFlight.Unlock()
	}
	submitted := false
	defer func() {
		if destroyWindow != nil {
			destroyWindow()
		}
		if !submitted {
			clearAndRelease()
		}
	}()
	var guard approval.WindowGuard
	if grant != nil {
		if len(items) != 1 || !grant.Action.SupportsWindow() || d.windowState == nil {
			return approval.ErrTransition
		}
		var err error
		guard, err = d.windowState()
		if err != nil {
			return err
		}
	}
	for _, f := range items {
		v, _, err := d.j.Get(f.ID, d.now())
		if err != nil {
			return err
		}
		if v.Status != "pending" || v.Version != f.Version || len(items) > 1 && v.Type != approval.Merge && v.Type != approval.Post {
			return approval.ErrTransition
		}
		if grant != nil && v.Type != grant.Action {
			return approval.ErrTransition
		}
		h := d.handlers[v.Type]
		if h == nil {
			return approval.Refusal{Code: "not_configured"}
		}
		workspace, _ := f.Destination["workspace"].(string)
		b := dispatchKey{v.Type, f.Origin, f.Account, workspace}
		token, ok := secrets[b]
		if !ok {
			if grant != nil && v.Type == approval.Merge {
				unsealer, ok := h.(interface {
					UnlockForWindow(*approval.Frozen, []byte) (keychain.Secret, error)
				})
				if !ok {
					return approval.ErrTransition
				}
				token, err = unsealer.UnlockForWindow(&f, key)
			} else {
				token, err = h.Unlock(&f, key)
			}
			if grant != nil {
				clear(key)
			}
			if err != nil {
				return err
			}
			secrets[b] = token
			if grant != nil && v.Type == approval.Merge {
				locked, err := token.LockedCopy()
				if err != nil {
					return approval.Refusal{Code: "credential_unavailable"}
				}
				destroyWindow = locked.Clear
			}
		}
		if local, ok := h.(*actionexec.RunHandler); ok {
			directory, _ := pin.(*supervisor.Directory)
			releaseReservation, err = local.Reserve(&f, directory)
			if err != nil {
				return err
			}
		}
		work = append(work, readyAction{f.ID, h, token})
	}
	if grant != nil {
		if err := d.j.ApproveWindow(items[0], credentialID, d.now(), *grant, destroyWindow, guard); err != nil {
			return err
		}
		destroyWindow = nil // journal owns revocation; initial dispatch owns its separate short-lived token
	} else if err := d.j.ApproveAll(items, credentialID, challenge, d.now()); err != nil {
		return err
	}
	submitted = true
	go func() {
		defer clearAndRelease()
		if err := d.dispatch(work); err != nil {
			select {
			case d.failed <- err:
			default:
			}
		}
	}()
	return nil
}

type readyAction struct {
	id    string
	h     actionexec.Handler
	token keychain.Secret
}

func (d *dispatcher) dispatch(work []readyAction) error {
	for _, action := range work {
		if d.ctx.Err() != nil {
			return nil
		}
		v, err := d.j.StartAsserted(action.id, d.now())
		switch {
		case errors.Is(err, approval.ErrStopping):
			return nil
		case errors.Is(err, approval.ErrTransition): // expired waiting behind an earlier action
			continue
		case err != nil:
			return err
		}
		if err := action.h.Run(d.ctx, d.j, v, action.token); err != nil &&
			(errors.Is(err, approval.ErrJournalIO) || d.ctx.Err() == nil && !errors.Is(err, approval.ErrTransition)) {
			return err
		}
	}
	return nil
}

func (d *dispatcher) readBack(ctx context.Context, v approval.View) error {
	if h, ok := d.handlers[v.Type].(actionexec.ReadBack); ok {
		return h.Reconcile(ctx, d.j, v.ID)
	}
	return nil
}

func (d *dispatcher) recover() error {
	return d.recoverEvery(15 * time.Second)
}

func (d *dispatcher) recoverEvery(tick time.Duration) error {
	t := time.NewTicker(tick)
	defer t.Stop()
	for d.ctx.Err() == nil {
		if err := d.recoverPass(); err != nil {
			return err
		}
		select {
		case <-d.ctx.Done():
		case <-t.C:
		}
	}
	return nil
}

func (d *dispatcher) recoverPass() error {
	pending := prioritize(d.j.Unknowns(), d.retryFirst)
	d.retryFirst = nil
	var denied []string
	for _, v := range pending {
		if d.ctx.Err() != nil {
			return nil
		}
		h, ok := d.handlers[v.Type].(actionexec.ReadBack)
		if !ok || !h.Due(v) {
			continue
		}
		var err error
		if auto, ok := h.(interface {
			Recover(context.Context, *approval.Journal, string) error
		}); ok {
			err = auto.Recover(d.ctx, d.j, v.ID)
		} else {
			err = h.Reconcile(d.ctx, d.j, v.ID)
		}
		if errors.Is(err, actionexec.ErrRecoveryQuota) {
			denied = append(denied, v.ID)
			continue
		}
		if err != nil {
			return err
		}
	}
	d.retryFirst = denied
	return nil
}

func prioritize(pending []approval.View, first []string) []approval.View {
	if len(first) == 0 || len(pending) < 2 {
		return pending
	}
	rank := make(map[string]int, len(first))
	for i, id := range first {
		rank[id] = i
	}
	out := make([]approval.View, 0, len(pending))
	for _, id := range first {
		for _, v := range pending {
			if v.ID == id {
				out = append(out, v)
			}
		}
	}
	for _, v := range pending {
		if _, ok := rank[v.ID]; !ok {
			out = append(out, v)
		}
	}
	return out
}

func (d *dispatcher) wait() error {
	d.inFlight.Lock()
	defer d.inFlight.Unlock()
	// A signal or other shutdown cause may have won the select before this failure was reported.
	select {
	case err := <-d.failed:
		return err
	default:
		return nil
	}
}
