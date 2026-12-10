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
	ctx      context.Context
	j        *approval.Journal
	now      func() time.Time
	handlers map[approval.Action]actionexec.Handler
	// slot holds one confirmed batch, window opening, settings change or window attempt at a
	// time. Approvals and settings saves try for it and then wait (reserve); window openings
	// (tryReserve) and window attempts (drainWindowDispatch) only try.
	slot         chan struct{}
	waiting      atomic.Int32 // review requests blocked in reserve; window attempts yield to them
	failed       chan error
	windowState  func() (approval.WindowGuard, error)
	logPreflight func(*approval.ReviewTiming, bool)
	lockToken    func(keychain.Secret) (windowToken, error)
	custody      map[approval.Action]windowToken // set under slot, read/cleared under journal lock
	savingTokens atomic.Bool
	mergeSlots   chan struct{}
	mergeWorkers sync.WaitGroup
	// retryFirst are ids whose last automatic read was refused by the recovery quota. They are
	// served before older unknowns on the next pass so a full budget cannot starve them.
	retryFirst []string
}

func newDispatcher(ctx context.Context, j *approval.Journal, now func() time.Time, handlers map[approval.Action]actionexec.Handler) *dispatcher {
	return &dispatcher{ctx: ctx, j: j, now: now, handlers: handlers, slot: make(chan struct{}, 1), failed: make(chan error, 1),
		lockToken: lockWindowToken, mergeSlots: make(chan struct{}, approval.ApproveAllLimit)}
}

func (d *dispatcher) tryAcquire() bool {
	select {
	case d.slot <- struct{}{}:
		return true
	default:
		return false
	}
}

func (d *dispatcher) release() { <-d.slot }

// reserve waits for the dispatcher until ctx ends or the service stops. Review bounds ctx by
// the held assertion's expiry and reserves before taking the assertion, so a refusal here
// leaves it unused. Window attempts yield while anyone waits here.
func (d *dispatcher) reserve(ctx context.Context) (review.DispatchTurn, error) {
	d.waiting.Add(1)
	defer d.waiting.Add(-1)
	select {
	case d.slot <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-d.ctx.Done():
		return nil, approval.ErrStopping
	}
	if d.ctx.Err() != nil {
		d.release()
		return nil, approval.ErrStopping
	}
	if err := ctx.Err(); err != nil {
		d.release()
		return nil, err
	}
	t := &dispatchTurn{d: d}
	t.held.Store(true)
	return t, nil
}

// tryReserve takes the dispatcher only if it is free now. Window opening and renewal use only
// this; an approval or save tries it before it waits in reserve. It yields to an approval or
// save already waiting there, as window attempts do.
func (d *dispatcher) tryReserve() (review.DispatchTurn, bool) {
	if d.ctx.Err() != nil || d.waiting.Load() != 0 || !d.tryAcquire() {
		return nil, false
	}
	t := &dispatchTurn{d: d}
	t.held.Store(true)
	return t, true
}

// dispatchTurn is the dispatcher reserved by one review request. The request passes it to one
// approval or settings save, which takes it, or releases it.
type dispatchTurn struct {
	d    *dispatcher
	held atomic.Bool
}

func (t *dispatchTurn) Release() {
	if t.held.CompareAndSwap(true, false) {
		t.d.release()
	}
}

// take moves a reserved turn to the caller, which must call the returned release.
// A missing, foreign or already used turn is refused rather than waited for.
func (d *dispatcher) take(turn review.DispatchTurn) (func(), bool) {
	t, ok := turn.(*dispatchTurn)
	if !ok || t == nil || t.d != d || !t.held.CompareAndSwap(true, false) {
		return nil, false
	}
	return sync.OnceFunc(d.release), true
}

func (d *dispatcher) controls(p *actionexec.Providers) review.Actions {
	targets := func() []review.CredentialTarget {
		var out []review.CredentialTarget
		for _, t := range p.Targets() {
			out = append(out, review.CredentialTarget(t))
		}
		return out
	}
	return review.Actions{
		Supports: func(a approval.Action) bool { return d.handlers[a] != nil },
		Resolve: func(ctx context.Context, p approval.Proposal) (approval.Resolved, error) {
			if h := d.handlers[p.Type]; h != nil {
				return h.Resolve(ctx, p)
			}
			return approval.Resolved{}, approval.Refusal{Code: "not_configured"}
		},
		Reserve: d.reserve, TryReserve: d.tryReserve, Approve: d.submit, ReadBack: d.readBack, Targets: targets(), CredentialTargets: targets,
		BeforeUnseal: func(f approval.Frozen) error {
			v, _, err := d.j.Get(f.ID, d.now())
			if err != nil || v.Type != approval.GmailSend {
				return err
			}
			return d.j.ReserveGmailSend(f, d.now(), p.GmailHourlyLimit())
		},
		ApproveWindow: func(turn review.DispatchTurn, items []approval.Frozen, credentialID, challenge, key []byte, pins []io.Closer, grant approval.WindowGrant) error {
			return d.submitWindow(turn, p.WindowTokens, items, credentialID, challenge, key, pins, grant)
		},
		CanReadBack: func(a approval.Action) bool { _, ok := d.handlers[a].(actionexec.ReadBack); return ok },
		Save: func(ctx context.Context, turn review.DispatchTurn, service string, read, write keychain.Secret, key []byte) error {
			return d.saveTokens(turn, func() error { return p.Save(ctx, service, read, write, key) })
		},
		SaveSlot: func(ctx context.Context, turn review.DispatchTurn, name string, token keychain.Secret, key []byte) error {
			return d.saveTokens(turn, func() error { return p.SaveSlot(ctx, name, token, key) })
		},
	}
}

func (d *dispatcher) saveTokens(turn review.DispatchTurn, save func() error) error {
	release, ok := d.take(turn)
	if !ok {
		return approval.ErrTransition
	}
	defer release()
	if d.ctx.Err() != nil || d.j.Expire(d.now()) != nil {
		return approval.ErrStopping
	}
	d.savingTokens.Store(true)
	defer d.savingTokens.Store(false)
	if err := save(); err != nil {
		return err
	}
	return d.j.RecordLocal("settings_changed", d.now())
}

func (d *dispatcher) submit(turn review.DispatchTurn, items []approval.Frozen, credentialID, challenge, key []byte, pin io.Closer) error {
	if d.ctx.Err() != nil || len(credentialID) == 0 || len(key) != 32 || len(items) == 0 || len(items) > 10 {
		return approval.ErrTransition
	}
	release, ok := d.take(turn)
	if !ok {
		return approval.ErrTransition
	}
	type dispatchKey struct {
		action                     approval.Action
		origin, account, workspace string
	}
	secrets := make(map[dispatchKey]keychain.Secret)
	work := make([]readyAction, 0, len(items))
	var releaseReservation func()
	var releaseDispatch func()
	clearAndRelease := func() {
		if releaseReservation != nil {
			releaseReservation()
		}
		for _, s := range secrets {
			s.Clear()
		}
		if releaseDispatch != nil {
			releaseDispatch()
		}
		release()
	}
	submitted := false
	defer func() {
		if !submitted {
			clearAndRelease()
		}
	}()
	for _, f := range items {
		v, _, err := d.j.Get(f.ID, d.now())
		if err != nil {
			return err
		}
		if !v.Approvable() || v.Version != f.Version || len(items) > 1 && !v.BatchEligible() {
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
			if scoped, ok := h.(interface{ BeginDispatch() (func(), error) }); ok && v.Type == approval.GmailSend {
				releaseDispatch, err = scoped.BeginDispatch()
				if err != nil {
					return err
				}
			}
			token, err = h.Unlock(&f, key)
			if err != nil {
				return err
			}
			secrets[b] = token
		}
		if local, ok := h.(*actionexec.RunHandler); ok {
			directory, _ := pin.(*supervisor.Directory)
			releaseReservation, err = local.Reserve(&f, directory)
			if err != nil {
				return err
			}
		}
		if v.WhenReady() {
			job, err := d.prepareDeferredMerge(f, h, token)
			if err != nil {
				return err
			}
			if err := d.j.ApproveAll(items, credentialID, challenge, d.now()); err != nil {
				job.close()
				return err
			}
			d.launchDeferredMerge(job)
			return nil // clear the ordinary unsealed copy and release the approval lock
		}
		work = append(work, readyAction{f.ID, h, token})
	}
	if err := d.j.ApproveAll(items, credentialID, challenge, d.now()); err != nil {
		return err
	}
	submitted = true
	d.startWork(work, clearAndRelease)
	return nil
}

func (d *dispatcher) startWork(work []readyAction, release func()) {
	go func() {
		defer release()
		if err := d.dispatch(work); err != nil {
			select {
			case d.failed <- err:
			default:
			}
		}
	}()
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
		if err := d.runStarted(action.h, v, action.token); err != nil {
			return err
		}
	}
	return nil
}

func (d *dispatcher) runStarted(h actionexec.Handler, v approval.View, token keychain.Secret) error {
	if err := h.Run(d.ctx, d.j, v, token); err != nil &&
		(errors.Is(err, approval.ErrJournalIO) || d.ctx.Err() == nil && !errors.Is(err, approval.ErrTransition)) {
		return err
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
	d.slot <- struct{}{}
	defer d.release()
	d.mergeWorkers.Wait()
	// A signal or other shutdown cause may have won the select before this failure was reported.
	select {
	case err := <-d.failed:
		return err
	default:
		return nil
	}
}
