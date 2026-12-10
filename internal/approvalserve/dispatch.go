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

// windowHandoff bounds how long browser routes are refused after a due window attempt
// found the slot taken, so the attempt can take it when it is next released.
const windowHandoff = 2 * time.Second

// dispatchSlot is one confirmed batch, settings change or window attempt at a time. Busy
// reads its state without taking it, so asking never makes a submission busy.
type dispatchSlot struct {
	mu       sync.Mutex
	held     atomic.Bool
	released chan struct{} // wakes a window attempt waiting for a handoff

	handoffMu sync.Mutex
	handoff   time.Time // a due window attempt goes first until then
}

func (s *dispatchSlot) Lock() {
	s.mu.Lock()
	s.held.Store(true)
}

func (s *dispatchSlot) TryLock() bool {
	if !s.mu.TryLock() {
		return false
	}
	s.held.Store(true)
	return true
}

func (s *dispatchSlot) Unlock() {
	s.held.Store(false)
	s.mu.Unlock()
	if s.handoffPending() {
		select {
		case s.released <- struct{}{}:
		default:
		}
	}
}

func (s *dispatchSlot) Busy() bool { return s.held.Load() || s.handoffPending() }

// tryRoute is TryLock for a browser route. It never waits, and it yields while a due
// window attempt is waiting for the slot.
func (s *dispatchSlot) tryRoute() bool {
	return !s.handoffPending() && s.TryLock()
}

// tryWindow is TryLock for a due window attempt. If the slot is taken, the next release
// goes to the attempt unless windowHandoff passes first.
func (s *dispatchSlot) tryWindow() bool {
	s.handoffMu.Lock()
	defer s.handoffMu.Unlock()
	if s.TryLock() {
		s.handoff = time.Time{}
		return true
	}
	if now := time.Now(); !now.Before(s.handoff) {
		s.handoff = now.Add(windowHandoff)
	}
	// A release between the first try and recording the handoff did not wake us.
	if s.TryLock() {
		s.handoff = time.Time{}
		return true
	}
	return false
}

func (s *dispatchSlot) handoffPending() bool {
	s.handoffMu.Lock()
	defer s.handoffMu.Unlock()
	return time.Now().Before(s.handoff)
}

// dispatchClaim holds the slot for a review route from before it uses an assertion. The
// operation it is passed to takes it over; otherwise Release returns it.
type dispatchClaim struct {
	d     *dispatcher
	mu    sync.Mutex
	taken bool
}

func (d *dispatcher) tryClaim() (review.Claim, bool) {
	if !d.inFlight.tryRoute() {
		return nil, false
	}
	return &dispatchClaim{d: d}, true
}

func (c *dispatchClaim) take() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.taken {
		return false
	}
	c.taken = true
	return true
}

func (c *dispatchClaim) Release() {
	if c.take() {
		c.d.inFlight.Unlock()
	}
}

// acquire returns with inFlight held, taken over from the route's claim or tried now.
func (d *dispatcher) acquire(claim review.Claim) error {
	if claim == nil {
		if !d.inFlight.TryLock() {
			return approval.Refusal{Code: "busy"}
		}
		return nil
	}
	if c, ok := claim.(*dispatchClaim); !ok || c.d != d || !c.take() {
		return approval.ErrTransition
	}
	return nil
}

type dispatcher struct {
	ctx          context.Context
	j            *approval.Journal
	now          func() time.Time
	handlers     map[approval.Action]actionexec.Handler
	inFlight     dispatchSlot
	failed       chan error
	windowState  func() (approval.WindowGuard, error)
	logPreflight func(*approval.ReviewTiming, bool)
	lockToken    func(keychain.Secret) (windowToken, error)
	custody      map[approval.Action]windowToken // set under inFlight, read/cleared under journal lock
	savingTokens atomic.Bool
	mergeSlots   chan struct{}
	mergeWorkers sync.WaitGroup
	// retryFirst are ids whose last automatic read was refused by the recovery quota. They are
	// served before older unknowns on the next pass so a full budget cannot starve them.
	retryFirst []string
}

func newDispatcher(ctx context.Context, j *approval.Journal, now func() time.Time, handlers map[approval.Action]actionexec.Handler) *dispatcher {
	d := &dispatcher{ctx: ctx, j: j, now: now, handlers: handlers, failed: make(chan error, 1), lockToken: lockWindowToken,
		mergeSlots: make(chan struct{}, approval.ApproveAllLimit)}
	d.inFlight.released = make(chan struct{}, 1)
	return d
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
		TryDispatch: d.tryClaim, DispatcherBusy: d.inFlight.Busy,
		Supports: func(a approval.Action) bool { return d.handlers[a] != nil },
		Resolve: func(ctx context.Context, p approval.Proposal) (approval.Resolved, error) {
			if h := d.handlers[p.Type]; h != nil {
				return h.Resolve(ctx, p)
			}
			return approval.Resolved{}, approval.Refusal{Code: "not_configured"}
		},
		Approve: d.submit, ReadBack: d.readBack, Targets: targets(), CredentialTargets: targets,
		BeforeUnseal: func(f approval.Frozen) error {
			v, _, err := d.j.Get(f.ID, d.now())
			if err != nil || v.Type != approval.GmailSend {
				return err
			}
			return d.j.ReserveGmailSend(f, d.now(), p.GmailHourlyLimit())
		},
		ApproveWindow: func(claim review.Claim, items []approval.Frozen, credentialID, challenge, key []byte, pins []io.Closer, grant approval.WindowGrant) error {
			return d.submitWindow(claim, p.WindowTokens, items, credentialID, challenge, key, pins, grant)
		},
		CanReadBack: func(a approval.Action) bool { _, ok := d.handlers[a].(actionexec.ReadBack); return ok },
		Save: func(ctx context.Context, claim review.Claim, service string, read, write keychain.Secret, key []byte) error {
			if err := d.acquire(claim); err != nil {
				return err
			}
			defer d.inFlight.Unlock()
			if d.ctx.Err() != nil || d.j.Expire(d.now()) != nil {
				return approval.ErrStopping
			}
			return d.saveTokens(func() error { return p.Save(ctx, service, read, write, key) })
		},
		SaveSlot: func(ctx context.Context, claim review.Claim, name string, token keychain.Secret, key []byte) error {
			if err := d.acquire(claim); err != nil {
				return err
			}
			defer d.inFlight.Unlock()
			if d.ctx.Err() != nil || d.j.Expire(d.now()) != nil {
				return approval.ErrStopping
			}
			return d.saveTokens(func() error { return p.SaveSlot(ctx, name, token, key) })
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

func (d *dispatcher) submit(claim review.Claim, items []approval.Frozen, credentialID, challenge, key []byte, pin io.Closer) error {
	if d.ctx.Err() != nil || len(credentialID) == 0 || len(key) != 32 || len(items) == 0 || len(items) > 10 {
		return approval.ErrTransition
	}
	if err := d.acquire(claim); err != nil {
		return err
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
		d.inFlight.Unlock()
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
	d.inFlight.Lock()
	defer d.inFlight.Unlock()
	d.mergeWorkers.Wait()
	// A signal or other shutdown cause may have won the select before this failure was reported.
	select {
	case err := <-d.failed:
		return err
	default:
		return nil
	}
}
