package approvalserve

import (
	"context"
	"errors"
	"io"
	"slices"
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
	inFlight     *dispatchSlot // one confirmed batch or settings change at a time
	failed       chan error
	windowState  func() (approval.WindowGuard, error)
	logPreflight func(*approval.ReviewTiming, bool)
	grantWatched func() // test hook: runs when the grant watcher wakes for a change
	lockToken    func(keychain.Secret) (windowToken, error)
	custody      map[approval.Action]windowToken // set under inFlight, read/cleared under journal lock
	savingTokens atomic.Bool
	mergeSlots   chan struct{}
	mergeWorkers sync.WaitGroup
	// retryFirst are ids whose last automatic read was refused by the recovery quota. They are
	// served before older unknowns on the next pass so a full budget cannot starve them.
	retryFirst []string
	// queued are individually approved runs waiting for their checkout, with the pin from review.
	queueMu   sync.Mutex
	queued    []queuedRun
	queueWake chan struct{}
}

// queuedRun keeps the reviewed directory pin of an approved run until its checkout is free.
type queuedRun struct {
	id     string
	frozen approval.Frozen
	pin    *supervisor.Directory
}

// dispatchSlot is a lock whose state review pages can peek at without taking it. The
// peek and the try-lock read the same channel, so a release is visible to both at once.
type dispatchSlot struct{ taken chan struct{} }

func newDispatchSlot() *dispatchSlot { return &dispatchSlot{make(chan struct{}, 1)} }

func (s *dispatchSlot) Lock() { s.taken <- struct{}{} }

func (s *dispatchSlot) TryLock() bool {
	select {
	case s.taken <- struct{}{}:
		return true
	default:
		return false
	}
}

func (s *dispatchSlot) Unlock() {
	select {
	case <-s.taken:
	default:
		panic("approvalserve: unlock of a free dispatcher")
	}
}

func (s *dispatchSlot) Held() bool { return len(s.taken) != 0 }

func newDispatcher(ctx context.Context, j *approval.Journal, now func() time.Time, handlers map[approval.Action]actionexec.Handler) *dispatcher {
	return &dispatcher{ctx: ctx, j: j, now: now, handlers: handlers, failed: make(chan error, 1), lockToken: lockWindowToken,
		mergeSlots: make(chan struct{}, approval.ApproveAllLimit), inFlight: newDispatchSlot(), queueWake: make(chan struct{}, 1)}
}

// Status checks are advisory. A concurrent page can show the latest completed
// check without waiting for or starting another vault open.
type credentialStatusCache struct {
	inFlight sync.Mutex
	latest   atomic.Pointer[[]review.CredentialTarget]
	read     func() []review.CredentialTarget
}

func newCredentialStatusCache(initial []review.CredentialTarget, read func() []review.CredentialTarget) *credentialStatusCache {
	c := &credentialStatusCache{read: read}
	c.latest.Store(&initial)
	return c
}

func (c *credentialStatusCache) snapshot() []review.CredentialTarget { return *c.latest.Load() }

func (c *credentialStatusCache) refresh() []review.CredentialTarget {
	if !c.inFlight.TryLock() {
		return c.snapshot()
	}
	defer c.inFlight.Unlock()
	before := c.latest.Load()
	checked := c.read()
	c.latest.CompareAndSwap(before, &checked) // don't overwrite a save that raced the read
	return c.snapshot()
}

func (c *credentialStatusCache) saved(name, status string) {
	for {
		before := c.latest.Load()
		checked := slices.Clone(*before)
		for i := range checked {
			if checked[i].Slot == name {
				checked[i].Status = status
			}
		}
		if c.latest.CompareAndSwap(before, &checked) {
			return
		}
	}
}

func (d *dispatcher) controls(p *actionexec.Providers) review.Actions {
	convert := func(targets []actionexec.CredentialTarget) []review.CredentialTarget {
		var out []review.CredentialTarget
		for _, t := range targets {
			out = append(out, review.CredentialTarget(t))
		}
		return out
	}
	targets := convert(p.Targets())
	credentialStatus := newCredentialStatusCache(targets, func() []review.CredentialTarget {
		return convert(p.CredentialTargets())
	})
	return review.Actions{
		AllowPermit:    d.allowByClick,
		DispatcherBusy: d.inFlight.Held,
		Supports:       func(a approval.Action) bool { return d.handlers[a] != nil },
		Resolve: func(ctx context.Context, p approval.Proposal) (approval.Resolved, error) {
			if h := d.handlers[p.Type]; h != nil {
				return h.Resolve(ctx, p)
			}
			return approval.Resolved{}, approval.Refusal{Code: "not_configured"}
		},
		Approve: d.submit, ReadBack: d.readBack, Targets: targets, CredentialTargets: credentialStatus.refresh,
		CredentialStatusSnapshot: credentialStatus.snapshot,
		BeforeUnseal: func(f approval.Frozen) error {
			v, _, err := d.j.Get(f.ID, d.now())
			if err != nil {
				return err
			}
			switch v.Type {
			case approval.GmailSend:
				return d.j.ReserveGmailSend(f, d.now(), p.GmailHourlyLimit())
			case approval.HubSpotDraft:
				return d.j.ReserveHubSpotDraft(f, d.now(), p.HubSpotHourlyLimit())
			}
			return nil
		},
		ApproveWindow: func(items []approval.Frozen, credentialID, challenge, key []byte, pins []io.Closer, grant approval.WindowGrant) error {
			return d.submitWindow(p.WindowTokens, items, credentialID, challenge, key, pins, grant)
		},
		CanReadBack: func(a approval.Action) bool { _, ok := d.handlers[a].(actionexec.ReadBack); return ok },
		CancelLoop: func(id string) error {
			if engine, ok := d.handlers[approval.ReviewLoop].(interface{ Cancel(string) error }); ok {
				return engine.Cancel(id) // also stops the loop's runs and releases its claims
			}
			_, err := d.j.CancelLoop(id, d.now())
			return err
		},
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
		SaveSlot: func(ctx context.Context, name string, token keychain.Secret, key []byte) error {
			if !d.inFlight.TryLock() {
				return approval.Refusal{Code: "busy"}
			}
			defer d.inFlight.Unlock()
			if d.ctx.Err() != nil || d.j.Expire(d.now()) != nil {
				return approval.ErrStopping
			}
			return d.saveTokens(func() error {
				status, err := p.SaveSlotWithStatus(ctx, name, token, key)
				if err == nil {
					credentialStatus.saved(name, status)
				}
				return err
			})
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

// submit commits one passkey approval. pins holds the review's checkout pins in item order;
// a batch of Beacon's resume runs has one per run (DEC-89).
func (d *dispatcher) submit(items []approval.Frozen, credentialID, challenge, key []byte, pins []review.ApprovalPin) error {
	// Command permits, alone or in a batch of permits, and the work loop's start are approved without the
	// write vault (DEC-112, DEC-113).
	if d.ctx.Err() != nil || len(credentialID) == 0 || len(key) != 32 && len(key) != 0 || len(items) == 0 || len(items) > 10 {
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
	var reservations []func()
	var releaseDispatch func()
	clearAndRelease := func() {
		for _, release := range reservations {
			release()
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
	var waiting []queuedRun // approved runs whose checkout is in use
	var holders []string
	defer func() {
		if !submitted {
			for _, q := range waiting {
				_ = q.pin.Close()
			}
			clearAndRelease()
		}
	}()
	for i, f := range items {
		v, _, err := d.j.Get(f.ID, d.now())
		if err != nil {
			return err
		}
		if !v.Approvable() || v.Version != f.Version || len(items) > 1 && !v.BatchEligible() ||
			(len(key) == 0) != v.Type.PresenceApproved() {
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
		if v.Type == approval.ReviewLoop {
			// One individual assertion over one statement (DEC-100). A reapproval checks every
			// bound identity again first. The engine starts only after the approval commits.
			if len(items) != 1 {
				return approval.ErrTransition
			}
			loops, engine := h.(loopStarter)
			if v.Status == "needs_reapproval" {
				if !engine {
					return approval.Refusal{Code: "not_configured"}
				}
				// One bounded read under the dispatch lock; the engine's worker keeps any longer
				// retries once the loop runs.
				ctx, cancel := context.WithTimeout(d.ctx, loopReapprovalWait)
				_, err := loops.CheckReapproval(ctx, f.ID)
				cancel()
				if err != nil {
					return err
				}
			}
			if err := d.j.ApproveAll(items, credentialID, challenge, d.now()); err != nil {
				return err
			}
			if engine {
				loops.StartLoop(d.ctx, f.ID)
			}
			return nil
		}
		if local, ok := h.(*actionexec.RunHandler); ok {
			var directory *supervisor.Directory
			var queueIfBusy bool
			if i < len(pins) {
				directory, _ = pins[i].Pin.(*supervisor.Directory)
				queueIfBusy = pins[i].QueueIfBusy
			}
			release, err := local.Reserve(&f, directory)
			if approval.IsCheckoutBusy(err) && queueIfBusy && directory != nil {
				// Approve it now and start it when the checkout is free, with the pin from review.
				holder := approval.CheckoutHolderOf(err)
				owned, err := directory.Dup()
				if err != nil {
					return approval.Refusal{Code: "checkout_missing"}
				}
				waiting = append(waiting, queuedRun{id: f.ID, frozen: f, pin: owned})
				holders = append(holders, holder)
				continue
			}
			if err != nil {
				return err
			}
			reservations = append(reservations, release)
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
	for i, q := range waiting {
		if err := d.j.QueueApprovedRun(q.id, holders[i], d.now()); err != nil {
			_ = q.pin.Close() // the approval lapses with the start window
			continue
		}
		d.enqueue(q)
	}
	d.startWork(work, func() {
		clearAndRelease()
		if len(waiting) != 0 {
			d.wakeQueue() // the checkout may have been released while this review held the dispatcher
		}
	})
	return nil
}

// allowByClick approves one command permit by the person's click under the open approve-all window and
// runs it (DEC-112). The review checked the session; the journal checks the window again.
func (d *dispatcher) allowByClick(f approval.Frozen, credentialID []byte, window int64) error {
	if d.ctx.Err() != nil {
		return approval.ErrTransition
	}
	if !d.inFlight.TryLock() {
		return approval.Refusal{Code: "busy"}
	}
	h := d.handlers[approval.CommandPermit]
	if h == nil {
		d.inFlight.Unlock()
		return approval.Refusal{Code: "not_configured"}
	}
	token, err := h.Unlock(&f, nil)
	if err == nil {
		err = d.j.ApprovePermitByClick(f, credentialID, window, d.now())
	}
	if err != nil {
		d.inFlight.Unlock()
		return err
	}
	d.startWork([]readyAction{{f.ID, h, token}}, d.inFlight.Unlock)
	return nil
}

func (d *dispatcher) enqueue(q queuedRun) {
	d.queueMu.Lock()
	defer d.queueMu.Unlock()
	d.queued = append(d.queued, q)
}

func (d *dispatcher) wakeQueue() {
	select {
	case d.queueWake <- struct{}{}:
	default:
	}
}

// dropQueued removes a queued run and closes its pin.
func (d *dispatcher) dropQueued(id string) {
	d.queueMu.Lock()
	defer d.queueMu.Unlock()
	for i, q := range d.queued {
		if q.id == id {
			_ = q.pin.Close()
			d.queued = slices.Delete(d.queued, i, i+1)
			return
		}
	}
}

func (d *dispatcher) closeQueue() {
	d.queueMu.Lock()
	defer d.queueMu.Unlock()
	for _, q := range d.queued {
		_ = q.pin.Close()
	}
	d.queued = nil
}

// queueLoop starts approved runs when their checkout is free, and requeues covered runs that
// were waiting for a checkout under approve-all. Waiting spends no retry time or provider reads.
func (d *dispatcher) queueLoop(released <-chan struct{}, wakeWindow func()) error {
	defer d.closeQueue()
	t := time.NewTicker(2 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-d.ctx.Done():
			return nil
		case <-released:
			d.j.CheckoutReleased()
			wakeWindow()
		case <-d.queueWake:
		case <-t.C:
		}
		if err := d.startQueued(); err != nil {
			return err
		}
	}
}

func (d *dispatcher) startQueued() error {
	d.queueMu.Lock()
	queued := slices.Clone(d.queued)
	d.queueMu.Unlock()
	for _, q := range queued {
		if d.ctx.Err() != nil {
			return nil
		}
		at := d.now()
		v, _, err := d.j.Get(q.id, at)
		if err != nil || v.CheckoutWait == nil || !v.CheckoutWait.Approved {
			d.dropQueued(q.id) // expired, cancelled or no longer this journal's queue
			continue
		}
		if at.Before(v.CheckoutWait.ApprovedAt) {
			// Wait for the clock rather than repeatedly taking and releasing the checkout.
			continue
		}
		if !d.inFlight.TryLock() {
			return nil // a confirmed review or window start goes first; try again shortly
		}
		err = d.startQueuedRun(q)
		d.inFlight.Unlock()
		if err != nil {
			return err
		}
	}
	return nil
}

// startQueuedRun takes the checkout with the reviewed pin, then starts the approved run as an
// ordinary passkey-approved start. A checkout still in use leaves it queued.
func (d *dispatcher) startQueuedRun(q queuedRun) error {
	h, ok := d.handlers[approval.Run].(interface {
		actionexec.Handler
		Reserve(*approval.Frozen, *supervisor.Directory) (func(), error)
	})
	if !ok {
		d.dropQueued(q.id)
		return nil
	}
	release, err := h.Reserve(&q.frozen, q.pin)
	if approval.IsCheckoutBusy(err) {
		if err := d.j.QueueApprovedRun(q.id, approval.CheckoutHolderOf(err), d.now()); err != nil && !errors.Is(err, approval.ErrTransition) && !errors.Is(err, approval.ErrStopping) {
			return err
		}
		return nil
	}
	if errors.Is(err, approval.ErrStopping) {
		d.dropQueued(q.id)
		return nil
	}
	if release != nil {
		defer release()
	}
	v, startErr := d.j.StartAsserted(q.id, d.now())
	if errors.Is(startErr, approval.ErrTransition) {
		// The clock may have stepped back since selection. Keep the reviewed pin;
		// the next pass either tries again or drops an expired or cancelled approval.
		return nil
	}
	d.dropQueued(q.id) // Reserve keeps its own copy of the pin
	switch {
	case errors.Is(startErr, approval.ErrStopping):
		return nil
	case startErr != nil:
		return startErr
	}
	if err != nil {
		code := "checkout_changed" // the reviewed pin no longer matches the approved checkout
		var refused approval.Refusal
		if errors.As(err, &refused) {
			code = refused.Code
		}
		if err := d.j.FailUnclaimed(q.id, approval.Result{ConfirmedBy: "pre_dispatch", Error: code}, d.now()); err != nil && !errors.Is(err, approval.ErrTransition) {
			return err
		}
		return nil
	}
	return d.runStarted(h, v, keychain.Secret{})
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

// loopReapprovalWait bounds the identity checks a loop's reapproval makes while holding the
// dispatch lock.
var loopReapprovalWait = 15 * time.Second

// loopStarter is the review loop engine as the dispatcher sees it.
type loopStarter interface {
	CheckReapproval(context.Context, string) (approval.Frozen, error)
	StartLoop(context.Context, string)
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
	if !v.ReadBackAllowed() {
		return approval.ErrTransition // a loop's PR creation is never settled by read-back
	}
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
