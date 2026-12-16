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
		mergeSlots: make(chan struct{}, approval.ApproveAllLimit), inFlight: newDispatchSlot()}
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
func (d *dispatcher) submit(items []approval.Frozen, credentialID, challenge, key []byte, pins []io.Closer) error {
	// Command permits, alone or in a batch of permits, and the work loop's start are approved without the
	// write vault (DEC-111, DEC-112).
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
	defer func() {
		if !submitted {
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
			if i < len(pins) {
				directory, _ = pins[i].(*supervisor.Directory)
			}
			release, err := local.Reserve(&f, directory)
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
	d.startWork(work, clearAndRelease)
	return nil
}

// allowByClick approves one command permit by the person's click under the open approve-all window and
// runs it (DEC-111). The review checked the session; the journal checks the window again.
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
