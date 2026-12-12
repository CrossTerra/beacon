package approvalserve

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/CrossTerra/beacon/internal/actionexec"
	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/keychain"
	"github.com/CrossTerra/beacon/internal/prgates"
)

type deferredMerge struct {
	approval.Frozen
	handler actionexec.DeferredMerge
	token   windowToken
	close   func()
	until   time.Time // monotonic bound captured before journal commit
}

// Called under inFlight before committing the grant. The caller either hands
// ownership to a worker or clears the locked page and releases the slot.
func (d *dispatcher) prepareDeferredMerge(f approval.Frozen, h actionexec.Handler, token keychain.Secret) (*deferredMerge, error) {
	handler, ok := h.(actionexec.DeferredMerge)
	if !ok || token.Empty() {
		return nil, approval.Refusal{Code: "credential_unavailable"}
	}
	select {
	case d.mergeSlots <- struct{}{}:
	default:
		return nil, approval.Refusal{Code: "busy"}
	}
	locked, err := d.lockToken(token)
	if err != nil {
		<-d.mergeSlots
		return nil, approval.Refusal{Code: "credential_unavailable"}
	}
	locked.clear = sync.OnceFunc(locked.clear)
	p := approval.Proposal{Request: approval.Request{Type: approval.Merge, Params: f.Params}}
	until := time.Now().Add(p.MergeDeadline().Sub(d.now()))
	return &deferredMerge{f, handler, locked, func() { locked.clear(); <-d.mergeSlots }, until}, nil
}

func (d *dispatcher) launchDeferredMerge(job *deferredMerge) {
	d.mergeWorkers.Add(1)
	go func() {
		defer d.mergeWorkers.Done()
		defer job.close()
		if err := d.pollDeferredMerge(job); err != nil && !errors.Is(err, approval.ErrTransition) && !errors.Is(err, approval.ErrStopping) {
			select {
			case d.failed <- err:
			default:
			}
		}
	}()
}

func (d *dispatcher) pollDeferredMerge(job *deferredMerge) error {
	v, _, err := d.j.Get(job.ID, d.now())
	if err != nil || v.Status != "waiting" {
		return err
	}
	// A backward wall clock adjustment cannot extend custody. The journal also
	// checks wall time at every update and at the durable write barrier.
	ctx, cancel := context.WithDeadline(d.ctx, job.until)
	defer cancel()
	delay := 2 * time.Minute
	var threadSeen time.Time
	stop := func() error {
		if d.ctx.Err() != nil {
			return nil // shutdown/replay lapses an unclaimed approval
		}
		return d.j.ObserveMerge(job.ID, job.Version, approval.MergeGates{}, "deadline_passed", d.now())
	}
	for {
		if ctx.Err() != nil {
			return stop()
		}
		r, err := d.pollDeferredOnce(ctx, job, v)
		if ctx.Err() != nil {
			return stop()
		}
		gates := r.Reasons()
		complete := err == nil && !r.Unavailable() && gates.Valid()
		if reason := actionexec.DeferredMergeStopReason(job.MergeEvidence, r, err); reason != "" {
			return d.j.ObserveMerge(job.ID, job.Version, actionexec.DeferredStopGates(job.MergeEvidence, r, complete), reason, d.now())
		}
		if complete {
			if r.Gates.BugbotThreads.Reason == "bugbot_thread_unresolved" {
				if threadSeen.IsZero() {
					threadSeen = time.Now()
				}
			} else {
				threadSeen = time.Time{}
			}
			r = r.ForMergeWait(!threadSeen.IsZero() && time.Since(threadSeen) < actionexec.BugbotThreadGrace)
			switch r.Verdict {
			case "ready":
				if r.HeadSHA != v.Params["head"] {
					return d.j.ObserveMerge(job.ID, job.Version, approval.MergeGates{}, "head_moved", d.now())
				}
				if !gates.ReadyFor(job.MergeEvidence) {
					return d.j.ObserveMerge(job.ID, job.Version, gates, "gates_blocked", d.now())
				}
				err := d.tryDeferredMerge(ctx, job, v)
				if errors.Is(err, actionexec.ErrDeferredMergeRead) {
					break // no write was claimed; keep the locked credential for the next poll
				}
				if errors.Is(err, approval.ErrTransition) && ctx.Err() != nil {
					return stop()
				}
				return err
			case "waiting":
				if err := d.j.ObserveMerge(job.ID, job.Version, gates, "", d.now()); err != nil {
					return err
				}
			default:
				return d.j.ObserveMerge(job.ID, job.Version, gates, "gates_blocked", d.now())
			}
		}
		if proceed, err := d.nextMergePoll(ctx, job, delay); !proceed || err != nil {
			if ctx.Err() != nil && err == nil {
				return stop()
			}
			return err
		}
		delay = min(delay*2, 5*time.Minute)
	}
}

// Only write-token evidence reads with the wait's own token while polling. The
// poll is cancelled as soon as its grant ends, and the token is copied only
// after custody is confirmed again, immediately before the privileged read.
// Custody, deadline and budget are unchanged.
func (d *dispatcher) pollDeferredOnce(ctx context.Context, job *deferredMerge, v approval.View) (prgates.Result, error) {
	ctx, current, cancel := d.whileGranted(ctx, job)
	defer cancel()
	// The transition that ends the wait cancels this poll before it returns.
	defer d.j.HoldWaitCustody(job.ID, job.Version, cancel)()
	var write func() keychain.Secret
	if job.MergeEvidence == approval.MergeEvidenceWriteTokenCheckRuns {
		write = func() keychain.Secret {
			if !current() || ctx.Err() != nil {
				cancel()
				return keychain.Secret{}
			}
			return job.token.copy()
		}
	}
	return job.handler.PollMerge(ctx, v, write)
}

// whileGranted returns a context cancelled as soon as the wait leaves this
// grant (cancelled, expired or otherwise ended), and a check of the same.
func (d *dispatcher) whileGranted(ctx context.Context, job *deferredMerge) (context.Context, func() bool, context.CancelFunc) {
	ctx, cancel := context.WithCancel(ctx)
	current := func() (<-chan struct{}, bool) {
		w, changed, err := d.j.Get(job.ID, d.now())
		return changed, err == nil && w.Status == "waiting" && w.Frozen != nil && w.Frozen.Version == job.Version && d.now().Before(w.ExpiresAt)
	}
	go func() {
		for {
			changed, ok := current()
			if !ok {
				cancel()
				return
			}
			select {
			case <-ctx.Done():
				return
			case <-changed:
				if d.grantWatched != nil {
					d.grantWatched()
				}
			}
		}
	}()
	return ctx, func() bool { _, ok := current(); return ok }, cancel
}

// Final reads stop as soon as the grant ends. The send after a durable claim
// keeps the worker's own context: the watcher would otherwise see the claim.
func (d *dispatcher) tryDeferredMerge(ctx context.Context, job *deferredMerge, v approval.View) error {
	reads, current, cancel := d.whileGranted(ctx, job)
	defer cancel()
	// The transition that ends the wait cancels these reads before it returns.
	defer d.j.HoldWaitCustody(job.ID, job.Version, cancel)()
	if !current() {
		return approval.ErrTransition
	}
	write := job.token.copy()
	defer write.Clear()
	return job.handler.MergeReady(ctx, reads, d.j, v, write, job.token.clear)
}

func (d *dispatcher) nextMergePoll(ctx context.Context, job *deferredMerge, delay time.Duration) (bool, error) {
	t := time.NewTimer(delay)
	defer t.Stop()
	for {
		v, changed, err := d.j.Get(job.ID, d.now())
		if err != nil || v.Status != "waiting" || v.Frozen == nil || v.Frozen.Version != job.Version {
			return false, err
		}
		select {
		case <-ctx.Done():
			return false, nil
		case <-changed: // e.g. the person cancelled this waiting approval
		case <-t.C:
			return true, nil
		}
	}
}
