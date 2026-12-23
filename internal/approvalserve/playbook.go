package approvalserve

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"sync"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/review"
	"github.com/CrossTerra/beacon/internal/signalpeer"
)

const (
	playbookPollInterval = time.Minute
	playbookMinBackoff   = 5 * time.Minute
	playbookMaxBackoff   = time.Hour
	playbookErrorTTL     = 10 * time.Second
)

var errPlaybookPreview = errors.New("playbook preview unavailable")

type playbookPoller struct {
	peer         *signalPeer
	connect      func(context.Context, func(*approval.SignalPlaybook) error) error
	batches      chan struct{} // bound concurrent credential opens, even on cancellation
	draftSlots   chan struct{} // shared by previews and fresh selection reads
	mu           sync.Mutex
	latest       *approval.PlaybookInbox // projections are immutable once published
	recentFYIs   []approval.ReleaseFYI   // most recently opened or attempted first; summaries only
	generation   uint64
	previews     map[string]*playbookPreview
	diagnostics  io.Writer
	inboxFailure inboxFailure
	nextPoll     time.Duration
}

type inboxFailure struct {
	stage, field string
	status       int
}

type playbookPreview struct {
	done        chan struct{}
	cancel      context.CancelFunc
	drafts      []approval.PlaybookDraft
	err         error
	until       time.Time // zero while a read is in flight
	invalidated bool
}

// Caller holds p.mu. Cancel obsolete work, but let its worker publish the
// invalidation to waiters when it finishes.
func (p *playbookPoller) invalidatePreview(scope string) {
	if entry := p.previews[scope]; entry != nil {
		entry.invalidated = true
		entry.cancel()
		delete(p.previews, scope)
	}
}

func (p *playbookPoller) inbox() (approval.PlaybookInbox, bool) {
	if p.missing() != "" {
		return approval.PlaybookInbox{}, false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.latest == nil {
		return approval.PlaybookInbox{}, false
	}
	return *p.latest, true
}

func (p *playbookPoller) missing() string {
	if p.peer == nil {
		return ""
	}
	return p.peer.current().MissingFor("playbook_inbox")
}

func (p *playbookPoller) policyContext(ctx context.Context) context.Context {
	if p.peer != nil {
		return p.peer.policy().Context(ctx)
	}
	return ctx
}

// releasedRoutine reads one routine of the current release through the pinned-routine read,
// with the approval-app key, for a review loop's freeze. Nothing is cached.
func (p *playbookPoller) releasedRoutine(ctx context.Context, name string) (string, error) {
	var text string
	err := p.connect(ctx, func(client *approval.SignalPlaybook) (err error) {
		text, err = client.ReleasedRoutine(p.policyContext(ctx), name)
		return err
	})
	return text, err
}

// releaseFYIs is a read of the same memory-only owner inbox as draft review.
// Browser and socket requests do not reopen the vault or schedule a queue poll.
func (p *playbookPoller) releaseFYIs(ctx context.Context) ([]approval.ReleaseFYI, error) {
	inbox, ok := p.inbox()
	if !ok || ctx.Err() != nil {
		if name := p.missing(); name != "" {
			return nil, signalpeer.MissingCapability(name)
		}
		return nil, approval.ErrReleaseFYIs
	}
	// An available empty list is distinct from an unavailable inbox on the wire.
	return append([]approval.ReleaseFYI{}, inbox.FYIs...), nil
}

func (p *playbookPoller) run(ctx context.Context) error {
	for ctx.Err() == nil {
		var changed <-chan struct{}
		if p.peer != nil {
			changed = p.peer.updateSignal()
		}
		if p.missing() != "" {
			_ = p.refresh(ctx) // discard any earlier projection without a request
			select {
			case <-ctx.Done():
				return nil
			case <-changed:
			}
			continue
		}
		_ = p.refresh(ctx)
		p.mu.Lock()
		delay := max(playbookPollInterval, p.nextPoll)
		p.mu.Unlock()
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil
		case <-timer.C:
		case <-changed:
			timer.Stop()
		}
	}
	return nil
}

func (p *playbookPoller) refresh(ctx context.Context) error {
	start := time.Now()
	p.mu.Lock()
	generation := p.generation
	p.mu.Unlock()
	var inbox approval.PlaybookInbox
	var err error
	if name := p.missing(); name != "" {
		err = signalpeer.MissingCapability(name)
	} else {
		err = p.connect(ctx, func(client *approval.SignalPlaybook) (err error) {
			inbox, err = client.Inbox(p.policyContext(ctx))
			return err
		})
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if ctx.Err() != nil {
		return ctx.Err()
	}
	p.noteInboxOutcome(err, time.Since(start))
	if err != nil {
		p.latest = nil // don't keep showing previously visible owner data on failure
		if p.missing() != "" {
			p.recentFYIs = nil
		}
	} else if p.generation != generation {
		return nil
	}
	if err != nil || p.latest == nil || !slices.Equal(p.latest.Asks, inbox.Asks) {
		for scope := range p.previews {
			p.invalidatePreview(scope)
		}
	}
	if err == nil {
		p.latest = &inbox
	}
	return err
}

// Caller holds p.mu. Backoff changes alone are not new outcomes.
func (p *playbookPoller) noteInboxOutcome(err error, elapsed time.Duration) {
	var failure inboxFailure
	next := playbookPollInterval
	outcome := "recovered"
	if err != nil {
		outcome = "failed"
		failure.stage, failure.status, failure.field = approval.PlaybookInboxDiagnostic(err)
		// An unavailable capability waits for discovery, not a retry timer.
		if failure.field == "capability" {
			next = 0
		} else {
			next = min(playbookMaxBackoff, max(playbookMinBackoff, 2*p.nextPoll))
		}
	}
	p.nextPoll = next
	if p.inboxFailure == failure {
		return
	}
	p.inboxFailure = failure
	if p.diagnostics != nil {
		stage, status, field := approval.PlaybookInboxDiagnostic(err)
		fmt.Fprintf(p.diagnostics, "playbook_inbox outcome=%s stage=%s status=%d ms=%d field=%s next_s=%d\n",
			outcome, stage, status, elapsed.Milliseconds(), field, next/time.Second)
	}
}

func (p *playbookPoller) readDrafts(ctx context.Context, scope string, ids []string) ([]approval.PlaybookDraft, error, bool) {
	select {
	case p.batches <- struct{}{}:
		defer func() { <-p.batches }()
	case <-ctx.Done():
		return nil, ctx.Err(), false
	}
	var drafts []approval.PlaybookDraft
	var read bool
	err := p.connect(ctx, func(client *approval.SignalPlaybook) (err error) {
		read = true
		drafts, err = client.Drafts(p.policyContext(ctx), scope, ids, p.draftSlots)
		return err
	})
	return drafts, err, read
}

// Share one service-owned read per scope for the current owner inbox. Browser
// contexts bound only the wait, and prepare always re-reads the selection.
func (p *playbookPoller) preview(ctx, work context.Context, scope string, ids []string) ([]approval.PlaybookDraft, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	p.mu.Lock()
	var latestIDs []string
	if p.latest != nil {
		for _, ask := range p.latest.Asks {
			if ask.Scope == scope {
				latestIDs = append(latestIDs, ask.ID)
			}
		}
	}
	if len(latestIDs) == 0 || !slices.Equal(latestIDs, ids) {
		p.mu.Unlock()
		return nil, errPlaybookPreview
	}
	entry := p.previews[scope]
	if entry == nil || !entry.until.IsZero() && !time.Now().Before(entry.until) {
		fetch, cancel := context.WithTimeout(work, approval.PlaybookDraftTimeout)
		entry = &playbookPreview{done: make(chan struct{}), cancel: cancel}
		p.previews[scope] = entry
		go p.loadPreview(fetch, scope, latestIDs, entry)
	}
	p.mu.Unlock()
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-entry.done:
		p.mu.Lock()
		defer p.mu.Unlock()
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if entry.invalidated {
			return nil, errPlaybookPreview
		}
		return entry.drafts, entry.err
	}
}

func (p *playbookPoller) loadPreview(ctx context.Context, scope string, ids []string, entry *playbookPreview) {
	defer entry.cancel()
	drafts, err, read := p.readDrafts(ctx, scope, ids)
	p.mu.Lock()
	defer p.mu.Unlock()
	defer close(entry.done)
	if entry.invalidated {
		return
	}
	if err == nil {
		err = ctx.Err()
	}
	entry.drafts, entry.err = drafts, err
	if !read || ctx.Err() != nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		delete(p.previews, scope)
		return
	}
	life := playbookPollInterval
	if err != nil {
		life = playbookErrorTTL
	}
	entry.until = time.Now().Add(life)
}

func (p *playbookPoller) settings(work context.Context, now func() time.Time) review.Playbook {
	p.batches = make(chan struct{}, 2)
	p.draftSlots = make(chan struct{}, 2)
	p.previews = make(map[string]*playbookPreview)
	if now == nil {
		now = time.Now
	}
	type restoreKey struct {
		scope, base, target string
		pin                 int64
	}
	var restores playbookFlights[restoreKey, approval.PlaybookRestoreReview]
	type ownerKey struct{ scope, op, person string }
	var owners playbookFlights[ownerKey, approval.PlaybookOwnerReview]
	var fyis playbookFlights[string, approval.ReleaseFYIDetail]
	return review.Playbook{
		Inbox: p.inbox,
		Capability: func(feature string) string {
			if feature == approval.PlaybookDispositions {
				if p.peer == nil {
					return approval.MissingPlaybookDispositions(signalpeer.SignalCapabilities{})
				}
				return approval.MissingPlaybookDispositions(p.peer.current())
			}
			if p.peer == nil {
				return ""
			}
			return p.peer.current().MissingFor(feature)
		},
		Preview: func(ctx context.Context, scope string, ids []string) ([]approval.PlaybookDraft, error) {
			return p.preview(ctx, work, scope, ids)
		},
		Drafts: func(ctx context.Context, scope string, ids []string) ([]approval.PlaybookDraft, error) {
			drafts, err, _ := p.readDrafts(ctx, scope, ids)
			return drafts, err
		},
		OpenFYI: func(ctx context.Context, id string) (approval.ReleaseFYIDetail, error) {
			known := p.knownFYI(id)
			return fyis.read(ctx, work, p, id, func(ctx context.Context, c *approval.SignalPlaybook) (approval.ReleaseFYIDetail, error) {
				ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
				defer cancel()
				fyi, err := c.OpenFYI(ctx, id)
				p.finishOpenFYI(id, known, fyi, err)
				return fyi, err
			})
		},
		RecentFYIs: p.recentReleaseFYIs,
		Restore: func(ctx context.Context, scope string, pin int64, base, target string, fresh bool) (approval.PlaybookRestoreReview, error) {
			use := func(ctx context.Context, c *approval.SignalPlaybook) (approval.PlaybookRestoreReview, error) {
				review, err := c.RestoreReview(ctx, scope, pin, base, target, now(), fresh)
				if err == nil && fresh {
					err = c.RecheckRestoreBase(ctx, review)
				}
				return review, err
			}
			if fresh {
				return freshPlaybook(ctx, p, use)
			}
			return restores.read(ctx, work, p, restoreKey{scope, base, target, pin}, use)
		},
		Owners: func(ctx context.Context, scope, op, person, base string, fresh bool) (approval.PlaybookOwnerReview, error) {
			use := func(ctx context.Context, c *approval.SignalPlaybook) (approval.PlaybookOwnerReview, error) {
				return c.OwnerReview(ctx, scope, op, person, base, now(), fresh)
			}
			if fresh {
				return freshPlaybook(ctx, p, use)
			}
			return owners.read(ctx, work, p, ownerKey{scope, op, person}, use)
		},
		ConfirmChange: func(f approval.FrozenPlaybookChange, credential []byte, at time.Time) approval.PlaybookChangeResult {
			return p.confirmChange(work, f, credential, at)
		},
		Decide: func(f approval.FrozenPlaybookDecision, nonce string, credential []byte, at time.Time) approval.PlaybookDecisionResult {
			return p.confirmDecision(work, f, nonce, credential, at)
		},
		Confirm: func(batch approval.FrozenPlaybookBatch, credential []byte, at time.Time) approval.PlaybookSendResult {
			return p.confirmBatch(work, batch, credential, at)
		},
	}
}

// The review site admits only one confirmation before verifying an assertion.
// Its bounded recheck is independent of preview and preparation capacity.
func (p *playbookPoller) confirmBatch(work context.Context, batch approval.FrozenPlaybookBatch, credential []byte, at time.Time) approval.PlaybookSendResult {
	if p.peer != nil && p.peer.current().MissingFor("playbook_batch") != "" {
		return approval.PlaybookNotSent
	}
	refs := batch.Refs()
	ids := make([]string, len(refs))
	for i, ref := range refs {
		ids[i] = ref.ID
	}
	readCtx, cancelRead := context.WithTimeout(work, approval.PlaybookDraftTimeout)
	drafts, err := usePlaybook(readCtx, p, func(ctx context.Context, c *approval.SignalPlaybook) ([]approval.PlaybookDraft, error) {
		return c.Drafts(ctx, batch.Scope(), ids, make(chan struct{}, 2))
	})
	cancelRead()
	if err != nil || len(drafts) != len(refs) {
		return approval.PlaybookNotSent
	}
	// Recheck the frozen references without substituting anything from the new
	// read. Signal can still lie about a snapshot or a receipt.
	for i, draft := range drafts {
		if draft.Ref() != refs[i] {
			return approval.PlaybookDraftChanged
		}
	}
	// Look up the bound key again before writing. The recheck doesn't spend
	// the send's budget, and shutdown cancels either step.
	sendCtx, cancelSend := context.WithTimeout(work, approval.PlaybookClaimTimeout)
	defer cancelSend()
	result, _ := usePlaybook(sendCtx, p, func(ctx context.Context, c *approval.SignalPlaybook) (approval.PlaybookSendResult, error) {
		return c.Confirm(ctx, batch, credential, at), nil
	})
	if result == approval.PlaybookPublished {
		p.remove(batch.Scope(), refs)
	}
	return result
}

func (p *playbookPoller) remove(scope string, refs []approval.PlaybookRef) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.generation++ // don't let an in-flight read bring closed drafts back
	p.invalidatePreview(scope)
	if p.latest == nil {
		return
	}
	next := *p.latest
	closed := func(s, id string) bool {
		return s == scope && slices.ContainsFunc(refs, func(r approval.PlaybookRef) bool { return r.ID == id })
	}
	next.Asks = slices.DeleteFunc(slices.Clone(next.Asks), func(a approval.PlaybookAsk) bool {
		return closed(a.Scope, a.ID)
	})
	next.OwnDrafts = slices.DeleteFunc(slices.Clone(next.OwnDrafts), func(d approval.PlaybookOwnDraft) bool {
		return closed(d.Scope, d.ID)
	})
	p.latest = &next
}
