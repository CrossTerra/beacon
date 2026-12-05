package approvalserve

import (
	"context"
	"errors"
	"slices"
	"sync"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/review"
)

const (
	playbookPollInterval = time.Minute
	playbookMinBackoff   = 5 * time.Minute
	playbookMaxBackoff   = time.Hour
)

var errPlaybookPreview = errors.New("playbook preview unavailable")

type playbookPoller struct {
	connect    func(context.Context, func(*approval.SignalPlaybook) error) error
	mu         sync.Mutex
	latest     *approval.PlaybookInbox // projections are immutable once published
	generation uint64
	previews   map[string]*playbookPreview
}

type playbookPreview struct {
	drafts []approval.PlaybookDraft
	err    error
	until  time.Time // zero while a read is in flight
}

func (p *playbookPoller) inbox() (approval.PlaybookInbox, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.latest == nil {
		return approval.PlaybookInbox{}, false
	}
	return *p.latest, true
}

func (p *playbookPoller) run(ctx context.Context) error {
	delay := playbookPollInterval
	for ctx.Err() == nil {
		if err := p.refresh(ctx); err != nil {
			// Old Signal versions can return 404 or omit the playbook arrays.
			// Reprobe slowly, so an upgrade is detected without a Beacon restart.
			delay = min(playbookMaxBackoff, max(playbookMinBackoff, 2*delay))
		} else {
			delay = playbookPollInterval
		}
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil
		case <-timer.C:
		}
	}
	return nil
}

func (p *playbookPoller) refresh(ctx context.Context) error {
	p.mu.Lock()
	generation := p.generation
	p.mu.Unlock()
	var inbox approval.PlaybookInbox
	err := p.connect(ctx, func(client *approval.SignalPlaybook) (err error) {
		inbox, err = client.Inbox(ctx)
		return err
	})
	p.mu.Lock()
	defer p.mu.Unlock()
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err != nil {
		p.latest = nil // don't keep showing previously visible owner data on failure
		clear(p.previews)
	} else if p.generation == generation {
		if p.latest == nil || !slices.Equal(p.latest.Asks, inbox.Asks) {
			clear(p.previews)
		}
		p.latest = &inbox
	}
	return err
}

func (p *playbookPoller) drafts(ctx context.Context, scope string, ids []string) ([]approval.PlaybookDraft, error) {
	var drafts []approval.PlaybookDraft
	err := p.connect(ctx, func(client *approval.SignalPlaybook) (err error) {
		drafts, err = client.Drafts(ctx, scope, ids)
		return err
	})
	return drafts, err
}

// Cache at most one preview per scope for the current owner inbox. Multiple
// browsers share it; failed reads cool down too. Prepare always re-reads.
func (p *playbookPoller) preview(ctx context.Context, scope string, ids []string) ([]approval.PlaybookDraft, error) {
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
	if cached := p.previews[scope]; cached != nil {
		if cached.until.IsZero() {
			p.mu.Unlock()
			return nil, errPlaybookPreview
		}
		if time.Now().Before(cached.until) {
			p.mu.Unlock()
			return cached.drafts, cached.err
		}
	}
	entry := new(playbookPreview)
	if p.previews == nil {
		p.previews = make(map[string]*playbookPreview)
	}
	p.previews[scope] = entry
	p.mu.Unlock()

	drafts, err := p.drafts(ctx, scope, ids)
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.previews[scope] != entry {
		return nil, errPlaybookPreview // inbox invalidated while reading
	}
	life := playbookPollInterval
	if err != nil {
		life = 10 * time.Second
	}
	*entry = playbookPreview{drafts: drafts, err: err, until: time.Now().Add(life)}
	return drafts, err
}

func (p *playbookPoller) settings(work context.Context) review.Playbook {
	return review.Playbook{
		Inbox: p.inbox, Preview: p.preview, Drafts: p.drafts,
		Confirm: func(batch approval.FrozenPlaybookBatch, credential []byte, at time.Time) approval.PlaybookSendResult {
			ctx, cancel := context.WithTimeout(work, 12*time.Second)
			defer cancel()
			result := approval.PlaybookNotSent
			_ = p.connect(ctx, func(client *approval.SignalPlaybook) error {
				result = client.Confirm(ctx, batch, credential, at)
				return nil
			})
			if result == approval.PlaybookPublished {
				p.remove(batch)
			}
			return result
		},
	}
}

func (p *playbookPoller) remove(batch approval.FrozenPlaybookBatch) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.generation++ // don't let an in-flight read bring published drafts back
	delete(p.previews, batch.Scope())
	if p.latest == nil {
		return
	}
	next := *p.latest
	refs := batch.Refs()
	next.Asks = slices.DeleteFunc(slices.Clone(next.Asks), func(a approval.PlaybookAsk) bool {
		return a.Scope == batch.Scope() && slices.ContainsFunc(refs, func(r approval.PlaybookRef) bool { return a.ID == r.ID })
	})
	p.latest = &next
}
