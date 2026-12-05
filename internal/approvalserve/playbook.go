package approvalserve

import (
	"context"
	"slices"
	"sync"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/review"
)

type playbookPoller struct {
	connect    func(context.Context, func(*approval.SignalPlaybook) error) error
	mu         sync.Mutex
	latest     *approval.PlaybookInbox // projections are immutable once published
	generation uint64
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
	for ctx.Err() == nil {
		p.refresh(ctx)
		timer := time.NewTimer(time.Minute)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil
		case <-timer.C:
		}
	}
	return nil
}

func (p *playbookPoller) refresh(ctx context.Context) {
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
		return
	}
	if err != nil {
		p.latest = nil // don't keep showing previously visible owner data on failure
	} else if p.generation == generation {
		p.latest = &inbox
	}
}

func (p *playbookPoller) settings() review.Playbook {
	return review.Playbook{
		Inbox: p.inbox,
		Drafts: func(ctx context.Context, scope string, ids []string) ([]approval.PlaybookDraft, error) {
			var drafts []approval.PlaybookDraft
			err := p.connect(ctx, func(client *approval.SignalPlaybook) (err error) {
				drafts, err = client.Drafts(ctx, scope, ids)
				return err
			})
			return drafts, err
		},
		Confirm: func(ctx context.Context, batch approval.FrozenPlaybookBatch, credential []byte, at time.Time) approval.PlaybookSendResult {
			result := approval.PlaybookUnconfirmed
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
