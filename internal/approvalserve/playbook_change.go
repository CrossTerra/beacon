package approvalserve

import (
	"context"
	"errors"
	"slices"
	"sync"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
)

type playbookFlight[V any] struct {
	done chan struct{}
	val  V
	err  error
}

// Share service-owned I/O, never retain private details after a flight, and
// reject excess distinct requests before spawning more workers or vault opens.
type playbookFlights[K comparable, V any] struct {
	mu sync.Mutex
	m  map[K]*playbookFlight[V]
}

func (g *playbookFlights[K, V]) read(ctx, work context.Context, p *playbookPoller, key K, use func(context.Context, *approval.SignalPlaybook) (V, error)) (V, error) {
	var zero V
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	g.mu.Lock()
	f := g.m[key]
	if f == nil {
		if !p.reserveBatch(work) {
			g.mu.Unlock()
			return zero, errPlaybookPreview
		}
		if g.m == nil {
			g.m = make(map[K]*playbookFlight[V])
		}
		f = &playbookFlight[V]{done: make(chan struct{})}
		g.m[key] = f
		go func() {
			fetch, cancel := context.WithTimeout(work, approval.PlaybookDraftTimeout)
			defer cancel()
			f.val, f.err = usePlaybook(fetch, p, use)
			g.mu.Lock()
			defer g.mu.Unlock()
			delete(g.m, key)
			<-p.batches
			close(f.done)
		}()
	}
	g.mu.Unlock()
	select {
	case <-ctx.Done():
		return zero, ctx.Err()
	case <-f.done:
		if err := ctx.Err(); err != nil {
			return zero, err
		}
		return f.val, f.err
	}
}

func (p *playbookPoller) reserveBatch(ctx context.Context) bool {
	if ctx.Err() != nil {
		return false
	}
	select {
	case p.batches <- struct{}{}:
		return true
	default:
		return false
	}
}

func usePlaybook[V any](ctx context.Context, p *playbookPoller, use func(context.Context, *approval.SignalPlaybook) (V, error)) (V, error) {
	var value V
	err := p.connect(ctx, func(c *approval.SignalPlaybook) (err error) {
		value, err = use(ctx, c)
		return err
	})
	if ctx.Err() != nil {
		return value, ctx.Err()
	}
	return value, err
}

func freshPlaybook[V any](ctx context.Context, p *playbookPoller, use func(context.Context, *approval.SignalPlaybook) (V, error)) (V, error) {
	if !p.reserveBatch(ctx) {
		var zero V
		return zero, errPlaybookPreview
	}
	defer func() { <-p.batches }()
	return usePlaybook(ctx, p, use)
}

func (p *playbookPoller) knownFYI(id string) approval.ReleaseFYI {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.latest != nil {
		for _, f := range p.latest.FYIs {
			if f.ID == id {
				return f
			}
		}
	}
	return approval.ReleaseFYI{}
}

func (p *playbookPoller) recentReleaseFYIs() []approval.ReleaseFYI {
	p.mu.Lock()
	defer p.mu.Unlock()
	return slices.Clone(p.recentFYIs)
}

func (p *playbookPoller) finishOpenFYI(id string, known approval.ReleaseFYI, detail approval.ReleaseFYIDetail, err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	match := func(f approval.ReleaseFYI) bool { return f.ID == id }
	if errors.Is(err, approval.ErrPlaybookNotFound) {
		p.recentFYIs = slices.DeleteFunc(p.recentFYIs, match)
		return
	}
	if err == nil {
		known = detail.ReleaseFYI
	}
	// Even a lost reply may have changed the receipt. Keep a link to a known
	// FYI before hiding anything, whether or not a browser is still waiting.
	if known.Valid() {
		const maxRecent = 50
		p.recentFYIs = slices.DeleteFunc(p.recentFYIs, match)
		if len(p.recentFYIs) == maxRecent {
			p.recentFYIs = slices.Delete(p.recentFYIs, maxRecent-1, maxRecent)
		}
		p.recentFYIs = slices.Insert(p.recentFYIs, 0, known)
	}
	if err != nil {
		return
	}
	p.generation++ // don't let an older in-flight poll restore this unread row
	if p.latest == nil {
		return
	}
	next := *p.latest
	next.FYIs = slices.DeleteFunc(slices.Clone(next.FYIs), match)
	p.latest = &next
}

func (p *playbookPoller) confirmChange(work context.Context, f approval.FrozenPlaybookChange, credential []byte, at time.Time) approval.PlaybookChangeResult {
	ctx, cancel := context.WithTimeout(work, 12*time.Second)
	defer cancel()
	result, err := freshPlaybook(ctx, p, func(ctx context.Context, c *approval.SignalPlaybook) (approval.PlaybookChangeResult, error) {
		return c.ConfirmChange(ctx, f, credential, at), nil
	})
	if err != nil && result.Result == approval.PlaybookNotSent {
		return approval.PlaybookChangeResult{Result: approval.PlaybookNotSent}
	}
	return result
}
