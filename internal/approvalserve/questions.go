package approvalserve

import (
	"context"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
)

const questionPollInterval = 60 * time.Second

type questionPoller struct {
	peer   *signalPeer
	read   func(context.Context) ([]approval.OpenQuestion, error)
	notify func(context.Context, string)
	// ended hears each question that leaves the inbox: answered here, or gone from Signal's inbox on a
	// successful read (answered there, or withdrawn). It may hear one twice. It must not block.
	ended  func(id string)
	now    chan struct{} // a request to read again without waiting for the interval
	mu     sync.Mutex
	latest *[]approval.OpenQuestion // immutable once published; nil when unavailable
	closed map[string]bool          // terminal answers during the in-flight read, if any
	seen   map[string]bool          // owned by the polling goroutine
}

func (p *questionPoller) snapshot() ([]approval.OpenQuestion, bool) {
	if p.peer != nil && p.peer.current().MissingFor("questions") != "" {
		return nil, false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.latest != nil {
		if p.peer != nil && p.peer.current().MissingFor("question_answer") != "" {
			rows := slices.Clone(*p.latest)
			for i := range rows {
				rows[i].Answerable = false
			}
			return rows, true
		}
		return *p.latest, true
	}
	return nil, false
}

// checkNow asks the poller to read Signal's inbox again soon, as when an assistant has just asked a question.
func (p *questionPoller) checkNow() {
	select {
	case p.now <- struct{}{}:
	default:
	}
}

func (p *questionPoller) remove(id string) {
	if p.ended != nil {
		p.ended(id)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed != nil {
		p.closed[id] = true
	}
	if p.latest != nil {
		questions := slices.DeleteFunc(slices.Clone(*p.latest), func(q approval.OpenQuestion) bool { return q.ID == id })
		p.latest = &questions
	}
}

func (p *questionPoller) run(ctx context.Context) error {
	for ctx.Err() == nil {
		var changed <-chan struct{}
		if p.peer != nil {
			changed = p.peer.updateSignal()
		}
		p.refresh(ctx)
		if p.peer != nil && p.peer.current().MissingFor("questions") != "" {
			select {
			case <-ctx.Done():
				return nil
			case <-changed:
			}
			continue
		}
		timer := time.NewTimer(questionPollInterval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil
		case <-timer.C:
		case <-changed:
			timer.Stop()
		case <-p.now:
			timer.Stop()
		}
	}
	return nil
}

func (p *questionPoller) refresh(ctx context.Context) {
	p.mu.Lock()
	p.closed = make(map[string]bool)
	p.mu.Unlock()
	questions, err := p.read(ctx)
	p.mu.Lock()
	questions = slices.DeleteFunc(slices.Clone(questions), func(q approval.OpenQuestion) bool { return p.closed[q.ID] })
	p.closed = nil
	if ctx.Err() != nil {
		p.mu.Unlock()
		return
	}
	if err != nil {
		// Do not show stale questions, or log an upstream error or response.
		p.latest = nil
		p.mu.Unlock()
		return
	}
	p.latest = &questions
	p.mu.Unlock()
	seen := make(map[string]bool, len(questions))
	newQuestion := false
	for _, q := range questions {
		seen[q.ID] = true
		newQuestion = newQuestion || !p.seen[q.ID]
	}
	if p.ended != nil {
		for id := range p.seen {
			if !seen[id] {
				p.ended(id)
			}
		}
	}
	p.seen = seen
	if p.notify != nil && newQuestion {
		message := "1 question waiting"
		if n := len(questions); n > 1 {
			message = fmt.Sprintf("%d questions waiting", n)
		}
		sendNotice(ctx, p.notify, message)
	}
}
