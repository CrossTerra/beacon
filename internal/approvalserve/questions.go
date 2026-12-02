package approvalserve

import (
	"context"
	"fmt"
	"sync/atomic"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
)

const questionPollInterval = 60 * time.Second

type questionPoller struct {
	read   func(context.Context) ([]approval.OpenQuestion, error)
	notify func(context.Context, string)
	latest atomic.Pointer[[]approval.OpenQuestion] // immutable once published; nil when unavailable
	seen   map[string]bool                         // owned by the polling goroutine
}

func (p *questionPoller) snapshot() ([]approval.OpenQuestion, bool) {
	if latest := p.latest.Load(); latest != nil {
		return *latest, true
	}
	return nil, false
}

func (p *questionPoller) run(ctx context.Context) error {
	for ctx.Err() == nil {
		p.refresh(ctx)
		timer := time.NewTimer(questionPollInterval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil
		case <-timer.C:
		}
	}
	return nil
}

func (p *questionPoller) refresh(ctx context.Context) {
	questions, err := p.read(ctx)
	if ctx.Err() != nil {
		return
	}
	if err != nil {
		// Do not show stale questions, or log an upstream error or response.
		p.latest.Store(nil)
		return
	}
	p.latest.Store(&questions)
	seen := make(map[string]bool, len(questions))
	newQuestion := false
	for _, q := range questions {
		seen[q.ID] = true
		newQuestion = newQuestion || !p.seen[q.ID]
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
