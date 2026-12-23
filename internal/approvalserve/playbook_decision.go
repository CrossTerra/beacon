package approvalserve

import (
	"context"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
)

func (p *playbookPoller) confirmDecision(work context.Context, f approval.FrozenPlaybookDecision, nonce string, credential []byte, at time.Time) approval.PlaybookDecisionResult {
	if p.peer == nil || approval.MissingPlaybookDispositions(p.peer.current()) != "" {
		return approval.PlaybookDecisionResult{Result: approval.PlaybookNotSent}
	}
	refs := f.Refs()
	ids := make([]string, len(refs))
	for i, ref := range refs {
		ids[i] = ref.ID
	}
	readCtx, cancelRead := context.WithTimeout(work, approval.PlaybookDraftTimeout)
	drafts, err := usePlaybook(readCtx, p, func(ctx context.Context, c *approval.SignalPlaybook) ([]approval.PlaybookDraft, error) {
		return c.Drafts(ctx, f.Scope(), ids, make(chan struct{}, 2))
	})
	cancelRead()
	if err != nil || !f.Matches(drafts) {
		return approval.PlaybookDecisionResult{Result: approval.PlaybookDraftChanged}
	}
	sendCtx, cancelSend := context.WithTimeout(work, approval.PlaybookClaimTimeout)
	defer cancelSend()
	result, _ := usePlaybook(sendCtx, p, func(ctx context.Context, c *approval.SignalPlaybook) (approval.PlaybookDecisionResult, error) {
		return c.Decide(ctx, f, nonce, credential, at), nil
	})
	if result.Result == approval.PlaybookDecided {
		p.remove(f.Scope(), refs)
	}
	return result
}
