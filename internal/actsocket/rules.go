package actsocket

import (
	"context"
	"errors"

	"github.com/CrossTerra/beacon/internal/approval"
)

func (s *Server) showRules(ctx context.Context, peer approval.PeerLabel, o approval.Object) approval.Object {
	if len(o) != 1 {
		return invalid("")
	}
	if s.opts.ShowRules == nil {
		return failure("collector_unavailable")
	}
	policy, err := s.opts.ShowRules(ctx)
	if err != nil {
		return rulesError(err)
	}
	pending, err := s.journal.Pending(s.opts.Now())
	if err != nil {
		return journalError(err)
	}
	links := []approval.Object{}
	for _, p := range pending {
		if p.Type == approval.Rules && p.Peer.RunID == peer.RunID {
			links = append(links, approval.Object{"proposal_id": p.ID, "review_url": s.opts.Origin.URL() + "/p/" + p.ID})
		}
	}
	policy["pending"] = links
	if _, err := marshalFrame(policy, FrameMax); err != nil {
		return failure("policy_too_large")
	}
	return policy
}

func rulesError(err error) approval.Object {
	var refusal approval.Refusal
	if !errors.As(err, &refusal) {
		return journalError(err)
	}
	out := failure(refusal.Code)
	if refusal.Detail != "" {
		out["detail"] = refusal.Detail
	}
	if refusal.Code == "gmail_headers_only" {
		out["needs_google_consent"] = true
	}
	return out
}
