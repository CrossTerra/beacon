package actsocket

import (
	"context"
	"errors"
	"slices"

	"github.com/CrossTerra/beacon/internal/approval"
)

func (s *Server) prepareRules(ctx context.Context, peer approval.PeerLabel, o approval.Object) (request approval.Object, summary, widens []string, bad approval.Object) {
	if peer.RunID != "" {
		return nil, nil, nil, failure("forbidden")
	}
	if s.opts.PrepareRules == nil || !slices.Contains(s.opts.Enabled, approval.Rules) {
		return nil, nil, nil, failure("type_disabled")
	}
	base, baseOK := o["base"].(string)
	reason, reasonOK := o["reason"].(string)
	if !baseOK || len(base) != 64 || !reasonOK || approval.CheckKeys(o, "", "op", "base", "reason", "agent", "rules_yaml", "private_add", "private_remove") != nil {
		return nil, nil, nil, invalid("")
	}
	if _, present := o["rules_yaml"]; present {
		if _, ok := o["rules_yaml"].(string); !ok {
			return nil, nil, nil, invalid("/rules_yaml")
		}
	}
	for _, key := range []string{"private_add", "private_remove"} {
		if value, present := o[key]; present {
			if _, ok := value.(approval.Object); !ok {
				return nil, nil, nil, invalid("/" + key)
			}
		}
	}
	s.propose.Lock()
	bad = s.admit(peer, s.opts.Now())
	s.propose.Unlock()
	if bad != nil {
		return nil, nil, nil, bad
	}
	params, summary, widens, err := s.opts.PrepareRules(ctx, o)
	if err != nil {
		return nil, nil, nil, rulesError(err)
	}
	agent, present := o["agent"]
	if !present {
		agent = approval.Object{"name": "beacon-mcp"}
	}
	return approval.Object{"op": "propose", "type": string(approval.Rules), "reason": reason,
		"agent": agent, "params": params}, summary, widens, nil
}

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
