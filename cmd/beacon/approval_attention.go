package main

import (
	"context"
	"fmt"
	"time"

	"github.com/CrossTerra/beacon/internal/actsocket"
	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/localstate"
)

func projectApprovalWindow(raw any) approval.Object {
	v, _ := raw.(approval.Object)
	switch v["open"] {
	case false:
		return approval.Object{"open": false}
	case true:
		if end, ok := v["not_after"].(string); ok && !(approval.WindowGrant{NotAfter: end}).Expiry().IsZero() {
			return approval.Object{"open": true, "not_after": end}
		}
	}
	return nil
}

// The running socket rechecks personal scope on this very connection. Reads
// never open a vault or infer state from the presence of files on disk.
func readApprovalAttention(ctx context.Context, dir string, includeRows bool) approval.Object {
	ctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	wire, err := actsocket.Call(ctx, dir, approval.Object{"op": "approval-attention"}, 0)
	if err != nil {
		return nil
	}
	reply, err := approval.ParseObject(wire)
	window := projectApprovalWindow(reply["approval_window"])
	count, ok := reply["waiting_on_passkey"].(int64)
	if err != nil || window == nil || !ok || count < 0 {
		return nil
	}
	out := approval.Object{"approval_window": window, "waiting_on_passkey": count}
	if count > 0 {
		age, ok := reply["oldest_age_seconds"].(int64)
		if !ok || age < 0 {
			return nil
		}
		out["oldest_age_seconds"] = age
	}
	if !includeRows {
		return out
	}
	origin, err := localstate.Load(dir)
	rows, ok := reply["pending_proposals"].([]any)
	if err != nil || !ok {
		return nil
	}
	pending := make([]approval.Object, 0, len(rows))
	var observed int64
	for _, raw := range rows {
		row, _ := raw.(approval.Object)
		id, _ := row["proposal_id"].(string)
		state := row["status"]
		if (state != "pending" && state != "needs_reapproval") || !validRulesLink(origin, id, row["review_url"]) {
			return nil
		}
		p := approval.Object{"proposal_id": id, "status": state, "review_url": row["review_url"]}
		if row["waiting_on"] == "passkey" {
			p["waiting_on"] = "passkey"
			observed++
		}
		pending = append(pending, p)
	}
	if observed != count {
		return nil
	}
	out["pending_proposals"] = pending
	return out
}

func (a *app) printApprovalAttention(ctx context.Context, dir string) bool {
	s := readApprovalAttention(ctx, dir, true)
	if s == nil {
		return false
	}
	window := s["approval_window"].(approval.Object)
	if window["open"] == true {
		fmt.Fprintf(a.stdout, "Approve-all window: open until %s\n", window["not_after"])
	} else {
		fmt.Fprintln(a.stdout, "Approve-all window: closed")
	}
	fmt.Fprintf(a.stdout, "Proposals waiting on your passkey: %d\n", s["waiting_on_passkey"])
	for _, p := range s["pending_proposals"].([]approval.Object) {
		if p["waiting_on"] == "passkey" {
			fmt.Fprintf(a.stdout, "  %s  waiting_on: passkey  %s\n", p["proposal_id"], p["review_url"])
		} else {
			fmt.Fprintf(a.stdout, "  %s  %s  %s\n", p["proposal_id"], p["status"], p["review_url"])
		}
	}
	return true
}
