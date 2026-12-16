package main

import (
	"context"
	"errors"
	"strings"

	"github.com/CrossTerra/beacon/internal/actsocket"
	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/localstate"
)

const mcpGmailPropose = "beacon_gmail_propose_send"

var mcpGmailTool = mcpTool(mcpGmailPropose, "Propose one plain-text Gmail send for individual passkey review. At most 20 total unique ASCII recipients. New mail requires subject; replies require thread_id and forbid subject. For a reply, in_reply_to selects a Gmail message in that thread; omit it to reply to the latest message. Never re-propose an unknown outcome.",
	approval.Object{"params": approval.GmailSend.ParamsSchema(), "reason": approval.Object{"type": "string", "maxLength": 4000}}, false, true, "params", "reason")

func gmailToolError(code string) approval.Object {
	var message string
	switch code {
	case "not_configured":
		message = "Connect the separate Google action grants in Beacon Settings first."
	case "invalid":
		message = "Check the Gmail parameters and reason. For a reply, omit subject."
	case "sender_not_enrolled":
		message = "Beacon could not verify the enrolled Gmail sender."
	case "recipient_limit":
		message = "Use at most 20 recipients across To, Cc and Bcc."
	case "too_long":
		message = "Use at most 250 subject and 20,000 plain-text body characters."
	case "html_not_supported":
		message = "Only plain text is supported, without HTML or attachments."
	case "thread_not_found":
		message = "Beacon could not verify the Gmail thread or reply target."
	case "thread_changed":
		message = "The pinned thread changed. Review the thread before drafting another reply."
	case approval.GmailRestartBeforeDispatch:
		message = "Beacon restarted before attempting the Gmail send. Nothing was sent by Beacon."
	case "rate_limited":
		message = "The hourly Gmail send limit was reached."
	case "submission_unconfirmed":
		message = "Submission was not confirmed. Check Beacon's review page before attempting another proposal."
	case "forbidden":
		message = "Of supervised runs, only the work loop can use these Gmail tools."
	case "not_found":
		message = "No matching local Gmail proposal was found."
	case "stopped", "send_refused", "busy", "credential_unavailable", "unavailable":
		message = "Beacon could not complete the Gmail request."
	default:
		code, message = "unavailable", "Beacon could not verify the local Gmail reply."
	}
	return rulesToolError(code, message)
}

func callGmailTool(ctx context.Context, state, agent string, args approval.Object) approval.Object {
	params, ok := args["params"].(approval.Object)
	reason, _ := args["reason"].(string)
	if !ok || len(args) != 2 || strings.TrimSpace(reason) == "" {
		return gmailToolError("invalid")
	}
	if err := approval.GmailSend.CheckParams(params); err != nil {
		var r approval.Refusal
		if errors.As(err, &r) {
			return gmailToolError(r.Code)
		}
		return gmailToolError("invalid")
	}
	request := approval.Object{"op": "propose", "type": string(approval.GmailSend), "params": params, "reason": reason,
		"agent": approval.Object{"name": agent}, "approval_required": true}
	dir, err := localstate.Dir(state, false)
	if err != nil {
		return gmailToolError("not_configured")
	}
	b, err := actsocket.Call(ctx, dir, request, 0)
	if err != nil {
		if errors.Is(err, actsocket.ErrFrameTooLarge) {
			return mcpActionTooLarge()
		}
		return gmailToolError("submission_unconfirmed")
	}
	answer, err := approval.ParseObject(b)
	if err != nil {
		return gmailToolError("submission_unconfirmed")
	}
	if code, ok := answer["error"].(string); ok {
		return gmailToolError(code)
	}
	id, _ := answer["id"].(string)
	origin, err := localstate.Load(dir)
	if answer["status"] != "pending" || err != nil || !validRulesLink(origin, id, answer["review_url"]) {
		return gmailToolError("submission_unconfirmed")
	}
	return approval.Object{"proposal_id": id, "review_url": answer["review_url"], "summary": "Gmail draft queued for individual passkey review. Nothing has been sent."}
}
