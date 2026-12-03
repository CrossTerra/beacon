package main

import (
	"context"
	"errors"
	"strings"

	"github.com/CrossTerra/beacon/internal/actsocket"
	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/localstate"
)

const (
	mcpGmailPropose      = "beacon_gmail_propose_send"
	mcpActionStatus      = "beacon_action_status"
	mcpLocalInstructions = mcpRulesInstruction + "\n\nGmail tools only propose or check a Gmail send. Give the person the review_url; each send needs individual passkey approval. Never claim mail was sent before beacon_action_status says executed. Never re-propose after outcome_unknown or submission_unconfirmed; ask the person to check the original request. Supervised runs cannot use these tools."
)

var mcpLocalTools = append(append(append([]any(nil), mcpRulesTools...),
	approval.Object{"name": mcpGmailPropose, "description": "Propose one plain-text Gmail send for individual passkey review. At most 20 total unique ASCII recipients. New mail requires subject; replies require thread_id and forbid subject. For a reply, in_reply_to selects a Gmail message in that thread; omit it to reply to the latest message. Never re-propose an unknown outcome.",
		"inputSchema": approval.Object{"type": "object", "required": []any{"params", "reason"}, "additionalProperties": false,
			"properties": approval.Object{"params": approval.GmailSend.ParamsSchema(), "reason": approval.Object{"type": "string", "maxLength": int64(4000)}}},
		"annotations": approval.Object{"readOnlyHint": false, "destructiveHint": false, "openWorldHint": true}},
	rulesTool(mcpActionStatus, "Check a Gmail proposal by ID. Only executed means sent. Never re-propose after outcome_unknown.",
		approval.Object{"proposal_id": approval.Object{"type": "string"}}, "proposal_id")), mcpSessionTools...)

func mcpGmailName(message map[string]any) string {
	if message["method"] == "tools/call" {
		p, _ := message["params"].(map[string]any)
		name, _ := p["name"].(string)
		if name = normalizeRulesTool(name); name == mcpGmailPropose || name == mcpActionStatus {
			return name
		}
	}
	return ""
}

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
		message = "Supervised runs cannot use these Gmail tools."
	case "not_found":
		message = "No matching local Gmail proposal was found."
	case "stopped", "send_refused", "busy", "credential_unavailable", "unavailable":
		message = "Beacon could not complete the Gmail request."
	default:
		code, message = "unavailable", "Beacon could not verify the local Gmail reply."
	}
	return rulesToolError(code, message)
}

func callGmailTool(ctx context.Context, state, name string, args approval.Object) approval.Object {
	var request approval.Object
	var id string
	if name == mcpGmailPropose {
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
		request = approval.Object{"op": "propose", "type": string(approval.GmailSend), "params": params, "reason": reason,
			"agent": approval.Object{"name": "beacon-mcp"}, "approval_required": true}
	} else {
		id, _ = args["proposal_id"].(string)
		if len(args) != 1 || !approval.ValidID(id, "apr") {
			return gmailToolError("invalid")
		}
		request = approval.Object{"op": "gmail-status", "id": id}
	}
	dir, err := localstate.Dir(state, false)
	if err != nil {
		return gmailToolError("not_configured")
	}
	unconfirmed := "unavailable"
	if name == mcpGmailPropose {
		unconfirmed = "submission_unconfirmed"
	}
	b, err := actsocket.Call(ctx, dir, request, 0)
	if err != nil {
		return gmailToolError(unconfirmed)
	}
	answer, err := approval.ParseObject(b)
	if err != nil {
		return gmailToolError(unconfirmed)
	}
	if code, ok := answer["error"].(string); ok {
		return gmailToolError(code)
	}
	status, _ := answer["status"].(string)
	if name == mcpGmailPropose {
		id, _ := answer["id"].(string)
		origin, err := localstate.Load(dir)
		if status != "pending" || err != nil || !validRulesLink(origin, id, answer["review_url"]) {
			return gmailToolError(unconfirmed)
		}
		return approval.Object{"proposal_id": id, "review_url": answer["review_url"], "summary": "Gmail draft queued for individual passkey review. Nothing has been sent."}
	}
	if answer["id"] != id || mcpRulesStatusValue(status) == "" {
		return gmailToolError("unavailable")
	}
	out := approval.Object{"proposal_id": id, "status": status}
	if code, ok := answer["refusal"].(string); ok && status == "failed" {
		out["refusal"] = gmailToolError(code)["error"]
		if code == approval.GmailRestartBeforeDispatch {
			out["message"] = gmailToolError(code)["message"]
		}
	}
	if status == "outcome_unknown" {
		out["message"] = "Beacon has not confirmed whether Gmail sent this message. Do not re-propose it."
	}
	return out
}
