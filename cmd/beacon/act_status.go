package main

import (
	"net/url"
	"unicode/utf8"

	"github.com/CrossTerra/beacon/internal/approval"
)

// The projections below are what `beacon act get` and `beacon act wait` print for a proposal.

func actionRefusal(answer approval.Object) approval.Object {
	code, _ := answer["error"].(string)
	out := statusError(code, "Beacon's local review service refused the action request.")
	if field, ok := answer["field"].(string); code == "invalid" && ok && field != "" {
		out["field"] = field
	}
	return out
}

// projectActionStatuses gives, in request order, what a single status call returns for each ID.
func projectActionStatuses(ids []string, answer approval.Object, origin approval.Origin) approval.Object {
	raw, ok := answer["proposals"].([]any)
	if !ok || len(raw) != len(ids) || len(answer) != 1 {
		return actionUnconfirmed()
	}
	out := make([]approval.Object, len(ids))
	for i, item := range raw {
		entry, ok := item.(approval.Object)
		if !ok {
			return actionUnconfirmed()
		}
		if _, refused := entry["error"].(string); refused {
			out[i] = actionRefusal(entry)
		} else {
			out[i] = projectActionStatus(ids[i], entry, origin)
		}
	}
	return approval.Object{"proposals": out}
}

func actionUnconfirmed() approval.Object {
	return statusError("unavailable", "Beacon's local review service could not confirm the answer.")
}

func projectActionStatus(id string, answer approval.Object, origin approval.Origin) approval.Object {
	status, _ := answer["status"].(string)
	version, _ := answer["version"].(int64)
	deadline, _ := answer["deadline"].(string)
	whenReady := answer["when_ready"] == true && approval.ValidMergeDeadline(deadline)
	deferredStatus := whenReady && (status == "waiting" || status == "blocked" || status == "needs_reapproval")
	retiredMerge := status == approval.MergeMergedOtherwise || status == approval.MergeClosed
	hub := answer["type"] == string(approval.HubSpotDraft)
	refused := status == approval.RunRefused
	if answer["id"] != id || (statusFamily(status) == "" && !deferredStatus && !retiredMerge && !refused && !(hub && status == approval.HubSpotPartial)) || version < 1 {
		return actionUnconfirmed()
	}
	out := approval.Object{"proposal_id": id, "status": status, "version": version}
	if window := projectApprovalWindow(answer["approval_window"]); window != nil {
		out["approval_window"] = window
	}
	if (status == "pending" || status == "needs_reapproval") && origin.Host() != "" && validReviewLink(origin, id, answer["review_url"]) {
		out["review_url"] = answer["review_url"]
		if answer["waiting_on"] == "passkey" {
			out["waiting_on"] = "passkey"
			if code, ok := answer["preflight_code"].(string); ok && approval.ValidPreflightCode(code) {
				out["preflight_code"] = code
			}
		}
	}
	if answer["waiting_on"] == "checkout" && (status == "pending" || status == "approved") {
		// Queued for a checkout another run holds: it starts when that checkout is free.
		out["waiting_on"] = "checkout"
		if holder, _ := answer["checkout_holder"].(string); approval.ValidID(holder, "run") {
			out["checkout_holder"] = holder
		}
	}
	if code, ok := answer["refusal"].(string); ok && refused && approval.IsFinalRunRefusal(code) {
		out["refusal"] = code
		out["message"] = "Beacon refused this run before approval because approving cannot help. Do not re-propose it unchanged."
	}
	if whenReady {
		out["when_ready"], out["deadline"] = true, deadline
		if raw, ok := answer["gate_reasons"].([]any); ok && len(raw) == len(approval.MergeGates{}) {
			var gates approval.MergeGates
			for i, code := range raw {
				gates[i], _ = code.(string)
			}
			if gates.Valid() {
				out["gate_reasons"] = gates.Wire()
			}
		}
		if reason, ok := answer["reason"].(string); ok && approval.ValidMergeStopReason(reason) {
			out["reason"] = reason
		}
		if answer["bugbot_evidence"] == string(approval.MergeEvidenceWriteTokenCheckRuns) {
			out["bugbot_evidence"] = answer["bugbot_evidence"]
			if answer["waiting_reason"] == approval.BugbotPending && status == "waiting" {
				out["waiting_reason"] = approval.BugbotPending
			}
		}
		if native, ok := answer["native"].(string); ok && status == "executed" && approval.ValidMergeNative(native) {
			out["native"] = native
		}
	}
	if native, ok := answer["native"].(string); ok && status == "executed" {
		if n := approval.GitHubPRNumber(native); n > 0 && answer["pr_number"] == n {
			out["native"], out["pr_number"] = native, n
			if link := approval.GitHubPRURL(native, "https://api.github.com"); answer["pr_url"] == link {
				out["pr_url"] = link
			}
		}
	}
	if hub && (status == "executed" || status == approval.HubSpotPartial) {
		native, _ := answer["native"].(string)
		draft := approval.HubSpotDraftID(native)
		portal, _ := answer["portal"].(int64)
		link, _ := answer["draft_url"].(string)
		u, err := url.Parse(link)
		if draft == "" || answer["draft_id"] != draft || err != nil || link == "" || approval.HubSpotDraftURL(u.Host, portal, draft) != link {
			return actionUnconfirmed()
		}
		out["native"], out["draft_id"], out["draft_url"] = native, draft, link
		if status == approval.HubSpotPartial {
			out["message"] = approval.HubSpotDraftIncomplete
			if answer["reason"] == "placeholder_unsupported" {
				out["reason"] = "placeholder_unsupported"
			}
		}
	}
	if runner, _ := answer["runner_id"].(string); approval.ValidID(runner, "run") {
		out["runner_id"] = runner
		if reason := answer["reason"]; status == "expired" && (reason == approval.StartWindowPassed || reason == "proposal_expired") {
			out["reason"] = reason
			out["message"] = "The queued approval expired before launch. Trying again requires a fresh proposal and approval."
		}
		if event := answer["runner_event"]; event == "app.runner.finished" || event == "app.runner.failed" {
			out["runner_event"] = event
		}
	}
	if code, ok := answer["refusal"].(string); ok && status == "failed" {
		if hub {
			switch code {
			case "template_changed", "template_not_found", "template_not_draft", "placeholder_unsupported", "clone_refused", "destination_changed", "stopped", "restart_before_dispatch", "credential_unavailable", "busy", "unavailable":
				out["refusal"] = code
			}
			return out
		}
		switch code {
		case approval.PRCreatedAtOtherHead:
			out["refusal"] = code
			out["message"] = "GitHub may have opened a pull request with a different commit. Check GitHub; do not re-propose it."
		case approval.GmailRestartBeforeDispatch:
			out["refusal"] = code
			out["message"] = gmailToolError(code)["message"]
		default:
			out["refusal"] = gmailToolError(code)["error"]
		}
	}
	if status == "outcome_unknown" {
		out["message"] = "Beacon has not confirmed the outcome. Check the original proposal; do not re-propose it."
	}
	if note, ok := answer["note"].(string); ok && status == "declined" && note != "" && utf8.RuneCountInString(note) <= 4000 {
		out["note"] = note // a declined command permit's note, for the OpenCode gate (DEC-112)
	}
	return out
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
		message = "Of supervised runs, only the work loop can use these Gmail tools."
	case "not_found":
		message = "No matching local Gmail proposal was found."
	case "stopped", "send_refused", "busy", "credential_unavailable", "unavailable":
		message = "Beacon could not complete the Gmail request."
	default:
		code, message = "unavailable", "Beacon could not verify the local Gmail reply."
	}
	return statusError(code, message)
}

func validReviewLink(origin approval.Origin, id string, link any) bool {
	return approval.ValidID(id, "apr") && link == origin.URL()+"/p/"+id
}

func statusFamily(status string) string {
	switch status {
	case "pending", "approved", "started", "outcome_unknown":
		return "pending"
	case "executed":
		return "applied"
	case "declined", "withdrawn":
		return "declined"
	case "failed", "expired":
		return status
	default:
		return ""
	}
}

func statusError(code, message string) approval.Object {
	return approval.Object{"error": code, "message": message}
}
