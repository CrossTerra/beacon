package main

import (
	"context"
	"errors"
	"maps"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/CrossTerra/beacon/internal/actsocket"
	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/localstate"
	"github.com/CrossTerra/beacon/internal/prgates"
)

const (
	mcpActTypes          = "beacon_act_types"
	mcpActPropose        = "beacon_act_propose"
	mcpActionStatus      = "beacon_action_status"
	mcpPRStatus          = "beacon_pr_status"
	mcpActMaxWait        = 40 // seconds; leave time for the socket exchange within mcpTimeout
	mcpDefaultAgent      = "beacon-mcp"
	mcpDelegation        = "To delegate code changes, use agent.run; a client's own subagent or task tool is not delegation."
	mcpActionHelp        = "To act for the person, use Beacon's tools. Call beacon_act_types to see what this connection can propose, then beacon_act_propose with one draft. Eligible drafts can start under an open approve-all window; set approval_required: true for anything the person must name personally or that you judge needs individual review. No tool approves; only the person's passkey does, at review_url or by opening an approve-all window. Follow the original ID with beacon_action_status. Say 'waiting on your passkey' and share review_url when status reports waiting_on: passkey, not from pending or the window alone. waiting_on: checkout means a run is queued to start when its checkout is free, if approval still permits it. Refused means approving cannot help, so do not re-propose it unchanged. Never re-propose an uncertain submission or outcome. For github.pr.create, give a branch already pushed to GitHub and its full head_sha; report the pr_url or native PR ID from status. For agent.run, executed means launched, not finished. " + mcpDelegation
	mcpPRStatusHelp      = "Before a merge, call beacon_pr_status and compare head_sha to the exact commit you reviewed; require ready for an immediate merge. To approve now and merge later, propose github.merge with when_ready: true and the reviewed head. The status read never approves, schedules or merges."
	mcpGmailHelp         = "For mail, use beacon_gmail_propose_send for a plain-text draft, or gmail.send with beacon_act_propose. Each send needs the person's own passkey approval; only executed confirms sending. Of supervised runs, only the work loop can propose Gmail sends; none can propose rules changes."
	mcpHubSpotHelp       = "Use hubspot.email.draft with beacon_act_propose if it appears in discovery. It requires individual passkey review and never sends. Report the draft_id and draft_url from status; partial means a draft exists but the edits were not confirmed. Supervised runs cannot propose HubSpot drafts."
	mcpLocalInstructions = mcpActionHelp + "\n\n" + mcpPRStatusHelp + "\n\n" + mcpGmailHelp + "\n\n" + mcpHubSpotHelp + "\n\n" + mcpRulesInstruction
)

var mcpLocalTools = func() []any {
	text := approval.Object{"type": "string"}
	tools := append(append([]any(nil), mcpRulesTools...), mcpGmailTool,
		mcpTool(mcpActTypes, "List available Beacon actions and their MCP parameter schemas. Call before proposing.", approval.Object{}, true, false),
		mcpTool(mcpPRStatus, "Read the GitHub pull request gates and observed head SHA. Compare the SHA to the reviewed commit; require ready for an immediate merge. Does not propose or merge.", approval.Object{
			"repo":   approval.Object{"type": "string", "description": "GitHub owner/repo"},
			"number": approval.Object{"type": "integer", "minimum": 1, "maximum": 1<<31 - 1},
		}, true, true, "repo", "number"),
		mcpTool(mcpActPropose, "Submit a draft. Eligible proposals can start under an open approve-all window. Set approval_required: true for anything the person must name personally or that you judge needs individual passkey review. Use beacon_act_types for parameters. Share review_url when review is needed; do not resubmit an unconfirmed draft.", approval.Object{
			"type": text, "params": approval.Object{"type": "object"}, "reason": approval.Object{"type": "string", "maxLength": 4000},
			"approval_required": approval.Object{"type": "boolean", "default": false},
		}, false, true, "type", "params", "reason"),
		mcpTool(mcpActionStatus, "Check the original proposal by ID, or wait up to 40 seconds for a newer version. To follow several, give proposals instead: up to 20 distinct {proposal_id, after}; it returns when any changes or the wait (default 40) ends, with each entry as a single call would return it, in order. For runs, executed means launched; check runner_event for completion.", approval.Object{
			"proposal_id": approval.Object{"type": "string", "description": "One proposal. Do not combine with proposals."},
			"after":       approval.Object{"type": "integer", "minimum": 0, "description": "With proposal_id only."},
			"wait":        approval.Object{"type": "integer", "minimum": 0, "maximum": mcpActMaxWait},
			"proposals": approval.Object{"type": "array", "description": "Several proposals. Do not combine with proposal_id or after.", "minItems": 1, "maxItems": actsocket.MaxStatusBatch, "items": approval.Object{
				"type": "object", "properties": approval.Object{"proposal_id": text, "after": approval.Object{"type": "integer", "minimum": 0}},
				"required": []string{"proposal_id"}, "additionalProperties": false,
			}},
		}, true, false))
	tools = append(tools, mcpPlaybookTools...)
	return append(tools, mcpSessionTools...)
}()

func normalizeMCPTool(name string) string { return strings.ToLower(strings.TrimSpace(name)) }

func mcpLocalToolFamily(name string) string {
	name = normalizeMCPTool(name)
	switch name {
	case mcpActTypes, mcpActPropose, mcpActionStatus, mcpPRStatus:
		return "action"
	case mcpGmailPropose:
		return "Gmail"
	case mcpStartSession, mcpGetRoutine, mcpGetSystemStatus:
		return "session"
	}
	if strings.HasPrefix(name, mcpRulesPrefix) {
		return "rules"
	}
	if strings.HasPrefix(name, "beacon_playbook_") {
		return "playbook"
	}
	return ""
}

var mcpNonLabel = regexp.MustCompile(`[^A-Za-z0-9_.:@/-]+`)

func mcpInitializeClient(params map[string]any) (client, agent string) {
	info, _ := params["clientInfo"].(map[string]any)
	name, _ := info["name"].(string)
	return sessionTextPrefix(name, 120), mcpAgentLabel(name)
}

func mcpAgentLabel(name string) string {
	// clientInfo is a display claim, never authorization. Fit the socket's agent label grammar.
	label := strings.Trim(mcpNonLabel.ReplaceAllString(strings.TrimSpace(name), "-"), "-")
	if label == "" {
		return mcpDefaultAgent
	}
	return label[:min(len(label), 200)]
}

func callMCPAction(ctx context.Context, state, name, agent string, args approval.Object) approval.Object {
	var request approval.Object
	var wait time.Duration
	var action, id string
	var ids []string // set for a batched status request
	var rulesEdit approval.Object
	switch name {
	case mcpActTypes:
		if len(args) != 0 {
			return rulesToolError("invalid", "Action discovery takes no arguments.")
		}
		request = approval.Object{"op": "action-types"}
	case mcpPRStatus:
		repo, _ := args["repo"].(string)
		number, _ := args["number"].(int64)
		if target := (prgates.Target{Repo: repo, Number: number}); !target.Valid() || approval.CheckKeys(args, "", "repo", "number") != nil {
			return rulesToolError("invalid", "Give a GitHub owner/repo and a positive pull request number.")
		}
		request = approval.Object{"op": "pr-status", "repo": repo, "number": number}
		wait = 33 * time.Second // 10-second socket base plus wait: cover vault and provider allowances
	case mcpActPropose:
		action, _ = args["type"].(string)
		params, paramsOK := args["params"].(approval.Object)
		reason, reasonOK := args["reason"].(string)
		if action == "" || !paramsOK || !reasonOK || approval.CheckKeys(args, "", "type", "params", "reason", "approval_required") != nil {
			return rulesToolError("invalid", "Give type, params, reason and optional approval_required.")
		}
		required, requiredOK := args["approval_required"].(bool)
		if _, present := args["approval_required"]; present && !requiredOK {
			return rulesToolError("invalid", "approval_required must be a boolean.")
		}
		if action == string(approval.CommandPermit) {
			// Only the OpenCode gate proposes permits, for a command it is holding (DEC-112).
			return rulesToolError("invalid", "command.permit is proposed only by the OpenCode gate.")
		}
		if action == string(approval.Rules) {
			// The socket's raw rules format is for owner management. MCP must not
			// replace the private list or expose the owner's unkeyed base protocol.
			if approval.CheckKeys(params, "", "base", "rules_yaml", "private_add", "private_remove") != nil {
				return rulesToolError("invalid", "Use the edit fields from beacon_rules_propose, not a private-list replacement.")
			}
			rulesEdit = maps.Clone(params)
			rulesEdit["reason"] = reason
		}
		request = approval.Object{"op": "propose", "type": action, "params": params, "reason": reason,
			"agent": approval.Object{"name": agent}}
		if required {
			request["approval_required"] = true
		}
	case mcpActionStatus:
		if _, many := args["proposals"]; many {
			request, ids, wait = mcpActionStatusBatch(args)
			if ids == nil {
				return rulesToolError("invalid", "Give proposals as 1 to 20 entries of {proposal_id, after} with distinct IDs, and an optional wait from 0 to 40 seconds.")
			}
			break
		}
		id, _ = args["proposal_id"].(string)
		if !approval.ValidID(id, "apr") || approval.CheckKeys(args, "", "proposal_id", "after", "wait") != nil {
			return rulesToolError("invalid", "Give the original proposal_id and optional after and wait, or proposals: [{proposal_id, after}] to follow several.")
		}
		after, afterOK := mcpNonnegativeInt(args, "after")
		seconds, waitOK := mcpNonnegativeInt(args, "wait")
		if !afterOK || !waitOK || seconds > mcpActMaxWait {
			return rulesToolError("invalid", "after must be a nonnegative integer and wait must be an integer from 0 to 40 seconds.")
		}
		request = approval.Object{"op": "action-status", "id": id}
		if seconds > 0 {
			request["after"], request["timeout"] = after, seconds
			wait = time.Duration(seconds) * time.Second
		}
	default:
		return rulesToolError("invalid", "Unknown Beacon action tool.")
	}

	dir, err := localstate.Dir(state, false)
	if err != nil {
		return rulesToolError("unavailable", "Beacon's local review service is unavailable.")
	}
	ctx, cancel := context.WithTimeout(ctx, mcpTimeout)
	defer cancel()
	if rulesEdit != nil {
		out := proposeMCPRules(ctx, dir, agent, rulesEdit)
		if out["error"] == nil {
			out["id"], out["status"] = out["proposal_id"], "pending"
			delete(out, "proposal_id")
		}
		return out
	}
	b, err := actsocket.Call(ctx, dir, request, wait)
	if err != nil {
		if errors.Is(err, actsocket.ErrFrameTooLarge) {
			return mcpActionTooLarge()
		}
		return mcpActionUnconfirmed(name)
	}
	answer, err := approval.ParseObject(b)
	if err != nil {
		return mcpActionUnconfirmed(name)
	}
	if _, ok := answer["error"].(string); ok {
		return mcpActionRefusal(answer)
	}
	switch name {
	case mcpActTypes:
		if types, ok := answer["types"].([]any); ok {
			for _, raw := range types {
				typ, _ := raw.(approval.Object)
				if typ["type"] == string(approval.Rules) {
					typ["params"] = approval.Object{"type": "object", "properties": mcpRulesEditProperties(),
						"additionalProperties": false, "required": []string{"base"}, "anyOf": []approval.Object{
							{"required": []string{"rules_yaml"}}, {"required": []string{"private_add"}}, {"required": []string{"private_remove"}},
						}}
				}
			}
			return approval.Object{"types": types}
		}
	case mcpActPropose:
		id, _ := answer["id"].(string)
		origin, err := localstate.Load(dir)
		if err == nil && answer["status"] == "pending" && validRulesLink(origin, id, answer["review_url"]) {
			out := approval.Object{"id": id, "status": "pending", "review_url": answer["review_url"]}
			if action == string(approval.Run) {
				runner, _ := answer["runner_id"].(string)
				if !approval.ValidID(runner, "run") {
					return mcpActionUnconfirmed(name)
				}
				out["runner_id"] = runner
			}
			return out
		}
	case mcpActionStatus:
		origin, _ := localstate.Load(dir)
		if ids != nil {
			return projectMCPActionStatuses(ids, answer, origin)
		}
		return projectMCPActionStatus(id, answer, origin)
	case mcpPRStatus:
		if result, ok := answer["result"].(approval.Object); ok {
			return result
		}
	}
	return mcpActionUnconfirmed(name)
}

func mcpActionRefusal(answer approval.Object) approval.Object {
	code, _ := answer["error"].(string)
	out := rulesToolError(code, "Beacon's local review service refused the action request.")
	if field, ok := answer["field"].(string); code == "invalid" && ok && field != "" {
		out["field"] = field
	}
	return out
}

// mcpActionStatusBatch builds one socket request for several proposals. It returns nil IDs if the
// arguments are malformed. The wait defaults to the full 40 seconds; 0 reads once.
func mcpActionStatusBatch(args approval.Object) (approval.Object, []string, time.Duration) {
	raw, ok := args["proposals"].([]any)
	seconds, waitOK := mcpNonnegativeInt(args, "wait")
	if _, present := args["wait"]; !present {
		seconds = mcpActMaxWait
	}
	if !ok || len(raw) == 0 || len(raw) > actsocket.MaxStatusBatch || !waitOK || seconds > mcpActMaxWait ||
		approval.CheckKeys(args, "", "proposals", "wait") != nil {
		return nil, nil, 0
	}
	ids := make([]string, 0, len(raw))
	entries := make([]any, 0, len(raw))
	for _, item := range raw {
		entry, _ := item.(approval.Object)
		id, _ := entry["proposal_id"].(string)
		after, afterOK := mcpNonnegativeInt(entry, "after")
		if entry == nil || !approval.ValidID(id, "apr") || slices.Contains(ids, id) || !afterOK ||
			approval.CheckKeys(entry, "", "proposal_id", "after") != nil {
			return nil, nil, 0
		}
		ids = append(ids, id)
		entries = append(entries, approval.Object{"id": id, "after": after})
	}
	request := approval.Object{"op": "action-status", "proposals": entries}
	if seconds > 0 {
		request["timeout"] = seconds
	}
	return request, ids, time.Duration(seconds) * time.Second
}

// projectMCPActionStatuses gives, in request order, what a single status call returns for each ID.
func projectMCPActionStatuses(ids []string, answer approval.Object, origin approval.Origin) approval.Object {
	raw, ok := answer["proposals"].([]any)
	if !ok || len(raw) != len(ids) || len(answer) != 1 {
		return mcpActionUnconfirmed(mcpActionStatus)
	}
	out := make([]approval.Object, len(ids))
	for i, item := range raw {
		entry, ok := item.(approval.Object)
		if !ok {
			return mcpActionUnconfirmed(mcpActionStatus)
		}
		if _, refused := entry["error"].(string); refused {
			out[i] = mcpActionRefusal(entry)
		} else {
			out[i] = projectMCPActionStatus(ids[i], entry, origin)
		}
	}
	return approval.Object{"proposals": out}
}

func mcpNonnegativeInt(args approval.Object, key string) (int64, bool) {
	v, present := args[key]
	n, ok := v.(int64)
	return n, !present || ok && n >= 0
}

func mcpActionUnconfirmed(name string) approval.Object {
	if name == mcpActPropose {
		return rulesToolError("submission_unconfirmed", "Beacon could not confirm submission. Check the review page; do not submit a duplicate.")
	}
	return rulesToolError("unavailable", "Beacon's local review service could not confirm the answer.")
}

func mcpActionTooLarge() approval.Object {
	return rulesToolError("too_large", "The request exceeds the 256 KiB socket frame limit. Beacon did not submit it.")
}

func projectMCPActionStatus(id string, answer approval.Object, origin approval.Origin) approval.Object {
	status, _ := answer["status"].(string)
	version, _ := answer["version"].(int64)
	deadline, _ := answer["deadline"].(string)
	whenReady := answer["when_ready"] == true && approval.ValidMergeDeadline(deadline)
	deferredStatus := whenReady && (status == "waiting" || status == "blocked" || status == "needs_reapproval")
	retiredMerge := status == approval.MergeMergedOtherwise || status == approval.MergeClosed
	hub := answer["type"] == string(approval.HubSpotDraft)
	refused := status == approval.RunRefused
	if answer["id"] != id || (mcpRulesStatusValue(status) == "" && !deferredStatus && !retiredMerge && !refused && !(hub && status == approval.HubSpotPartial)) || version < 1 {
		return mcpActionUnconfirmed(mcpActionStatus)
	}
	out := approval.Object{"proposal_id": id, "status": status, "version": version}
	if window := projectApprovalWindow(answer["approval_window"]); window != nil {
		out["approval_window"] = window
	}
	if (status == "pending" || status == "needs_reapproval") && origin.Host() != "" && validRulesLink(origin, id, answer["review_url"]) {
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
			return mcpActionUnconfirmed(mcpActionStatus)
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
