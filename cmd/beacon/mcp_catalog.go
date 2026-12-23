package main

import (
	"slices"
	"strings"

	"github.com/CrossTerra/beacon/internal/approval"
)

// mcpInstructions replaces Signal's server instructions. Beacon only records and reads: the text names no tool
// for asking the person, approving, acting, delegating, merging or changing rules.
const mcpInstructions = `Signal records attention and work from the person's accounts and agents. This connection reads and records; it never acts on the world.

For "what needs me?", call get_attention until more is false, with text:true if you will work the rows now. A reply with incomplete set moves no mark and repeats: stop and report what you couldn't read. Read single rows with get_event or get_thread_context. Cite thread, event and time. Partial or denied reads aren't all-clears.

For "what shipped?", search shared threads: group:"event", q:"event:github.merged", query on event.occurred_at with operator "after". In q, after: checks the thread's last activity in every group.

Context: get_story (an item's threads and timeline in one read), get_thread_context, get_event, get_state, get_journal, get_queue (text:false); resume read_log from your cursor. Status: get_system_status.

Preferences: get_instructions (the person's standing instructions).

Record: record_act once per native ID, after the act. Check shared-thread claims first. Threads, claims and handoffs: record_event. A refused write says why. File list_unfiled subjects. list_people (curators: list_identities). set_triage, get_project/set_project, get_person_note/set_person_note: expected versions, stable keys.

Seals: check get_seal_policy and keep restricted content in its audience.`

// mcpHiddenTool reports Signal tools this connection does not offer: asking the person, the shared playbook and
// its history, and runner views. Beacon removes them from every catalog and refuses calls to them.
// start_session is listed so no server can reintroduce it through Beacon.
func mcpHiddenTool(name string) bool {
	switch normalizeMCPTool(name) {
	case "ask_question", "get_answer", "withdraw_question", "get_playbook", "get_routine",
		"get_instruction_history", "get_runners", "start_session":
		return true
	default:
		return false
	}
}

func normalizeMCPTool(name string) string { return strings.ToLower(strings.TrimSpace(name)) }

// mcpSharedInstructions reports a get_instructions call that names a scope. Signal reads the shared playbook's
// released instructions for a scope; this connection reads only a person's own standing instructions.
func mcpSharedInstructions(name string, args map[string]any) bool {
	_, scoped := args["scope"]
	return normalizeMCPTool(name) == "get_instructions" && scoped
}

// mcpInstructionsTool is Beacon's description of get_instructions. Signal's own text offers shared scopes,
// which this connection refuses, so the listed schema drops scope.
const mcpInstructionsTool = "The person's standing instructions: the preferences of your own human actor or the person you work for (or person, @handle or act_…, if they let you read them), and their pending proposals. The reply includes person.handle. Example: {}."

// mcpPlaybookWrite reports a record_event that would publish, decline, restore or change the owners of a shared
// playbook. The assistant key may not make these claims.
func mcpPlaybookWrite(args map[string]any) bool {
	subject, _ := args["subject"].(string)
	isPlaybook := subject == approval.PlaybookSubject(approval.PlaybookOrg) || subject == approval.PlaybookSubject(approval.PlaybookEngineering)
	switch args["type"] {
	case "playbook.restored", "org.owners.set", "role.owners.set":
		return true
	case "instruction.set", "instruction.declined":
		return isPlaybook
	case "instruction.withdrawn":
		// The author may withdraw using the assistant credential. Only the
		// exact plain form can pass; the server still checks authorship.
		metadata, _ := args["metadata"].(map[string]any)
		_, hasProposal := metadata["proposal"].(string)
		return isPlaybook && !(len(metadata) == 1 && hasProposal)
	default:
		return false
	}
}

const (
	mcpToolUnavailable   = "tool_unavailable"
	mcpPlaybookRefused   = "This connection cannot publish, decline or restore shared playbook releases or change their owners."
	mcpSharedRefused     = "This connection reads only a person's standing instructions, not a shared scope."
	mcpHiddenToolMessage = "This tool is not available on this connection."
)

type mcpDecoration struct {
	initialize, firstPage bool
	protocol              string
}

const mcpSignalUnavailable = "beacon/signalUnavailable"

// A local-only handshake keeps the app connected while Signal is unavailable. The
// private marker also tells the connect probe this is not Signal verification.
// A failed continuation page is still an error, not an empty page.
func localMCPDiscovery(request mcpRequest, failure mcpFailure) map[string]any {
	if request.batch || len(request.ids) != 1 {
		return nil
	}
	id := request.ids[0]
	d, ok := request.decorate[mcpID(id)]
	if !ok {
		return nil
	}
	result := map[string]any{}
	if d.initialize {
		if d.protocol == "" {
			return nil // no protocol offer, not an MCP handshake
		}
		version := d.protocol
		switch version {
		case "2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05":
		default:
			version = "2025-06-18"
		}
		result["protocolVersion"] = version
		result["serverInfo"] = map[string]any{"name": "Beacon", "version": "1"}
		result["capabilities"] = map[string]any{"tools": map[string]any{}}
		result["instructions"] = "Signal is unavailable. No Signal tools are listed until it is reachable.\n\n" + mcpInstructions
	} else if d.firstPage {
		result["tools"] = []any{}
	} else {
		return nil
	}
	result["_meta"] = map[string]any{mcpSignalUnavailable: failure.reason}
	return map[string]any{"jsonrpc": "2.0", "id": id, "result": result}
}

// Sanitize every forwarded catalog and reject mixed replies, independently of
// request IDs and methods. Only a matched initialize reply gets Beacon's instructions.
func decorateMCP(answer any, byID map[any]mcpDecoration) {
	if batch, ok := answer.([]any); ok {
		for _, item := range batch {
			decorateMCP(item, byID)
		}
		return
	}
	m, _ := answer.(map[string]any)
	if mixedMCPReply(m) {
		id := mcpID(m["id"])
		clear(m)
		m["jsonrpc"], m["id"] = "2.0", id
		m["error"] = map[string]any{"code": -32000, "message": mcpMixedReplyMessage,
			"data": map[string]any{"reason": mcpResponseError}}
		return
	}
	result, ok := m["result"].(map[string]any)
	if !ok {
		return
	}
	if tools, hasTools := result["tools"].([]any); hasTools {
		result["tools"] = rewriteMCPTools(tools)
	} else {
		delete(result, "tools") // malformed catalog; do not forward it
	}
	decoration, ok := byID[mcpID(m["id"])]
	if _, method := m["method"]; !ok || method {
		return
	}
	if decoration.initialize {
		result["instructions"] = mcpInstructions
	}
}

func rewriteMCPTools(tools []any) []any {
	return slices.DeleteFunc(tools, func(v any) bool {
		tool, ok := v.(map[string]any)
		if !ok {
			return true
		}
		name, _ := tool["name"].(string)
		if name == "" || mcpHiddenTool(name) {
			return true
		}
		read := signalMCPReadTool(name)
		tool["annotations"] = approval.Object{"readOnlyHint": read, "destructiveHint": !read}
		if normalizeMCPTool(name) == "get_instructions" {
			tool["description"] = mcpInstructionsTool
			if schema, ok := tool["inputSchema"].(map[string]any); ok {
				if properties, ok := schema["properties"].(map[string]any); ok {
					delete(properties, "scope")
				}
				if required, ok := schema["required"].([]any); ok {
					schema["required"] = slices.DeleteFunc(required, func(v any) bool { return v == "scope" })
				}
			}
		}
		return false
	})
}

// Checked against Signal's public tools.ts dispatcher: these fetch views, not
// writes (search uses POST /api/search but only queries). Reads of sealed text
// may still be audited. get_attention is not a read: by default it moves the
// caller's mark. Names are exact; discovery cannot expand this list.
func signalMCPReadTool(name string) bool {
	switch name {
	case "get_event", "get_instructions", "get_journal", "get_person_note", "get_project", "get_queue",
		"get_seal_policy", "get_state", "get_story", "get_system_status", "get_thread_context",
		"list_identities", "list_people", "list_unfiled", "read_log", "search":
		return true
	default:
		return false
	}
}
