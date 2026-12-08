package main

import "slices"

const (
	mcpStartPrompt = "start_signal"
	mcpStartTitle  = "Start Signal"
	mcpStartText   = "Call start_session first. Report your shell and tools if you know they are available. Report a nonzero count waiting on the person's passkey and the oldest proposal's age from now.beacon.approvals. Then follow the playbook, fetching named routines with get_routine as needed. Report unavailable or partial reads; they do not mean nothing needs attention."
)

func isMCPStartPrompt(message map[string]any) bool {
	params, _ := message["params"].(map[string]any)
	return message["method"] == "prompts/get" && params["name"] == mcpStartPrompt
}

func (f *mcpForwarder) handleMCPStartPrompt(message map[string]any) {
	id, present := message["id"]
	if !present {
		return
	}
	if mcpID(id) == nil || !mcpRPCObject(message) {
		f.rpcError(nil, -32600, "Invalid Request", mcpFailure{reason: mcpInvalidRequest}, nil)
		return
	}
	params := message["params"].(map[string]any)
	if args, exists := params["arguments"]; exists {
		if obj, ok := args.(map[string]any); !ok || len(obj) != 0 {
			f.rpcError(id, -32602, "The start prompt takes no arguments", mcpFailure{reason: mcpInvalidRequest}, nil)
			return
		}
	}
	f.emit(map[string]any{"jsonrpc": "2.0", "id": id, "result": map[string]any{
		"description": mcpStartTitle,
		"messages":    []any{map[string]any{"role": "user", "content": map[string]any{"type": "text", "text": mcpStartText}}},
	}})
}

func advertiseMCPPrompts(result map[string]any) {
	capabilities, _ := result["capabilities"].(map[string]any)
	if capabilities == nil {
		capabilities = map[string]any{}
		result["capabilities"] = capabilities
	}
	if _, ok := capabilities["prompts"].(map[string]any); !ok {
		capabilities["prompts"] = map[string]any{}
	}
}

func mergeMCPPrompts(result map[string]any, firstPage bool) {
	prompts, _ := result["prompts"].([]any)
	prompts = slices.DeleteFunc(prompts, func(value any) bool {
		prompt, _ := value.(map[string]any)
		return prompt["name"] == mcpStartPrompt
	})
	if firstPage {
		prompts = append(prompts, map[string]any{"name": mcpStartPrompt, "title": mcpStartTitle,
			"description": "Load the session playbook, standing instructions and current work."})
	}
	if prompts == nil {
		prompts = []any{}
	}
	result["prompts"] = prompts
}
