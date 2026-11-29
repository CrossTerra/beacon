package signalmcp

import (
	"context"
	"encoding/json"

	"github.com/CrossTerra/beacon/internal/actsocket"
	"github.com/CrossTerra/beacon/internal/approval"
)

func (s *server) tools() []approval.Object {
	catalog := []approval.Object{
		{"name": proposeRun, "description": "Propose one agent.run for human review in the configured checkout. Never approves or runs it. Do not retry; use get_run_receipt.",
			"inputSchema": approval.Object{"type": "object", "additionalProperties": false, "required": []string{"prompt", "reason"},
				"properties": approval.Object{
					"prompt": approval.Object{"type": "string", "minLength": 1, "maxLength": 32000},
					"reason": approval.Object{"type": "string", "minLength": 1, "maxLength": 4000},
				}}},
		{"name": getReceipt, "description": "Read this session's one receipt, its ordinary review link and Beacon proposal status when available. Takes no ID. An unknown submission cannot be retried.",
			"inputSchema": approval.Object{"type": "object", "additionalProperties": false, "properties": approval.Object{}}},
	}
	if s.host != nil {
		catalog = append(catalog, approval.Object{
			"name":        whatNeeds,
			"description": "Read selected Signal work for the host-bound person. Always partial, even when empty. Takes no arguments.",
			"inputSchema": approval.Object{"type": "object", "additionalProperties": false, "properties": approval.Object{}},
		})
	}
	return catalog
}

func toolText(text string, failed bool) approval.Object {
	return approval.Object{"content": []approval.Object{{"type": "text", "text": text}}, "isError": failed}
}

func receiptResult(o approval.Object) approval.Object {
	b, _ := json.Marshal(o) // only fixed fields and validated proposal metadata
	return toolText(string(b), false)
}

func (s *server) callTool(ctx context.Context, p approval.Object) (approval.Object, error) {
	if s.host != nil && !s.host.unchanged() {
		return toolText("host_binding_unavailable", true), nil
	}
	result, err := s.invokeTool(ctx, p)
	if err == nil && s.host != nil && !s.host.unchanged() {
		// A local rebind during a read or a socket reply does not release their results. Any
		// submission is still consumed under the old binding, including an uncertain one.
		return toolText("host_binding_unavailable", true), nil
	}
	return result, err
}

func (s *server) invokeTool(ctx context.Context, p approval.Object) (approval.Object, error) {
	args, object := p["arguments"].(approval.Object)
	_, present := p["arguments"]
	if present && !object || approval.CheckKeys(p, "", "name", "arguments", "_meta") != nil {
		return toolText("invalid_arguments", true), nil
	}
	switch p["name"] {
	case proposeRun:
		prompt, hasPrompt := args["prompt"].(string)
		reason, hasReason := args["reason"].(string)
		if len(args) != 2 || !hasPrompt || !hasReason {
			return toolText("invalid_arguments", true), nil
		}
		request := s.binding.proposal(prompt, reason)
		if _, err := approval.ParseRequest(request); err != nil {
			return toolText("invalid_arguments", true), nil
		}
		if s.current != nil {
			return toolText("submission_already_attempted; use get_run_receipt", true), nil
		}
		return s.submit(ctx, request)
	case getReceipt:
		if len(args) != 0 {
			return toolText("invalid_arguments", true), nil
		}
		return receiptResult(s.readBack(ctx)), nil
	case whatNeeds:
		if s.host == nil {
			return toolText("unknown_tool", true), nil
		}
		if len(args) != 0 {
			return toolText("invalid_arguments", true), nil
		}
		snapshot, err := s.host.readAttention(ctx)
		if err != nil {
			return toolText("attention_unavailable", true), nil
		}
		b, err := json.Marshal(snapshot)
		if err != nil {
			return toolText("attention_unavailable", true), nil
		}
		return toolText(string(b), false), nil
	default:
		return toolText("unknown_tool", true), nil
	}
}

func (s *server) submit(ctx context.Context, request approval.Object) (approval.Object, error) {
	// The socket has neither caller-assigned IDs nor a lookup by session. From this point on,
	// a process exit or an ambiguous reply means we cannot prove there was no proposal.
	if err := s.save(receipt{}); err != nil {
		return nil, err
	}
	reply := s.callSocket(ctx, request)
	id, _ := reply["id"].(string)
	status, version, ok := beaconStatus(reply, id)
	if ok && status == "pending" && version == 1 {
		if err := s.save(recordedReceipt(id, reply)); err != nil {
			return nil, err
		}
		result := s.summary()
		result["status"], result["version"] = status, version
		return receiptResult(result), nil
	}
	if code, _ := reply["error"].(string); len(reply) == 1 && definiteRefusal(code) {
		if err := s.save(receipt{refusal: code}); err != nil {
			return nil, err
		}
	}
	return receiptResult(s.summary()), nil
}

func (s *server) readBack(ctx context.Context) approval.Object {
	if s.current == nil || s.current.id == "" {
		return s.summary()
	}
	// This ID was returned by Beacon for this session's submission; MCP never supplies it.
	id := s.current.id
	reply := s.callSocket(ctx, approval.Object{"op": "get", "id": id})
	result := s.summary()
	if status, version, ok := beaconStatus(reply, id); ok {
		result["status"], result["version"] = status, version
	} else {
		result["readback"] = "unavailable"
	}
	return result
}

func (s *server) callSocket(ctx context.Context, request approval.Object) approval.Object {
	b, err := actsocket.Call(ctx, s.binding.StateDir, request, 0)
	if err != nil {
		return nil
	}
	o, _ := approval.ParseObject(b) // also checked by Call
	return o
}

func beaconStatus(o approval.Object, id string) (string, int64, bool) {
	_, refused := o["error"]
	v, _ := o["version"].(int64)
	if refused || !approval.ValidID(id, "apr") || o["id"] != id || v < 1 {
		return "", 0, false
	}
	switch status, _ := o["status"].(string); status {
	case "pending", "approved", "declined", "withdrawn", "expired", "started", "outcome_unknown", "executed", "failed":
		return status, v, true
	default:
		return "", 0, false
	}
}
