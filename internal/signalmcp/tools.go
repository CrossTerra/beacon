package signalmcp

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/CrossTerra/beacon/internal/actsocket"
	"github.com/CrossTerra/beacon/internal/approval"
)

func (s *server) tools() []approval.Object {
	if s.attentionOnly {
		return []approval.Object{attentionTool()}
	}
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
		catalog = append(catalog, attentionTool())
	}
	return catalog
}

func attentionTool() approval.Object {
	return approval.Object{
		"name":        whatNeeds,
		"description": "Read selected Signal work for the host-bound person. Always partial, even when empty. Takes no arguments.",
		"inputSchema": approval.Object{"type": "object", "additionalProperties": false, "properties": approval.Object{}},
	}
}

func toolText(text string, failed bool) approval.Object {
	return approval.Object{"content": []approval.Object{{"type": "text", "text": text}}, "isError": failed}
}

func receiptResult(o approval.Object) approval.Object {
	b, _ := json.Marshal(o) // only fixed fields and validated proposal metadata
	return toolText(string(b), false)
}

func (s *server) active(ctx context.Context) bool {
	return s.host == nil || s.host.active(ctx) && s.checkHostFiles(nil)
}

func hostUnavailable() approval.Object { return toolText("host_binding_unavailable", true) }

func (s *server) callTool(ctx context.Context, p approval.Object) (approval.Object, error) {
	if s.attentionOnly && p["name"] != whatNeeds {
		return toolText("unknown_tool", true), nil
	}
	if !s.active(ctx) {
		return hostUnavailable(), nil
	}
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
		result, err := s.readBack(ctx)
		if err != nil || !s.active(ctx) {
			return hostUnavailable(), nil
		}
		return receiptResult(result), nil
	case whatNeeds:
		if s.host == nil {
			return toolText("unknown_tool", true), nil
		}
		if len(args) != 0 {
			return toolText("invalid_arguments", true), nil
		}
		snapshot, err := s.host.readAttention(ctx)
		if err != nil {
			if !s.active(ctx) {
				return hostUnavailable(), nil
			}
			return toolText("attention_unavailable", true), nil
		}
		// readAttention already revalidated the dedicated key and the paired commit together.
		if !s.host.unchanged() || !s.checkHostFiles(nil) {
			return hostUnavailable(), nil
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
	reply, err := s.callSocket(ctx, request)
	if errors.Is(err, errHostActivation) {
		return hostUnavailable(), nil // the pre-send marker still consumes the attempt
	}
	return s.finishSubmission(ctx, reply, s.save)
}

func (s *server) finishSubmission(ctx context.Context, reply approval.Object, save func(receipt) error) (approval.Object, error) {
	if !s.active(ctx) {
		// Do not promote the durable marker when we cannot confirm the local binding after
		// the exchange. Even a usable reply might describe a proposal we must not hand off.
		return hostUnavailable(), nil
	}
	id, _ := reply["id"].(string)
	status, version, ok := beaconStatus(reply, id)
	recorded := ok && status == "pending" && version == 1
	if recorded {
		if err := save(recordedReceipt(id, reply)); err != nil {
			return nil, err
		}
	} else if code, _ := reply["error"].(string); len(reply) == 1 && definiteRefusal(code) {
		if err := save(receipt{refusal: code}); err != nil {
			return nil, err
		}
	}
	result := s.summary()
	if recorded {
		result["status"], result["version"] = status, version
	}
	// Activation can change during the durable save. Withhold the result without rolling back the slot.
	if !s.active(ctx) {
		return hostUnavailable(), nil
	}
	return receiptResult(result), nil
}

func (s *server) readBack(ctx context.Context) (approval.Object, error) {
	if s.current == nil || s.current.id == "" {
		return s.summary(), nil
	}
	// This ID was returned by Beacon for this session's submission; MCP never supplies it.
	id := s.current.id
	reply, err := s.callSocket(ctx, approval.Object{"op": "get", "id": id})
	if errors.Is(err, errHostActivation) {
		return nil, err
	}
	result := s.summary()
	if status, version, ok := beaconStatus(reply, id); ok {
		result["status"], result["version"] = status, version
	} else {
		if s.host != nil {
			delete(result, "review_url") // no link without confirming this proposal in the bound journal
		}
		result["readback"] = "unavailable"
	}
	return result, nil
}

func (s *server) callSocket(ctx context.Context, request approval.Object) (approval.Object, error) {
	if s.host != nil {
		o, err := actsocket.CallInJournal(ctx, s.binding.StateDir, s.host.paired.Journal, request, func() error {
			if !s.active(ctx) {
				return errHostActivation
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
		// The journal envelope was checked by the socket client; interpret only the outcome.
		delete(o, "journal_id")
		return o, nil
	}
	b, err := actsocket.Call(ctx, s.binding.StateDir, request, 0)
	if err != nil {
		return nil, err
	}
	return approval.ParseObject(b) // also checked by Call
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
