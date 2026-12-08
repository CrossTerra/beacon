package main

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/CrossTerra/beacon/internal/actsocket"
	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/localstate"
)

const (
	sessionFYIBudget = 400
	mcpPlaybookAsks  = "beacon_playbook_asks"
	mcpReleaseFYIs   = "beacon_playbook_fyis"
)

func sessionReleaseFYIs(ctx context.Context, reader playbookReader) approval.Object {
	if reader.binding.Origin == "" || reader.binding.Person == "" {
		return nowUnavailable("not_paired")
	}
	if reader.dir == "" {
		return nowUnavailable("state_error")
	}
	origin, err := localstate.Load(reader.dir)
	if err != nil {
		return nowUnavailable("state_error")
	}
	if missing := reader.binding.capabilities(reader.dir).MissingFor("playbook_inbox"); missing != "" {
		return capabilityUnavailable(missing)
	}
	b, err := actsocket.Call(ctx, reader.dir, approval.Object{
		"op": "playbook-session-fyis", "signal_origin": reader.binding.Origin, "person_id": reader.binding.Person,
	}, 0)
	var reply struct {
		Error      string                `json:"error"`
		Reason     string                `json:"reason"`
		Capability string                `json:"capability"`
		FYIs       []approval.ReleaseFYI `json:"fyis"`
		More       int                   `json:"more_fyis"`
		Origin     string                `json:"review_origin"`
	}
	if err != nil {
		return nowUnavailable("socket_error")
	}
	if json.Unmarshal(b, &reply) != nil {
		return nowUnavailable("invalid_reply")
	}
	if reply.Error == "unavailable" {
		switch reply.Reason {
		case approval.SignalCapabilityMissing:
			if reply.Capability == "playbook.owner_queue" {
				return capabilityUnavailable(reply.Capability)
			}
		case "not_paired", "binding_mismatch", "inbox_not_ready", "refused":
			return nowUnavailable(reply.Reason)
		case "": // older review service, with no diagnostic for this refusal
			return nowUnavailable("refused")
		}
	}
	if reply.Error != "" || reply.Origin == "" || reply.FYIs == nil || len(reply.FYIs) > 50 || reply.More < 0 {
		return nowUnavailable("invalid_reply")
	}
	if reply.Origin != origin.URL() {
		return nowUnavailable("binding_mismatch")
	}
	if len(reply.FYIs) == 0 && reply.More == 0 {
		return approval.Object{"items": []approval.Object{}}
	}
	items := make([]approval.Object, 0, len(reply.FYIs))
	for _, fyi := range reply.FYIs {
		if !fyi.Valid() {
			return nowUnavailable("invalid_reply")
		}
		items = append(items, approval.Object{"id": fyi.ID, "title": releaseFYITitle(fyi)})
	}
	out := approval.Object{"review_url": origin.URL() + approval.ReleaseFYIPath}
	sessionPutList(out, "items", items, sessionFYIBudget, reply.More > 0 || len(items) == 50)
	return out
}

func releaseFYITitle(fyi approval.ReleaseFYI) string {
	return fmt.Sprintf("%s release %d", fyi.Scope, fyi.Release)
}

var mcpPlaybookTools = []any{
	mcpTool(mcpPlaybookAsks, "List pending playbook draft summaries and human review links. Drafts are not rules. Read-only.", approval.Object{}, true, false),
	mcpTool(mcpReleaseFYIs, "List unread release FYI summaries and human review links without marking them read. Read-only.", approval.Object{}, true, false),
}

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

func projectReleaseFYIs(origin string, rows []approval.ReleaseFYI, more, budget int) approval.Object {
	if len(rows) > 50 || more < 0 {
		return sessionUnavailable()
	}
	items := make([]approval.Object, 0, len(rows))
	for _, fyi := range rows {
		if !fyi.Valid() {
			return sessionUnavailable()
		}
		items = append(items, approval.Object{"scope": fyi.Scope, "release": fyi.Release, "released_at": fyi.ReleasedAt,
			"title":      releaseFYITitle(fyi),
			"review_url": origin + approval.ReleaseFYIPath + "/detail?id=" + fyi.ID})
	}
	out := approval.Object{"count": len(rows) + more}
	sessionPutList(out, "items", items, budget, more > 0 || len(items) == 50)
	return out
}

func callMCPPlaybook(ctx context.Context, state, name string, args approval.Object) approval.Object {
	if (name != mcpPlaybookAsks && name != mcpReleaseFYIs) || len(args) != 0 {
		return rulesToolError("invalid", "Beacon playbook tools only list summaries and take no arguments. A person must open FYIs or confirm changes in Beacon review.")
	}
	dir, err := localstate.Dir(state, false)
	if err != nil {
		return sessionUnavailable()
	}
	origin, err := localstate.Load(dir)
	if err != nil {
		return sessionUnavailable()
	}
	ctx, cancel := context.WithTimeout(ctx, sessionTimeout)
	defer cancel()
	b, err := actsocket.Call(ctx, dir, approval.Object{"op": "playbook-inbox"}, 0)
	var reply struct {
		Error              string
		Reason, Capability string
		Asks               []approval.PlaybookAsk
		FYIs               []approval.ReleaseFYI
		MoreAsks           map[string]int `json:"more_asks"`
		MoreFYIs           int            `json:"more_fyis"`
		Origin             string         `json:"review_origin"`
	}
	if err == nil && json.Unmarshal(b, &reply) == nil && reply.Error == "unavailable" && reply.Reason == approval.SignalCapabilityMissing && reply.Capability == "playbook.owner_queue" {
		return capabilityUnavailable(reply.Capability)
	}
	if err != nil || json.Unmarshal(b, &reply) != nil || reply.Origin != origin.URL() || reply.Error != "" {
		return sessionUnavailable()
	}
	const budget = 48 << 10
	if name == mcpReleaseFYIs {
		return projectReleaseFYIs(origin.URL(), reply.FYIs, reply.MoreFYIs, budget)
	}
	items := make([]approval.Object, 0, len(reply.Asks))
	counts := map[string]int{approval.PlaybookOrg: 0, approval.PlaybookEngineering: 0}
	more := 0
	for s, n := range reply.MoreAsks {
		if approval.PlaybookSubject(s) == "" || n < 0 {
			return sessionUnavailable()
		}
		counts[s] += n
		more += n
	}
	seen := make(map[string]bool)
	for _, a := range reply.Asks {
		if approval.PlaybookSubject(a.Scope) == "" || !approval.ValidID(a.ID, "evt") || a.Status != "proposed, not a rule" || seen[a.ID] {
			return sessionUnavailable()
		}
		seen[a.ID] = true
		counts[a.Scope]++
		title := strings.Join(strings.Fields(approval.StripDisplayControls(a.Title)), " ")
		items = append(items, approval.Object{"scope": a.Scope, "title": title, "status": a.Status,
			"review_url": origin.URL() + "/playbook/" + a.Scope + "#" + a.ID})
	}
	out := approval.Object{"count": len(items) + more, "counts_by_scope": counts}
	sessionPutList(out, "items", items, budget, more > 0)
	return out
}

func capabilityUnavailable(name string) approval.Object {
	return approval.Object{"status": "unavailable", "reason": approval.SignalCapabilityMissing, "capability": name}
}
