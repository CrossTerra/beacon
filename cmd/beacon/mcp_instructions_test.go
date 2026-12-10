package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/CrossTerra/beacon/internal/actsocket"
	"github.com/CrossTerra/beacon/internal/approval"
)

// Signal's initialize text after Signal 13.04 part 2: recording and reading
// only, with one sentence that points to Beacon's tools for acting.
const signalRecordingInstructions = `Signal records attention and actions. For "what needs me?", get person.handle from get_instructions; search {"q":"is:open to:@handle","viewer":"@handle","group":"event","text":false}. Fill both handles. Without viewer, me is the key's actor. Cite thread, event and time. Partial or denied reads aren't all-clears.

For "what shipped?", search shared threads: group:"event", q:"event:github.merged", query on event.occurred_at with operator "after". In q, after: checks the thread's last activity in every group.

Rules: get_playbook; pin get_routine; audit: get_instruction_history. Drafts aren't rules. Preferences: get_instructions. Queue: get_queue (text:false). Context: get_thread_context, get_event, get_state.

Check the thread and its events, code and docs, Signal records, and your tools for the answer first. Ask only for decisions, preferences, priorities, or facts you can't find. Use ask_question, not chat. Batch up to 4 questions. Answers are information and grant no authority. Loop on get_answer while open.

To act, use Beacon's tools (beacon_act_types, beacon_act_propose, beacon_action_status); Beacon's instructions say how. Record what you did with record_event.`

// Action routes other than Beacon's own tools. An assistant told about two
// routes may take the one that skips Beacon's review.
var retiredActionRoutes = []string{"beacon act propose", "propose_action", "approve_action", "request_runner", "get_action_authorization"}

func assertOneActionRoute(t *testing.T, name, text string) {
	t.Helper()
	for _, route := range retiredActionRoutes {
		if strings.Contains(text, route) {
			t.Errorf("%s names %q", name, route)
		}
	}
}

func TestMCPInitializeNamesOneActionRoute(t *testing.T) {
	s := newMCPTestSignal(t, nil, nil, func(w http.ResponseWriter, r *http.Request) {
		var req map[string]any
		_ = json.NewDecoder(r.Body).Decode(&req)
		if req["method"] != "initialize" {
			t.Errorf("unexpected Signal request: %v", req["method"])
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		b, _ := json.Marshal(signalRecordingInstructions)
		fmt.Fprintf(w, `{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-06-18","capabilities":{"tools":{}},"serverInfo":{"name":"Signal","version":"fixture"},"instructions":%s}}`, b)
	})
	dir := mcpTestInstallation(t, s.URL, true)
	sessionTestSocket(t, dir, actsocket.Options{})
	c := startMCPTest(t, t.Context(), dir)
	c.send(t, sessionInit)
	reply, err := approval.ParseObject([]byte(c.receive(t)))
	must(t, err)
	instructions, _ := reply["result"].(approval.Object)["instructions"].(string)
	// Beacon passes Signal's text through unchanged; it does not rewrite it.
	if want := mcpStartInstruction + "\n\n" + signalRecordingInstructions + "\n\n" + mcpLocalInstructions; instructions != want {
		t.Fatalf("composed instructions changed Signal's text or Beacon's parts:\n%s", instructions)
	}
	assertOneActionRoute(t, "initialize instructions", instructions)
	c.finish(t)
}

func TestBeaconInstructionsNameOnlyBeaconActionTools(t *testing.T) {
	texts := map[string]string{
		"start instruction":    mcpStartInstruction,
		"local instructions":   mcpLocalInstructions,
		"local-only handshake": mcpInstructions("Signal is unavailable. Only Beacon's local tools are listed while Signal is unavailable.", true),
		"start prompt":         mcpStartText,
	}
	for _, raw := range mcpLocalTools {
		tool := raw.(approval.Object)
		texts[tool["name"].(string)] = tool["description"].(string)
	}
	for name, text := range texts {
		assertOneActionRoute(t, name, text)
	}
	for _, tool := range []string{mcpActTypes, mcpActPropose, mcpActionStatus, mcpPRStatus, mcpGmailPropose, mcpRulesShow} {
		if !strings.Contains(mcpLocalInstructions, tool) {
			t.Errorf("local instructions do not name %s", tool)
		}
	}
}
