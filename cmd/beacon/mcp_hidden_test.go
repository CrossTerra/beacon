package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"testing"

	"github.com/CrossTerra/beacon/internal/approval"
)

var mcpHiddenNames = []string{"ask_question", "get_answer", "withdraw_question", "get_playbook", "get_routine",
	"get_instruction_history", "get_runners", "start_session"}

func TestMCPInstructionsOnlyReadAndRecord(t *testing.T) {
	for _, want := range []string{"get_attention", "get_thread_context", "record_act", "record_event", "get_seal_policy",
		"Preferences: get_instructions (the person's standing instructions)."} {
		if !strings.Contains(mcpInstructions, want) {
			t.Errorf("instructions do not mention %s", want)
		}
	}
	lower := strings.ToLower(mcpInstructions)
	for _, banned := range append([]string{"beacon_", "approv", "propos", "passkey", "delegat", "agent.run", "rules",
		"subagent", "runner", "playbook", "act for the person"}, mcpHiddenNames...) {
		if strings.Contains(lower, banned) {
			t.Errorf("instructions mention %q", banned)
		}
	}
	if regexp.MustCompile(`\bmerg(e|es|ing)\b`).MatchString(lower) || regexp.MustCompile(`\bask(s|ing)?\b`).MatchString(lower) {
		t.Error("instructions mention merging or asking")
	}
}

func TestMCPHidesOverlappingSignalTools(t *testing.T) {
	var listed []string
	for _, name := range mcpHiddenNames {
		listed = append(listed, fmt.Sprintf(`{"name":%q}`, name), fmt.Sprintf(`{"name":%q}`, " "+strings.ToUpper(name)+" "))
	}
	catalog := `{"name":"get_event"},` + strings.Join(listed, ",") + `,{"name":"record_event"}`
	s := newMCPTestSignal(t, nil, nil, func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprintf(w, `[{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-06-18","instructions":"Call ask_question.","capabilities":{"tools":{}}}},`+
			`{"jsonrpc":"2.0","id":2,"result":{"tools":[%s]}},{"jsonrpc":"2.0","id":3,"result":{"tools":[%s],"nextCursor":"x"}}]`, catalog, catalog)
	})
	c := startMCPTest(t, t.Context(), mcpTestInstallation(t, s.URL, true))
	c.send(t, `[{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}},`+
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"},{"jsonrpc":"2.0","id":3,"method":"tools/list","params":{"cursor":"x"}}]`)
	var batch []approval.Object
	value, ok := mcpDecode([]byte(c.receive(t)))
	if !ok {
		t.Fatal("unreadable reply")
	}
	for _, item := range value.([]any) {
		batch = append(batch, approval.Object(item.(map[string]any)))
	}
	if len(batch) != 3 || batch[0]["result"].(map[string]any)["instructions"] != mcpInstructions {
		t.Fatalf("initialize in a batch did not carry Beacon's instructions: %v", batch)
	}
	for _, page := range batch[1:] {
		var names []string
		for _, tool := range page["result"].(map[string]any)["tools"].([]any) {
			names = append(names, tool.(map[string]any)["name"].(string))
		}
		if strings.Join(names, ",") != "get_event,record_event" {
			t.Fatalf("page %v listed %v", page["id"], names)
		}
	}
	c.finish(t)
}

func TestMCPRefusesHiddenToolsWithoutSignal(t *testing.T) {
	s := newMCPTestSignal(t, nil, nil, func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `{"jsonrpc":"2.0","id":99,"result":{}}`)
	})
	c := startMCPTest(t, t.Context(), mcpTestInstallation(t, s.URL, true))
	refused := func(id string) {
		t.Helper()
		reply, err := approval.ParseObject([]byte(c.receive(t)))
		must(t, err)
		detail, _ := reply["error"].(approval.Object)
		data, _ := detail["data"].(approval.Object)
		if fmt.Sprint(reply["id"]) != id || detail["code"] != int64(-32602) || data["reason"] != mcpToolUnavailable {
			t.Fatalf("want refusal for id %s: %v", id, reply)
		}
	}
	for i, name := range append(mcpHiddenNames, " Get_Playbook ") {
		c.send(t, fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":"tools/call","params":{"name":%q,"arguments":{}}}`, i+1, name))
		refused(fmt.Sprint(i + 1))
	}
	// A batch containing one is refused whole, under no ID.
	c.send(t, `[{"jsonrpc":"2.0","id":50,"method":"tools/call","params":{"name":"get_event","arguments":{}}},`+
		`{"jsonrpc":"2.0","id":51,"method":"tools/call","params":{"name":"ask_question","arguments":{}}}]`)
	refused("<nil>")
	// A shared playbook write through record_event is refused the same way.
	c.send(t, `{"jsonrpc":"2.0","id":60,"method":"tools/call","params":{"name":"record_event","arguments":{"subject":"signal:organization","type":"playbook.restored"}}}`)
	refused("60")
	// A notification naming a hidden tool gets no reply and reaches no one.
	c.send(t, `{"jsonrpc":"2.0","method":"tools/call","params":{"name":"withdraw_question","arguments":{}}}`)
	c.finish(t)
	if s.me.Load()+s.details.Load()+s.posts.Load() != 0 {
		t.Fatal("a refused call contacted Signal")
	}
}

// get_instructions is offered for the person's own standing instructions only: Beacon lists it read-only with its
// own description and no scope, forwards a call without a scope, and refuses one with a scope locally.
func TestMCPOffersPersonalInstructionsOnly(t *testing.T) {
	var forwarded []string
	s := newMCPTestSignal(t, nil, nil, func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var m map[string]any
		must(t, json.Unmarshal(body, &m))
		if m["method"] == "tools/list" {
			fmt.Fprint(w, `{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"get_instructions","description":"For released shared instructions instead, pass scope: org.",`+
				`"annotations":{"readOnlyHint":true},"inputSchema":{"type":"object","required":["scope"],"properties":{"person":{"type":"string"},"scope":{"enum":["org"]}}}}]}}`)
			return
		}
		forwarded = append(forwarded, string(body))
		fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%v,"result":{"content":[]}}`, m["id"])
	})
	c := startMCPTest(t, t.Context(), mcpTestInstallation(t, s.URL, true))
	c.send(t, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	reply, err := approval.ParseObject([]byte(c.receive(t)))
	must(t, err)
	tools := reply["result"].(approval.Object)["tools"].([]any)
	if len(tools) != 1 {
		t.Fatalf("listed %v", tools)
	}
	tool := tools[0].(approval.Object)
	schema := tool["inputSchema"].(approval.Object)
	properties := schema["properties"].(approval.Object)
	annotations := tool["annotations"].(approval.Object)
	if tool["description"] != mcpInstructionsTool || properties["scope"] != nil || properties["person"] == nil ||
		len(schema["required"].([]any)) != 0 || annotations["readOnlyHint"] != true || annotations["destructiveHint"] != false {
		t.Fatalf("get_instructions listed as %v", tool)
	}
	for i, args := range []string{`{"scope":"org"}`, `{"scope":null}`, `{"person":"@p","scope":"role:engineering"}`} {
		for j, name := range []string{"get_instructions", " Get_Instructions "} {
			id := 10*(i+1) + j
			c.send(t, fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":"tools/call","params":{"name":%q,"arguments":%s}}`, id, name, args))
			refusal, err := approval.ParseObject([]byte(c.receive(t)))
			must(t, err)
			detail, _ := refusal["error"].(approval.Object)
			if fmt.Sprint(refusal["id"]) != fmt.Sprint(id) || detail["message"] != mcpSharedRefused {
				t.Fatalf("%s %s was not refused: %v", name, args, refusal)
			}
		}
	}
	for _, args := range []string{`{}`, `{"person":"@p"}`} {
		c.send(t, fmt.Sprintf(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"get_instructions","arguments":%s}}`, args))
		if answer, err := approval.ParseObject([]byte(c.receive(t))); err != nil || answer["error"] != nil {
			t.Fatalf("%s was not forwarded: %v %v", args, answer, err)
		}
	}
	c.finish(t)
	if len(forwarded) != 2 || strings.Contains(strings.Join(forwarded, ""), "scope") {
		t.Fatalf("Signal received %v", forwarded)
	}
}
