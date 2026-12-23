package main

import (
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"regexp"
	"strings"
	"testing"

	"github.com/CrossTerra/beacon/internal/approval"
)

var mcpHiddenNames = []string{"ask_question", "get_answer", "withdraw_question", "get_playbook", "get_routine",
	"get_instruction_history", "get_runners", "start_session"}

// Beacon's own texts, used only when Signal sends no instructions or is unreachable, name no tool.
func TestMCPFallbackInstructionsNameNoTool(t *testing.T) {
	for _, text := range []string{mcpFallbackInstructions, mcpUnavailableInstructions} {
		if regexp.MustCompile(`[a-z]+_[a-z_]+`).MatchString(text) {
			t.Errorf("%q names a tool", text)
		}
	}
}

// Signal's initialize reply reaches the app as Signal sent it: Beacon neither replaces its instructions nor adds
// anything to the result. Only a reply without usable instructions gets Beacon's short fallback.
func TestMCPPassesSignalInstructionsThrough(t *testing.T) {
	const signalText = "Start Signal: call get_attention.\n\nWhen to record: after each act, record_act once.\nIt may name ask_question or get_playbook; <b>tags</b> & \"quotes\" and ünïcode stay as sent."
	for _, tc := range []struct {
		name         string
		instructions any // nil: absent
		want         string
	}{
		{"Signal's text", signalText, signalText},
		{"absent", nil, mcpFallbackInstructions},
		{"empty", "", mcpFallbackInstructions},
		{"not text", 42, mcpFallbackInstructions},
	} {
		t.Run(tc.name, func(t *testing.T) {
			result := map[string]any{"protocolVersion": "2025-06-18", "capabilities": map[string]any{"tools": map[string]any{}},
				"serverInfo": map[string]any{"name": "Signal", "version": "fixture"}}
			if tc.instructions != nil {
				result["instructions"] = tc.instructions
			}
			s := newMCPTestSignal(t, nil, nil, func(w http.ResponseWriter, _ *http.Request) {
				must(t, json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": 1, "result": result}))
			})
			c := startMCPTest(t, t.Context(), mcpTestInstallation(t, s.URL, true))
			c.send(t, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`)
			var reply struct{ Result map[string]any }
			must(t, json.Unmarshal([]byte(c.receive(t)), &reply))
			c.finish(t)
			want := maps.Clone(result)
			want["instructions"] = tc.want
			wantJSON, err := json.Marshal(want)
			must(t, err)
			gotJSON, err := json.Marshal(reply.Result)
			must(t, err)
			if string(gotJSON) != string(wantJSON) {
				t.Fatalf("initialize result\n got: %s\nwant: %s", gotJSON, wantJSON)
			}
		})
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
	if len(batch) != 3 || batch[0]["result"].(map[string]any)["instructions"] != "Call ask_question." {
		t.Fatalf("initialize in a batch did not carry Signal's instructions: %v", batch)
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
