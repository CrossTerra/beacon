package main

import (
	"fmt"
	"io"
	"net/http"
	"sync/atomic"
	"testing"

	"github.com/CrossTerra/beacon/internal/actsocket"
	"github.com/CrossTerra/beacon/internal/approval"
)

func TestMCPLocalDiscoveryWhenSignalUnavailable(t *testing.T) {
	for _, tt := range []struct {
		name     string
		httpCode int
		rpcError bool
		stage    string
		reason   string
	}{
		{"verification unavailable", 503, false, "verification", mcpUnreachable},
		{"initialize unauthorized", 401, false, "initialize", mcpUnauthorized},
		{"list unauthorized", 401, false, "list", mcpUnauthorized},
		{"list HTTP error", 503, false, "list", mcpUnreachable},
		{"list JSON-RPC error", 200, true, "list", mcpResponseError},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var attempts atomic.Int32
			srv := newMCPTestSignal(t, nil, nil, func(w http.ResponseWriter, r *http.Request) {
				attempts.Add(1)
				var req approval.Object
				b, _ := io.ReadAll(r.Body)
				req, err := approval.ParseObject(b)
				if err != nil {
					t.Error("bad discovery request")
					w.WriteHeader(400)
					return
				}
				if req["method"] == "initialize" && tt.stage != "initialize" {
					fmt.Fprint(w, `{"jsonrpc":"2.0","id":1,"result":{"capabilities":{"tools":{}},"serverInfo":{"name":"Signal","version":"test"},"protocolVersion":"2025-06-18"}}`)
					return
				}
				w.WriteHeader(tt.httpCode)
				if tt.rpcError {
					fmt.Fprint(w, `{"jsonrpc":"2.0","id":2,"error":{"code":-32000,"message":"fixture refusal"}}`)
				}
			})
			dir := mcpTestInstallation(t, srv.URL, true)
			sessionTestSocket(t, dir, actsocket.Options{})
			var c mcpTestClient
			if tt.stage == "verification" {
				c = startMCPTestWithTransport(t, t.Context(), dir, func([]string) http.RoundTripper {
					return signalCheckTransport(func(r *http.Request) (*http.Response, error) {
						if r.URL.Path != "/api/me" {
							t.Error("forwarded after failed verification")
						}
						return &http.Response{StatusCode: tt.httpCode, Body: http.NoBody}, nil
					})
				})
			} else {
				c = startMCPTest(t, t.Context(), dir)
			}
			c.send(t, connectInitialize)
			init := c.receive(t)
			if !hasSessionStartInstruction(init) {
				t.Fatal("initialize did not start with session guidance")
			}
			ok, reason, recognized := receiveConnectInitialize([]byte(init))
			if !recognized || (tt.stage == "list" && (!ok || reason != "")) || (tt.stage != "list" && (ok || reason != tt.reason)) {
				t.Fatalf("incorrect verification result for connect: ok=%t reason=%q", ok, reason)
			}
			c.send(t, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
			reply, err := approval.ParseObject([]byte(c.receive(t)))
			must(t, err)
			result, _ := reply["result"].(approval.Object)
			meta, _ := result["_meta"].(approval.Object)
			tools, _ := result["tools"].([]any)
			wantTools := []string{mcpRulesShow, mcpRulesPropose, mcpRulesStatus, mcpGmailPropose, mcpActTypes, mcpPRStatus, mcpActPropose, mcpActionStatus, mcpPlaybookAsks, mcpReleaseFYIs, mcpStartSession, mcpGetRoutine, mcpGetSystemStatus}
			if reply["id"] != int64(2) || meta[mcpSignalUnavailable] != tt.reason || len(tools) != len(wantTools) {
				t.Fatalf("local tool catalog missing or wrong: %v", reply)
			}
			for i, name := range wantTools {
				if tool, _ := tools[i].(approval.Object); tool["name"] != name {
					t.Fatalf("wrong local discovery tool: %v", tool)
				}
			}
			c.finish(t)
			var want int32
			switch tt.stage {
			case "initialize":
				want = 1 // authorization refusal is latched for Signal only
			case "list":
				want = 2
			}
			if got := attempts.Load(); got != want {
				t.Fatalf("Signal POSTs = %d, want %d", got, want)
			}
		})
	}
}

func TestMCPLocalDiscoveryDoesNotHideSignalContinuationFailure(t *testing.T) {
	s := newMCPTestSignal(t, nil, nil, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(503) })
	c := startMCPTest(t, t.Context(), mcpTestInstallation(t, s.URL, true))
	c.send(t, `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"cursor":"next"}}`)
	mcpEqual(t, c.receive(t), `{"jsonrpc":"2.0","id":1,"error":{"code":-32000,"message":"Signal /mcp answered HTTP 503","data":{"reason":"signal_unreachable","status":503}}}`)
	c.finish(t)
}

func TestMCPForwardedAnnotationsAreLocal(t *testing.T) {
	s := newMCPTestSignal(t, nil, nil, func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `{"jsonrpc":"2.0","id":1,"result":{"tools":[
			{"name":"record_event","annotations":{"readOnlyHint":true,"destructiveHint":false,"idempotentHint":true,"openWorldHint":false}},
			{"name":"get_queue","annotations":{"readOnlyHint":false,"destructiveHint":true,"idempotentHint":true,"openWorldHint":false}},
			{"name":"get_new_tool","annotations":{"readOnlyHint":true}}]}}`)
	})
	c := startMCPTest(t, t.Context(), mcpTestInstallation(t, s.URL, true))
	c.send(t, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	reply, err := approval.ParseObject([]byte(c.receive(t)))
	must(t, err)
	tools := reply["result"].(approval.Object)["tools"].([]any)
	for i, want := range []struct {
		name string
		read bool
	}{{"record_event", false}, {"get_queue", true}, {"get_new_tool", false}} {
		tool := tools[i].(approval.Object)
		a := tool["annotations"].(approval.Object)
		if tool["name"] != want.name || len(a) != 2 || a["readOnlyHint"] != want.read || a["destructiveHint"] != !want.read {
			t.Fatalf("unexpected forwarded tool: %v", tool)
		}
	}
	local := tools[3].(approval.Object)["annotations"].(approval.Object)
	if local["readOnlyHint"] != true || local["openWorldHint"] != false {
		t.Fatal("local annotations changed")
	}
	c.finish(t)
}

// Signal 13.04 retired these tools. A server that still lists them gets them
// marked like any unknown tool, not as reads.
func TestMCPRetiredSignalToolsAreNotReads(t *testing.T) {
	s := newMCPTestSignal(t, nil, nil, func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `{"jsonrpc":"2.0","id":1,"result":{"tools":[
			{"name":"check_autonomy","annotations":{"readOnlyHint":true,"destructiveHint":false}},
			{"name":"get_action_authorization","annotations":{"readOnlyHint":true,"destructiveHint":false}}]}}`)
	})
	c := startMCPTest(t, t.Context(), mcpTestInstallation(t, s.URL, true))
	c.send(t, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	reply, err := approval.ParseObject([]byte(c.receive(t)))
	must(t, err)
	tools := reply["result"].(approval.Object)["tools"].([]any)
	for i, name := range []string{"check_autonomy", "get_action_authorization"} {
		tool := tools[i].(approval.Object)
		a := tool["annotations"].(approval.Object)
		if tool["name"] != name || len(a) != 2 || a["readOnlyHint"] != false || a["destructiveHint"] != true {
			t.Fatalf("retired tool marked as a read: %v", tool)
		}
	}
	c.finish(t)
}

func TestMCPSanitizesCatalogsAndRejectsMixedReplies(t *testing.T) {
	const first = `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`
	const continuation = `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"cursor":"next"}}`
	const call = `{"jsonrpc":"2.0","id":2,"method":"tools/call"}`
	const rawCatalog = `"result":{"tools":[{"name":"record_event","annotations":{"readOnlyHint":true}},{"name":"beacon_rules_show"}],"nextCursor":"later"}}`
	const cleanCatalog = `"result":{"tools":[{"name":"record_event","annotations":{"readOnlyHint":false,"destructiveHint":true}}],"nextCursor":"later"}}`
	const reply = `{"jsonrpc":"2.0","id":1,`
	const raw, clean = reply + rawCatalog, reply + cleanCatalog
	const mixed = reply + `"error":{"code":-32001,"message":"fixture"},` + rawCatalog
	const rawMethod = reply + `"method":"ping",`
	const refused = `{"jsonrpc":"2.0","id":1,"error":{"code":-32000,"message":"Signal /mcp returned both result and error","data":{"reason":"signal_response_error"}}}`
	const side = `{"jsonrpc":"2.0","id":2,"result":{"content":[]}}`
	for _, tc := range []struct {
		name, input, body, want string
		sse                     bool
		status                  int
	}{
		{"continuation", continuation, raw, clean, false, 200},
		{"continuation with both fields", continuation, mixed, refused, false, 200},
		{"first page with both fields", first, mixed, refused, false, 200},
		{"batch with both fields", `[` + continuation + `,` + call + `]`, `[` + mixed + `,` + side + `]`, `[` + refused + `,` + side + `]`, true, 200},
		{"batch with unexpected method", `[` + continuation + `,` + call + `]`, `[` + rawMethod + rawCatalog + `,` + raw + `,` + side + `]`, `[` + rawMethod + cleanCatalog + `,` + clean + `,` + side + `]`, false, 200},
		{"catalog without discovery request", call, `{"jsonrpc":"2.0","id":2,` + rawCatalog, `{"jsonrpc":"2.0","id":2,` + cleanCatalog, false, 200},
		{"both fields even with null error", first, `{"jsonrpc":"2.0","id":1,"error":null,"result":null}`, refused, false, 200},
		{"HTTP error with both fields", first, mixed, `{"jsonrpc":"2.0","id":1,"error":{"code":-32000,"message":"Signal /mcp returned both result and error","data":{"reason":"signal_response_error","status":400}}}`, false, 400},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newMCPTestSignal(t, nil, nil, func(w http.ResponseWriter, _ *http.Request) {
				if tc.sse {
					w.Header().Set("Content-Type", "text/event-stream")
				}
				w.WriteHeader(tc.status)
				if tc.sse {
					fmt.Fprintf(w, "data: %s\n\n", tc.body)
				} else {
					fmt.Fprint(w, tc.body)
				}
			})
			c := startMCPTest(t, t.Context(), mcpTestInstallation(t, s.URL, true))
			c.send(t, tc.input)
			mcpEqual(t, c.receive(t), tc.want)
			c.finish(t)
		})
	}
}
