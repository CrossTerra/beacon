//go:build goexperiment.synctest

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/egress/egresstest"
)

// Signal connection setup and the caller-scope probe each take almost their
// whole allowance. The probe runs alongside connection setup, so the reads
// that follow still have time before the session deadline.
func TestMCPStartSessionSlowConnectAndScope(t *testing.T) {
	const fakeOrigin = "http://127.0.0.1:1" // the injected transport never dials
	const slack, read = 50 * time.Millisecond, 500 * time.Millisecond
	dir := mcpTestInstallation(t, fakeOrigin, true)
	b, err := json.Marshal(sessionMachineFixture(t))
	must(t, err)
	must(t, os.WriteFile(filepath.Join(dir, "agent-runs.json"), b, 0600))
	synctest.Run(func() {
		start := time.Now()
		wait := func(ctx context.Context, d time.Duration) error {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(d):
				return nil
			}
		}
		reply := func(v any) (*http.Response, error) {
			b, err := json.Marshal(v)
			if err != nil {
				return nil, err
			}
			return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(bytes.NewReader(b))}, nil
		}
		signal := func(r *http.Request) (*http.Response, error) {
			switch {
			case r.Method == http.MethodGet && r.URL.Path == "/api/me":
				if err := wait(r.Context(), sessionTimeout/2-slack); err != nil {
					t.Error("connection setup was cut short")
					return nil, err
				}
				return reply(mcpTestMe())
			case r.Method == http.MethodGet && r.URL.Path == "/api/actors/"+pairingActor:
				return reply(mcpTestActor())
			case r.Method == http.MethodPost && r.URL.Path == "/mcp":
				var request map[string]any
				_ = json.NewDecoder(r.Body).Decode(&request)
				name, _ := request["params"].(map[string]any)["name"].(string)
				if err := wait(r.Context(), read); err != nil {
					t.Errorf("%s did not finish within the session deadline", name)
					return nil, err
				}
				return reply(map[string]any{"jsonrpc": "2.0", "id": request["id"], "result": map[string]any{
					"isError": false, "content": []any{map[string]any{"type": "text", "text": sessionFixtureReply(name)}},
				}})
			}
			t.Errorf("unexpected Signal request: %s %s", r.Method, r.URL.Path)
			return nil, context.Canceled
		}
		socket := func(ctx context.Context, _ string, request approval.Object, _ time.Duration) ([]byte, error) {
			switch request["op"] {
			case "action-types":
				if err := wait(ctx, sessionScopeTimeout-slack); err != nil {
					t.Error("scope probe was cut short")
					return nil, err
				}
				return []byte(`{"types":[{"type":"agent.run"}],"supervised":false}`), nil
			case "recent-runs":
				if err := wait(ctx, read); err != nil {
					t.Error("recent runs did not finish within the session deadline")
					return nil, err
				}
				return []byte(`{"runs":[],"more":false}`), nil
			}
			return nil, context.Canceled
		}
		r, w := io.Pipe()
		out, stderr, done := make(mcpCapture, 4), new(bytes.Buffer), make(chan int, 1)
		a := &app{stdin: r, stdout: out, stderr: stderr, sessionSocket: socket, transport: func([]string) http.RoundTripper {
			return egresstest.SignalTransportFunc(t, egresstest.Bearer("assistant", mcpTestKey), signal, "start_session")
		}}
		go func() { done <- a.main(context.Background(), []string{"mcp", "--state-dir", dir}) }()
		c := mcpTestClient{w, out, stderr, done}
		c.send(t, sessionCall) // no initialize: this call sets up the Signal connection
		answer, text := sessionToolReply(t, c)
		if elapsed := time.Since(start); elapsed > sessionTimeout {
			t.Errorf("session took %s, over its %s deadline", elapsed, sessionTimeout)
		}
		machine, _ := answer["machine"].(approval.Object)
		now, _ := answer["now"].(approval.Object)
		for _, want := range []string{"Released core", "Be concise", "thr_fixture", "Review launch notes", "fixture/model"} {
			if !strings.Contains(text, want) {
				t.Errorf("missing %q: %s", want, text)
			}
		}
		if !reflect.DeepEqual(machine["handler_types"], []any{"agent.run"}) || !reflect.DeepEqual(now["runs"], approval.Object{"items": []any{}}) {
			t.Errorf("slow connection and scope starved the session reads: %s", text)
		}
		c.finish(t)
	})
}
