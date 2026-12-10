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
	"sync/atomic"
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

// sessionProbeApp runs beacon mcp against an in-memory Signal fixture and a
// session socket hook that counts caller-scope probes as they start and finish.
func sessionProbeApp(t *testing.T, signal func(*http.Request) (*http.Response, error), probe func(context.Context) error) (*app, *io.PipeWriter, mcpCapture, *atomic.Int32, *atomic.Int32) {
	t.Helper()
	var started, finished atomic.Int32
	socket := func(ctx context.Context, _ string, request approval.Object, _ time.Duration) ([]byte, error) {
		if request["op"] != "action-types" {
			return []byte(`{"runs":[],"more":false}`), nil
		}
		started.Add(1)
		defer finished.Add(1)
		if err := probe(ctx); err != nil {
			return nil, err
		}
		return []byte(`{"types":[],"supervised":false}`), nil
	}
	r, w := io.Pipe()
	out := make(mcpCapture, 4)
	a := &app{stdin: r, stdout: out, stderr: new(bytes.Buffer), sessionSocket: socket, transport: func([]string) http.RoundTripper {
		return egresstest.SignalTransportFunc(t, egresstest.Bearer("assistant", mcpTestKey), signal, "start_session")
	}}
	return a, w, out, &started, &finished
}

func TestMCPStartSessionInvalidCallStartsNoProbe(t *testing.T) {
	dir := mcpTestInstallation(t, "http://127.0.0.1:1", true) // the injected transport never dials
	synctest.Run(func() {
		unreachable := func(*http.Request) (*http.Response, error) { return nil, context.DeadlineExceeded }
		a, w, out, started, _ := sessionProbeApp(t, unreachable, func(context.Context) error { return nil })
		done := make(chan int, 1)
		go func() { done <- a.main(context.Background(), []string{"mcp", "--state-dir", dir}) }()
		c := mcpTestClient{w, out, new(bytes.Buffer), done}
		for _, call := range []string{
			mcpRulesRequest(t, mcpStartSession, approval.Object{"shell": "no"}),
			mcpRulesRequest(t, mcpStartSession, approval.Object{"unknown": true}),
			`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"start_session","arguments":[]}}`,
		} {
			c.send(t, call)
			if reply, _ := sessionToolReply(t, c); reply["error"] == nil {
				t.Errorf("invalid call was accepted: %v", reply)
			}
			synctest.Wait()
			if n := started.Load(); n != 0 {
				t.Fatalf("an invalid start_session call started %d scope probes", n)
			}
		}
		c.send(t, sessionCall)
		_, _ = sessionToolReply(t, c)
		if n := started.Load(); n != 1 {
			t.Fatalf("a valid start_session call started %d scope probes, want 1", n)
		}
		c.finish(t)
	})
}

func TestMCPStartSessionCancellationJoinsProbe(t *testing.T) {
	dir := mcpTestInstallation(t, "http://127.0.0.1:1", true) // the injected transport never dials
	synctest.Run(func() {
		stalled := func(r *http.Request) (*http.Response, error) {
			<-r.Context().Done() // hold connection setup until the process is cancelled
			return nil, r.Context().Err()
		}
		a, w, _, started, finished := sessionProbeApp(t, stalled, func(ctx context.Context) error {
			<-ctx.Done()
			time.Sleep(time.Minute) // finish well after cancellation, not with it
			return ctx.Err()
		})
		ctx, cancel := context.WithCancel(context.Background())
		served := make(chan struct{})
		go func() { defer close(served); a.serveMCP(ctx, dir) }()
		_, err := io.WriteString(w, sessionCall+"\n")
		must(t, err)
		synctest.Wait()
		if started.Load() != 1 || finished.Load() != 0 {
			t.Fatal("the scope probe did not start alongside connection setup")
		}
		cancel()
		<-served
		if finished.Load() != 1 {
			t.Error("the scope probe outlived its cancelled request")
		}
		must(t, w.Close())
	})
}
