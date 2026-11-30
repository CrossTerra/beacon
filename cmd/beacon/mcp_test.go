package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/CrossTerra/beacon/internal/actionexec"
	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/keychain"
	"github.com/CrossTerra/beacon/internal/localstate"
	"github.com/CrossTerra/beacon/internal/vault"
)

var mcpTestKey = pairingToken("8b", "T")

func mcpTestInstallation(t *testing.T, origin string, legacy bool) string {
	t.Helper()
	dir, _ := signalApplyFixture(t)
	collector := vault.SignalCollectorBinding(origin, "fixture-collector")
	if legacy {
		must(t, vault.Put(dir, collector, checkRelayKey))
	}
	lock, err := approval.LockOffline(dir)
	must(t, err)
	defer lock.Close()
	u, err := vault.BeginSignalPair(lock)
	must(t, err)
	defer u.Close()
	appKey, err := keychain.FromString(checkAppKey)
	must(t, err)
	defer appKey.Clear()
	agent, err := keychain.FromString(mcpTestKey)
	must(t, err)
	defer agent.Clear()
	c := vault.SignalPairCommit{Prepare: func(bool) error { return nil }, Check: func() error { return nil }}
	if legacy {
		must(t, keychain.CommitLegacySignalPairing(t.Context(), u, origin, checkPerson, checkApp, pairingActor, collector, appKey, agent, c))
		_, digest, err := actionexec.LegacySignalSnapshot(dir)
		must(t, err)
		must(t, actionexec.SaveLegacySignal(lock, digest, actionexec.SignalSettings{Origin: origin, Person: checkPerson, Actor: checkApp, Handle: "fixture"}))
		return dir
	}
	history, err := approval.ReadSetupHistory(lock)
	must(t, err)
	p := localstate.SignalPreparation{Version: 2, Origin: origin, Person: checkPerson, Handle: "fixture", ApprovalActor: checkApp,
		CollectorActor: checkRelay, AssistantActor: pairingActor, Journal: history.ID, LocalBase: strings.Repeat("a", 64), VaultBase: strings.Repeat("b", 64)}
	c.Prepare = func(bool) error { return localstate.PrepareSignal(lock, p, nil, nil) }
	relay, err := keychain.FromString(checkRelayKey)
	must(t, err)
	defer relay.Clear()
	_, err = keychain.CommitSignalPairing(t.Context(), u, p.Pair(), appKey, relay, agent, pairingActor, c)
	must(t, err)
	return dir
}

type mcpTestSignal struct {
	*httptest.Server
	me, posts atomic.Int32
}

func newMCPTestSignal(t *testing.T, identity func(approval.Object), post func(http.ResponseWriter, *http.Request)) *mcpTestSignal {
	t.Helper()
	s := new(mcpTestSignal)
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+mcpTestKey {
			t.Error("wrong credential")
			w.WriteHeader(401)
			return
		}
		switch {
		case r.Method == "GET" && r.URL.RequestURI() == "/api/me":
			actor := approval.Object{"id": pairingActor, "type": "agent", "works_for": checkPerson, "approval_app": false}
			who := approval.Object{"actor": actor, "scopes": []string{"read", "write"}, "curator": false}
			if identity != nil {
				identity(who)
			}
			s.me.Add(1)
			_ = json.NewEncoder(w).Encode(who)
		case r.Method == "POST" && r.URL.RequestURI() == "/mcp":
			s.posts.Add(1)
			if s.me.Load() != 1 || post == nil {
				t.Error("unexpected POST before successful identity check")
				w.WriteHeader(500)
				return
			}
			if r.Header.Get("Accept") != "application/json, text/event-stream" || r.Header.Get("Content-Type") != "application/json" || r.Header.Get("Mcp-Session-Id") != "" {
				t.Error("wrong transport headers")
			}
			post(w, r)
		default:
			t.Error("unexpected endpoint")
			w.WriteHeader(500)
		}
	}))
	t.Cleanup(s.Close)
	return s
}

type mcpTestClient struct {
	in   *io.PipeWriter
	out  chan string
	err  *bytes.Buffer
	done chan int
}

type mcpCapture chan string

func (c mcpCapture) Write(b []byte) (int, error) {
	c <- string(b)
	return len(b), nil
}

func startMCPTest(t *testing.T, ctx context.Context, dir string) mcpTestClient {
	t.Helper()
	r, w := io.Pipe()
	out, stderr, done := make(mcpCapture, 32), new(bytes.Buffer), make(chan int, 1)
	a := &app{stdin: r, stdout: out, stderr: stderr}
	go func() { done <- a.main(ctx, []string{"mcp", "--state-dir", dir}) }()
	t.Cleanup(func() { _ = w.Close(); _ = r.Close() })
	return mcpTestClient{w, out, stderr, done}
}

func (c mcpTestClient) send(t *testing.T, b string) {
	t.Helper()
	_, err := io.WriteString(c.in, b+"\n")
	must(t, err)
}

func (c mcpTestClient) receive(t *testing.T) string {
	t.Helper()
	select {
	case line := <-c.out:
		if !strings.HasSuffix(line, "\n") || strings.Count(line, "\n") != 1 || !json.Valid([]byte(line)) {
			t.Fatal("stdout was not one JSON-RPC line")
		}
		if strings.Contains(line, mcpTestKey) {
			t.Fatal("assistant key escaped onto stdout")
		}
		return line
	case <-time.After(5 * time.Second):
		t.Fatal("missing MCP reply")
		return ""
	}
}

func (c mcpTestClient) finish(t *testing.T) {
	t.Helper()
	must(t, c.in.Close())
	select {
	case code := <-c.done:
		if code != 0 || len(c.out) != 0 || strings.Contains(c.err.String(), mcpTestKey) {
			t.Fatal("unexpected exit code, additional reply, or leaked key")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("MCP did not exit at EOF")
	}
}

func mcpEqual(t *testing.T, got, want string) {
	t.Helper()
	x, xOK := mcpDecode([]byte(got))
	y, yOK := mcpDecode([]byte(want))
	if !xOK || !yOK || !reflect.DeepEqual(x, y) {
		t.Fatalf("reply = %s, want %s", got, want)
	}
}

func TestMCPForwarding(t *testing.T) {
	const init = `{"jsonrpc":"2.0", "method":"initialize","id":9007199254740993}`
	const initialized = `{"jsonrpc":"2.0","id":9007199254740993,"result":{"protocolVersion":"2025-03-26"}}`
	const list = `{"jsonrpc":"2.0","method":"tools/list","id":"list"}`
	const tools = `{"jsonrpc":"2.0","id":"list","result":{"tools":[]}}`
	const call = `{"jsonrpc":"2.0","method":"tools/call","id":2}`
	const toolError = `{"jsonrpc":"2.0","id":2,"result":{"isError":true,"content":[{"type":"text","text":"sample tool error"}]}}`
	const notification = `{"jsonrpc":"2.0","method":"notifications/initialized"}`
	const batch = `[` + list + `,` + notification + `,` + call + `]`
	for _, legacy := range []bool{false, true} {
		t.Run(fmt.Sprintf("legacy=%v", legacy), func(t *testing.T) {
			s := newMCPTestSignal(t, nil, func(w http.ResponseWriter, r *http.Request) {
				b, _ := io.ReadAll(r.Body)
				if string(b) != init && r.Header.Get("MCP-Protocol-Version") != "2025-03-26" {
					t.Error("missing negotiated version after initialize")
				}
				switch string(b) {
				case init:
					fmt.Fprint(w, initialized)
				case list:
					fmt.Fprint(w, tools)
				case call:
					fmt.Fprint(w, toolError)
				case notification:
					// Even an incorrect reply from Signal must not become a notification reply.
					fmt.Fprint(w, tools)
				case batch:
					w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
					fmt.Fprintf(w, ": comment\r\ndata: [%s,\r\ndata: %s]\r\n\r\ndata: %s\r\n\r\n", tools, toolError, tools)
				default:
					t.Error("POST changed the app's input")
					w.WriteHeader(400)
				}
			})
			dir := mcpTestInstallation(t, s.URL, legacy)
			// Agreeing approval settings cannot displace the independently pinned fresh actor.
			if !legacy {
				mcpWriteSettings(t, dir, s.URL, checkPerson)
			}
			a, out, _ := previewCLI()
			if a.main(t.Context(), []string{"egress", "--state-dir", dir}) != 0 || !strings.Contains(out.String(), "POST /mcp") {
				t.Fatal("MCP egress is not declared")
			}
			// A running service owns this lock. The MCP reader must not acquire it.
			lock, err := approval.LockInstance(dir)
			must(t, err)
			defer approval.CloseInstance(dir, lock)
			before := fixtureTree(t, dir)
			c := startMCPTest(t, t.Context(), dir)
			for _, pair := range [][2]string{{init, initialized}, {list, tools}, {call, toolError}, {batch, `[` + tools + `,` + toolError + `]`}} {
				c.send(t, pair[0])
				mcpEqual(t, c.receive(t), pair[1])
			}
			mcpEqual(t, c.receive(t), tools)
			c.send(t, notification)
			c.finish(t)
			if s.me.Load() != 1 || s.posts.Load() != 5 || c.err.Len() != 0 || !reflect.DeepEqual(before, fixtureTree(t, dir)) {
				t.Fatal("wrong request counts, unexpected diagnostics or state mutation")
			}
		})
	}
}

func assertMCPPairAgain(t *testing.T, c mcpTestClient, id int, reason string, status int) {
	t.Helper()
	method := "tools/list"
	if id == 1 {
		method = "initialize"
	}
	c.send(t, fmt.Sprintf(`{"jsonrpc":"2.0","method":%q,"id":%d}`, method, id))
	want, _ := json.Marshal(mcpPairAgain)
	data := fmt.Sprintf(`"reason":%q`, reason)
	if status != 0 {
		data += fmt.Sprintf(`,"status":%d`, status)
	}
	mcpEqual(t, c.receive(t), fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"error":{"code":-32000,"message":%s,"data":{%s}}}`, id, want, data))
}

func TestMCPRefusesBeforeForwarding(t *testing.T) {
	for _, test := range []struct {
		name   string
		alter  func(approval.Object)
		legacy bool
		checks int32
		reason string
	}{
		{name: "unpaired", reason: "not_paired"},
		{name: "missing assistant", reason: "not_paired"},
		{name: "different actor", checks: 1, reason: "identity_mismatch", alter: func(who approval.Object) { who["actor"].(approval.Object)["id"] = checkApp }},
		{name: "legacy actor differs from slot", legacy: true, checks: 1, reason: "identity_mismatch", alter: func(who approval.Object) { who["actor"].(approval.Object)["id"] = checkApp }},
		{name: "human", checks: 1, reason: "identity_mismatch", alter: func(who approval.Object) { who["actor"].(approval.Object)["type"] = "human" }},
		{name: "relay", checks: 1, reason: "identity_mismatch", alter: func(who approval.Object) { who["scopes"] = []string{"read", "write", "relay"} }},
		{name: "wrong person", checks: 1, reason: "identity_mismatch", alter: func(who approval.Object) { who["actor"].(approval.Object)["works_for"] = checkApp }},
		{name: "conflicting local origin", reason: "conflict"},
		{name: "conflicting local person", reason: "conflict"},
	} {
		t.Run(test.name, func(t *testing.T) {
			s := newMCPTestSignal(t, test.alter, nil)
			var dir string
			switch test.name {
			case "unpaired":
				dir = filepath.Join(t.TempDir(), "missing")
			case "missing assistant":
				dir, _ = signalApplyFixture(t)
				mcpWriteSettings(t, dir, s.URL, checkPerson)
			case "conflicting local origin", "conflicting local person":
				dir = mcpTestInstallation(t, s.URL, false)
				origin, person := s.URL, checkPerson
				if test.name == "conflicting local origin" {
					origin = "https://other.fixture.test"
				} else {
					person = pairingActor
				}
				mcpWriteSettings(t, dir, origin, person)
			default:
				dir = mcpTestInstallation(t, s.URL, test.legacy)
			}
			c := startMCPTest(t, t.Context(), dir)
			assertMCPPairAgain(t, c, 1, test.reason, 0)
			assertMCPPairAgain(t, c, 2, test.reason, 0)
			c.finish(t)
			if s.me.Load() != test.checks || s.posts.Load() != 0 || strings.Count(c.err.String(), mcpPairAgain) != 1 {
				t.Fatal("did not fail closed exactly once on stderr")
			}
		})
	}
}

func mcpWriteSettings(t *testing.T, dir, origin, person string) {
	t.Helper()
	b, err := json.Marshal(actionexec.Settings{Signal: &actionexec.SignalSettings{Origin: origin, Person: person, Actor: checkApp, Handle: "fixture"}})
	must(t, err)
	must(t, os.WriteFile(filepath.Join(dir, "action-providers.json"), b, 0o600))
}

func TestMCPRefusesAfter401(t *testing.T) {
	s := newMCPTestSignal(t, nil, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(401)
		fmt.Fprint(w, mcpTestKey)
	})
	c := startMCPTest(t, t.Context(), mcpTestInstallation(t, s.URL, true))
	assertMCPPairAgain(t, c, 1, "signal_unauthorized", 401)
	assertMCPPairAgain(t, c, 2, "signal_unauthorized", 401)
	c.finish(t)
	if s.me.Load() != 1 || s.posts.Load() != 1 || strings.Count(c.err.String(), mcpPairAgain) != 1 {
		t.Fatal("401 did not latch refusal")
	}
}

func TestMCPIdentityHTTPFailure(t *testing.T) {
	for _, tt := range []struct {
		status int
		reason string
	}{{401, "signal_unauthorized"}, {503, "signal_unreachable"}} {
		t.Run(tt.reason, func(t *testing.T) {
			var calls atomic.Int32
			s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				if r.Method != "GET" || r.URL.RequestURI() != "/api/me" || r.Header.Get("Authorization") != "Bearer "+mcpTestKey {
					t.Error("expected only the identity GET with the assistant credential")
				}
				w.WriteHeader(tt.status)
				fmt.Fprint(w, mcpTestKey)
			}))
			t.Cleanup(s.Close)
			c := startMCPTest(t, t.Context(), mcpTestInstallation(t, s.URL, true))
			assertMCPPairAgain(t, c, 1, tt.reason, tt.status)
			assertMCPPairAgain(t, c, 2, tt.reason, tt.status)
			c.finish(t)
			if calls.Load() != 1 || strings.Count(c.err.String(), mcpPairAgain) != 1 {
				t.Fatal("identity refusal did not latch")
			}
		})
	}
}

func TestMCPHTTPFailuresRedactionAndLimits(t *testing.T) {
	var n atomic.Int32
	s := newMCPTestSignal(t, nil, func(w http.ResponseWriter, r *http.Request) {
		switch n.Add(1) {
		case 1:
			w.WriteHeader(406)
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":null,"error":{"code":-32600,"message":"\u0073%s","data":"also %s"}}`, mcpTestKey[1:], mcpTestKey)
		case 2:
			w.WriteHeader(503)
			fmt.Fprintf(w, `{"error":{"message":"PRIVATE BODY %s"}}`, mcpTestKey)
		case 3:
			_, _ = io.WriteString(w, strings.Repeat("x", mcpBodyLimit+1))
		case 4:
			w.Header().Set("Location", "/must-not-follow")
			w.WriteHeader(307)
		}
	})
	c := startMCPTest(t, t.Context(), mcpTestInstallation(t, s.URL, false))
	c.send(t, strings.Repeat(" ", mcpLineLimit+1))
	if got := c.receive(t); !strings.Contains(got, "size limit") || !strings.Contains(got, `"reason":"invalid_request"`) {
		t.Fatal("missing oversized-input error")
	}
	for i := 1; i <= 4; i++ {
		c.send(t, `{"jsonrpc":"2.0","method":"tools/list","id":1}`)
		got := c.receive(t)
		switch i {
		case 1:
			mcpEqual(t, got, `{"jsonrpc":"2.0","id":1,"error":{"code":-32600,"message":"[redacted]","data":"also [redacted]"}}`)
		case 2:
			mcpEqual(t, got, `{"jsonrpc":"2.0","id":1,"error":{"code":-32000,"message":"Signal /mcp answered HTTP 503","data":{"reason":"signal_unreachable","status":503,"error":{"message":"PRIVATE BODY [redacted]"}}}}`)
		case 3:
			if !strings.Contains(got, "within its limits") || !strings.Contains(got, `"reason":"signal_response_error"`) {
				t.Fatal("missing oversized-response error")
			}
		case 4:
			if !strings.Contains(got, `"status":307`) || !strings.Contains(got, `"reason":"signal_response_error"`) {
				t.Fatal("redirect was not refused")
			}
		}
	}
	c.finish(t)
	if s.posts.Load() != 4 || strings.Contains(c.err.String(), "PRIVATE BODY") {
		t.Fatal("oversize input reached Signal, or diagnostics logged the response body")
	}
}

func TestMCPCancellationWhileStdinOpen(t *testing.T) {
	entered, canceled := make(chan struct{}), make(chan struct{})
	s := newMCPTestSignal(t, nil, func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		close(entered)
		<-r.Context().Done()
		close(canceled)
	})
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	c := startMCPTest(t, ctx, mcpTestInstallation(t, s.URL, true))
	c.send(t, `{"jsonrpc":"2.0","method":"tools/list","id":1}`)
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("request did not start")
	}
	cancel()
	select {
	case <-canceled:
	case <-time.After(5 * time.Second):
		t.Fatal("HTTP request was not canceled")
	}
	select {
	case <-c.done:
	case <-time.After(5 * time.Second):
		t.Fatal("cancellation did not stop the command")
	}
}

func TestMCPIdentityGateAndConcurrentPosts(t *testing.T) {
	checking, checked := make(chan struct{}), make(chan struct{})
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var posts atomic.Int32
	second := make(chan struct{})
	s := newMCPTestSignal(t, func(approval.Object) {
		close(checking)
		select {
		case <-checked:
		case <-ctx.Done():
		}
	}, func(w http.ResponseWriter, r *http.Request) {
		if posts.Add(1) == 2 {
			close(second)
		}
		b, _ := io.ReadAll(r.Body)
		select {
		case <-second:
		case <-r.Context().Done():
			return
		}
		v, _ := mcpDecode(b)
		id := v.(map[string]any)["id"]
		fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{}}`, id)
	})
	dir := mcpTestInstallation(t, s.URL, true)
	a := &app{stdin: strings.NewReader("{\"method\":\"tools/list\",\"id\":1}\n{\"method\":\"tools/list\",\"id\":2}\n"), stdout: make(mcpCapture, 2), stderr: io.Discard}
	done := make(chan int, 1)
	go func() { done <- a.main(ctx, []string{"mcp", "--state-dir", dir}) }()
	select {
	case <-checking:
	case <-time.After(5 * time.Second):
		t.Fatal("identity check did not start")
	}
	if s.posts.Load() != 0 {
		t.Fatal("a POST reached Signal while identity checking was blocked")
	}
	close(checked)
	select {
	case code := <-done:
		if code != 0 || len(a.stdout.(mcpCapture)) != 2 || posts.Load() != 2 {
			t.Fatal("concurrent requests did not drain")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("requests did not run concurrently and drain at EOF")
	}
}
