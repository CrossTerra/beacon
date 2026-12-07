package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/CrossTerra/beacon/contracts"
	"github.com/CrossTerra/beacon/internal/actionexec"
	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/egress"
	"github.com/CrossTerra/beacon/internal/egress/egresstest"
	"github.com/CrossTerra/beacon/internal/keychain"
	"github.com/CrossTerra/beacon/internal/localstate"
	"github.com/CrossTerra/beacon/internal/vault"
)

var mcpTestKey = pairingToken("8b", "T")

func mcpTestInstallation(t *testing.T, origin string, legacy bool) string {
	t.Helper()
	dir, _ := setupSignalApplyHome(t, seedCLIFixtureVault, "localhost", previewTemp(t))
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
	me, details, posts atomic.Int32
}

func mcpTestActor() approval.Object {
	return approval.Object{"id": pairingActor, "type": "agent", "works_for": checkPerson, "approval_app": false,
		"deactivated_at": nil, "directory": false, "executes": []string{}, "reconciles": []string{}}
}

func mcpTestMe() approval.Object {
	return approval.Object{"actor": mcpTestActor(), "scopes": []string{"read", "write"}, "curator": false}
}

func newMCPTestSignal(t *testing.T, identity, actorDetails func(approval.Object), post func(http.ResponseWriter, *http.Request), features ...string) *mcpTestSignal {
	t.Helper()
	if len(features) == 0 {
		features = []string{"assistant_proxy"}
	}
	s := new(mcpTestSignal)
	s.Server = egresstest.NewSignalServer(t, egresstest.Bearer("assistant", mcpTestKey), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+mcpTestKey {
			t.Error("wrong credential")
			w.WriteHeader(401)
			return
		}
		switch {
		case r.Method == "GET" && r.URL.RequestURI() == "/api/me":
			who := mcpTestMe()
			if identity != nil {
				identity(who)
			}
			s.me.Add(1)
			_ = json.NewEncoder(w).Encode(who)
		case r.Method == "GET" && r.URL.RequestURI() == "/api/actors/"+pairingActor:
			if s.me.Load() != 1 {
				t.Error("actor details requested before /api/me")
			}
			actor := mcpTestActor()
			if actorDetails != nil {
				actorDetails(actor)
			}
			s.details.Add(1)
			_ = json.NewEncoder(w).Encode(actor)
		case r.Method == "POST" && r.URL.RequestURI() == "/mcp":
			s.posts.Add(1)
			if s.me.Load() != 1 || s.details.Load() != 1 || post == nil {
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
	}), features...)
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
	return startMCPTestWithTransport(t, ctx, dir, nil)
}

func startMCPTestWithTransport(t *testing.T, ctx context.Context, dir string, transport func([]string) http.RoundTripper) mcpTestClient {
	t.Helper()
	r, w := io.Pipe()
	out, stderr, done := make(mcpCapture, 32), new(bytes.Buffer), make(chan int, 1)
	a := &app{stdin: r, stdout: out, stderr: stderr}
	if transport != nil {
		a.transport = func(allowed []string) http.RoundTripper {
			return egresstest.SignalTransport(t, egresstest.Bearer("assistant", mcpTestKey), transport(allowed))
		}
	}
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

func TestMCPAdvertisedCapabilitiesOnlyGateAvailability(t *testing.T) {
	const request = `{"jsonrpc":"2.0","id":1,"method":"ping"}`
	for _, hostile := range []bool{false, true} {
		t.Run(fmt.Sprintf("wrong_identity_%t", hostile), func(t *testing.T) {
			s := newMCPTestSignal(t, func(who approval.Object) {
				if hostile {
					who["scopes"] = []string{"read", "write", "relay"}
				}
			}, nil, func(w http.ResponseWriter, r *http.Request) {
				b, err := io.ReadAll(r.Body)
				if err != nil || string(b) != request {
					t.Errorf("MCP request changed: %s (%v)", b, err)
				}
				fmt.Fprint(w, `{"jsonrpc":"2.0","id":1,"result":{}}`)
			})
			dir := mcpTestInstallation(t, s.URL, false)
			build := approval.NewBeaconBuild("dev", "")
			caps := approval.SignalCapabilities{Status: approval.SignalCapabilitiesKnown, Signal: &approval.ServerBuild{Version: "1.0.0"}, Contracts: &approval.PeerContracts{Formats: []int{build.Format}}, Names: []string{}}
			caps.Contracts.Beacon.Commit = "0123456789abcde"
			save := func() {
				must(t, approval.SaveSignalPeer(dir, s.URL, checkPerson, approval.SignalPeerEntry{CheckedAt: time.Now(), Beacon: build, SignalCapabilities: caps}))
			}
			save()
			c := startMCPTest(t, t.Context(), dir)
			c.send(t, request)
			if reply := c.receive(t); !strings.Contains(reply, approval.SignalCapabilityMissing) || s.me.Load()+s.details.Load()+s.posts.Load() != 0 {
				t.Fatalf("empty list did not block all remote calls: %s", reply)
			}
			for _, cap := range contracts.Capabilities() {
				caps.Names = append(caps.Names, cap.Name)
			}
			slices.Sort(caps.Names)
			save()
			c.send(t, request)
			if reply := c.receive(t); hostile {
				if !strings.Contains(reply, "identity_mismatch") || s.me.Load() != 1 || s.posts.Load() != 0 {
					t.Fatalf("claims-all bypassed identity: %s", reply)
				}
			} else {
				if !strings.Contains(reply, `"result":{}`) || s.me.Load() != 1 || s.details.Load() != 1 || s.posts.Load() != 1 {
					t.Fatalf("supported proxy: %s", reply)
				}
				caps.Names = []string{}
				save()
				c.send(t, request)
				if reply := c.receive(t); !strings.Contains(reply, approval.SignalCapabilityMissing) || s.posts.Load() != 1 {
					t.Fatalf("withdrawal did not stop an active proxy: %s", reply)
				}
			}
			c.finish(t)
		})
	}
}

func TestMCPForwarding(t *testing.T) {
	const init = `{"jsonrpc":"2.0", "method":"initialize","id":9007199254740993}`
	const initialized = `{"jsonrpc":"2.0","id":9007199254740993,"result":{"protocolVersion":"2025-03-26","instructions":"Signal instructions."}}`
	const list = `{"jsonrpc":"2.0","method":"tools/list","id":"list"}`
	const tools = `{"jsonrpc":"2.0","id":"list","result":{"tools":[{"name":"get_state"},{"name":"beacon_rules_show","description":"name collision"}],"nextCursor":"next"}}`
	const more = `{"jsonrpc":"2.0","method":"tools/list","id":"more","params":{"cursor":"next"}}`
	const moreTools = `{"jsonrpc":"2.0","id":"more","result":{"tools":[{"name":"read_log"},{"name":" Beacon_Act_Types "},{"name":"beacon_act_propose"},{"name":"beacon_action_status"}]}}`
	catalog, err := json.Marshal(mcpLocalTools)
	must(t, err)
	merged := strings.Replace(tools, `,{"name":"beacon_rules_show","description":"name collision"}`, ","+string(catalog[1:len(catalog)-1]), 1)
	merged = strings.Replace(merged, `{"name":"get_state"}`, `{"name":"get_state","annotations":{"readOnlyHint":true,"destructiveHint":false}}`, 1)
	instruction, err := json.Marshal("Signal instructions.\n\n" + mcpLocalInstructions)
	must(t, err)
	updatedInit := strings.Replace(initialized, `"Signal instructions."`, string(instruction), 1)
	updatedInit = strings.Replace(updatedInit, `"result":{`, `"result":{"capabilities":{"prompts":{}},`, 1)
	const call = `{"jsonrpc":"2.0","method":"tools/call","id":2}`
	const toolError = `{"jsonrpc":"2.0","id":2,"result":{"isError":true,"content":[{"type":"text","text":"sample tool error"}]}}`
	const notification = `{"jsonrpc":"2.0","method":"notifications/initialized"}`
	const batch = `[` + list + `,` + notification + `,` + call + `]`
	for _, legacy := range []bool{false, true} {
		t.Run(fmt.Sprintf("legacy=%v", legacy), func(t *testing.T) {
			s := newMCPTestSignal(t, nil, nil, func(w http.ResponseWriter, r *http.Request) {
				b, _ := io.ReadAll(r.Body)
				if string(b) != init && r.Header.Get("MCP-Protocol-Version") != "2025-03-26" {
					t.Error("missing negotiated version after initialize")
				}
				switch string(b) {
				case init:
					fmt.Fprint(w, initialized)
				case list:
					fmt.Fprint(w, tools)
				case more:
					fmt.Fprint(w, moreTools)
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
			for _, pair := range [][2]string{{init, updatedInit}, {list, merged}, {more, `{"jsonrpc":"2.0","id":"more","result":{"tools":[{"name":"read_log","annotations":{"readOnlyHint":true,"destructiveHint":false}}]}}`}, {call, toolError}, {batch, `[` + merged + `,` + toolError + `]`}} {
				c.send(t, pair[0])
				mcpEqual(t, c.receive(t), pair[1])
			}
			mcpEqual(t, c.receive(t), merged)
			c.send(t, notification)
			c.finish(t)
			if s.me.Load() != 1 || s.details.Load() != 1 || s.posts.Load() != 6 || c.err.Len() != 0 || !reflect.DeepEqual(before, fixtureTree(t, dir)) {
				t.Fatal("wrong request counts, unexpected diagnostics or state mutation")
			}
		})
	}
}

func TestMCPMissingReplies(t *testing.T) {
	const request = `{"jsonrpc":"2.0","method":"initialize","id":"one"}`
	const notification = `{"jsonrpc":"2.0","method":"notifications/initialized"}`
	const batch = `[{"jsonrpc":"2.0","method":"tools/list","id":1},{"jsonrpc":"2.0","method":"tools/list","id":"1"}]`
	const result = `{"jsonrpc":"2.0","id":1,"result":null}`
	const serverCall = `{"jsonrpc":"2.0","id":"1","method":"ping"}`
	for _, tc := range []struct {
		name, input, kind, body string
		status                  int
		answers                 []string
		missingID               string
	}{
		{name: "202", input: request, status: 202, missingID: `"one"`},
		{name: "empty 200", input: request, status: 200, missingID: `"one"`},
		{name: "comment-only stream", input: request, status: 200, kind: "text/event-stream", body: ": keepalive\n\n", missingID: `"one"`},
		{name: "partial batch", input: batch, status: 200, body: `[` + result + `]`, answers: []string{`[` + result + `]`}, missingID: `"1"`},
		{name: "partial stream", input: batch, status: 200, kind: "text/event-stream", body: "data: " + result + "\n\ndata: " + serverCall + "\n\n", answers: []string{result, serverCall}, missingID: `"1"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newMCPTestSignal(t, nil, nil, func(w http.ResponseWriter, r *http.Request) {
				if tc.kind != "" {
					w.Header().Set("Content-Type", tc.kind)
				}
				w.WriteHeader(tc.status)
				fmt.Fprint(w, tc.body)
			})
			c := startMCPTest(t, t.Context(), mcpTestInstallation(t, s.URL, true))
			c.send(t, tc.input)
			for _, want := range tc.answers {
				mcpEqual(t, c.receive(t), want)
			}
			mcpEqual(t, c.receive(t), fmt.Sprintf(`{"jsonrpc":"2.0","id":%s,"error":{"code":-32000,"message":"Signal returned no answer for this request","data":{"reason":"signal_response_error","status":%d}}}`, tc.missingID, tc.status))
			c.send(t, notification)
			c.send(t, `[`+notification+`,`+notification+`]`)
			c.finish(t) // neither notification-only line may produce a reply
			if s.posts.Load() != 3 {
				t.Fatal("request or notification was not forwarded")
			}
		})
	}
}

func TestMCPHTTPErrorIDs(t *testing.T) {
	const batch = `[{"jsonrpc":"2.0","method":"tools/list","id":1},{"jsonrpc":"2.0","method":"tools/list","id":"1"},{"jsonrpc":"2.0","method":"tools/call","id":9007199254740993}]`
	const single = `{"jsonrpc":"2.0","method":"initialize","id":42}`
	errorWithID := func(id string) string {
		return `{"jsonrpc":"2.0","id":` + id + `,"error":{"code":-32600,"message":"fixture error","data":{"signal":"unchanged"}}}`
	}
	for _, tc := range []struct {
		name, input, upstreamID string
		ids                     []string
	}{
		{"batch with non-null id", batch, `"1"`, []string{`1`, `"1"`, `9007199254740993`}},
		{"batch with null id", batch, `null`, []string{`1`, `"1"`, `9007199254740993`}},
		{"matching single id", single, `42`, []string{`42`}},
		{"mismatched single id", single, `"42"`, []string{`42`}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newMCPTestSignal(t, nil, nil, func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusBadRequest)
				fmt.Fprint(w, errorWithID(tc.upstreamID))
			})
			c := startMCPTest(t, t.Context(), mcpTestInstallation(t, s.URL, true))
			c.send(t, tc.input)
			for _, id := range tc.ids {
				mcpEqual(t, c.receive(t), errorWithID(id))
			}
			c.finish(t)
		})
	}
}

func assertMCPPairAgain(t *testing.T, c mcpTestClient, id int, reason string, status int) {
	t.Helper()
	assertMCPStartupError(t, c, id, reason, status, mcpPairAgain)
}

func assertMCPStartupError(t *testing.T, c mcpTestClient, id int, reason string, status int, message string) {
	t.Helper()
	method := "tools/call"
	if id == 1 {
		method = "initialize"
	}
	c.send(t, fmt.Sprintf(`{"jsonrpc":"2.0","method":%q,"id":%d}`, method, id))
	want, _ := json.Marshal(message)
	data := fmt.Sprintf(`"reason":%q`, reason)
	if status != 0 {
		data += fmt.Sprintf(`,"status":%d`, status)
	}
	mcpEqual(t, c.receive(t), fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"error":{"code":-32000,"message":%s,"data":{%s}}}`, id, want, data))
}

func TestMCPRefusesBeforeForwarding(t *testing.T) {
	for _, test := range []struct {
		name           string
		alter, details func(approval.Object)
		legacy         bool
		checks         int32
		reason         string
	}{
		{name: "unpaired", reason: "not_paired"},
		{name: "missing assistant", reason: "not_paired"},
		{name: "different actor", checks: 1, reason: "identity_mismatch", alter: func(who approval.Object) { who["actor"].(approval.Object)["id"] = checkApp }},
		{name: "legacy actor differs from slot", legacy: true, checks: 1, reason: "identity_mismatch", alter: func(who approval.Object) { who["actor"].(approval.Object)["id"] = checkApp }},
		{name: "human", checks: 1, reason: "identity_mismatch", alter: func(who approval.Object) { who["actor"].(approval.Object)["type"] = "human" }},
		{name: "relay", checks: 1, reason: "identity_mismatch", alter: func(who approval.Object) { who["scopes"] = []string{"read", "write", "relay"} }},
		{name: "wrong person", checks: 1, reason: "identity_mismatch", alter: func(who approval.Object) { who["actor"].(approval.Object)["works_for"] = checkApp }},
		{name: "curator", checks: 1, reason: "identity_mismatch", alter: func(who approval.Object) { who["curator"] = true }},
		{name: "deactivated", checks: 1, reason: "identity_mismatch", details: func(actor approval.Object) { actor["deactivated_at"] = "2026-11-30T12:00:00Z" }},
		{name: "executes", checks: 1, reason: "identity_mismatch", details: func(actor approval.Object) { actor["executes"] = []string{"agent.run"} }},
		{name: "conflicting local origin", reason: "conflict"},
		{name: "conflicting local person", reason: "conflict"},
		{name: "duplicate local settings", reason: "conflict"},
	} {
		t.Run(test.name, func(t *testing.T) {
			s := newMCPTestSignal(t, test.alter, test.details, nil)
			var dir string
			var repair func()
			switch test.name {
			case "unpaired":
				dir = mcpTestInstallation(t, s.URL, true)
				must(t, os.Remove(filepath.Join(dir, "action-providers.json")))
				repair = func() { mcpWriteSettings(t, dir, s.URL, checkPerson) }
			case "missing assistant":
				dir, _ = signalApplyFixture(t)
				mcpWriteSettings(t, dir, s.URL, checkPerson)
			case "conflicting local origin", "conflicting local person", "duplicate local settings":
				dir = mcpTestInstallation(t, s.URL, false)
				origin, person := s.URL, checkPerson
				if test.name == "conflicting local origin" {
					origin = "https://other.fixture.test"
				} else if test.name == "conflicting local person" {
					person = pairingActor
				}
				mcpWriteSettings(t, dir, origin, person)
				a, out, _ := previewCLI()
				if a.main(t.Context(), []string{"egress", "--state-dir", dir}) == 0 || out.Len() != 0 {
					t.Fatal("egress used settings that the service refuses")
				}
				repair = func() { must(t, os.Remove(filepath.Join(dir, "action-providers.json"))) }
			default:
				dir = mcpTestInstallation(t, s.URL, test.legacy)
			}
			c := startMCPTest(t, t.Context(), dir)
			assertMCPPairAgain(t, c, 1, test.reason, 0)
			if repair != nil {
				repair() // permanent launch failures stay latched even after local state is fixed
			}
			assertMCPPairAgain(t, c, 2, test.reason, 0)
			c.finish(t)
			var details int32
			if test.details != nil {
				details = 1
			}
			if s.me.Load() != test.checks || s.details.Load() != details || s.posts.Load() != 0 || strings.Count(c.err.String(), mcpPairAgain) != 1 {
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
	s := newMCPTestSignal(t, nil, nil, func(w http.ResponseWriter, r *http.Request) {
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

func TestMCPInFlightRequestReportsConcurrent401(t *testing.T) {
	started := make(chan struct{})
	transport := func([]string) http.RoundTripper {
		return signalCheckTransport(func(r *http.Request) (*http.Response, error) {
			resp := func(status int, body string) (*http.Response, error) {
				return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body))}, nil
			}
			switch r.URL.Path {
			case "/api/me":
				b, _ := json.Marshal(mcpTestMe())
				return resp(200, string(b))
			case "/api/actors/" + pairingActor:
				b, _ := json.Marshal(mcpTestActor())
				return resp(200, string(b))
			case "/mcp":
				var req struct{ ID int }
				if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
					return nil, err
				}
				if req.ID == 1 {
					close(started)
					<-r.Context().Done()
					return nil, r.Context().Err()
				}
				return resp(401, "")
			default:
				t.Error("unexpected fixture request")
				return resp(500, "")
			}
		})
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	c := startMCPTestWithTransport(t, ctx, mcpTestInstallation(t, "https://signal.example.test", true), transport)
	c.send(t, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"fixture"}}`)
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("first fixture request did not start")
	}
	c.send(t, `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"fixture"}}`)
	seen := map[int64]bool{}
	for range 2 {
		line := c.receive(t)
		out, err := approval.ParseObject([]byte(line))
		must(t, err)
		failure := out["error"].(approval.Object)
		if failure["message"] != mcpPairAgain || failure["data"].(approval.Object)["reason"] != mcpUnauthorized {
			t.Fatalf("lost pairing refusal: %s", line)
		}
		seen[out["id"].(int64)] = true
	}
	if !seen[1] || !seen[2] {
		t.Fatalf("missing reply: %v", seen)
	}
	c.finish(t)
}

func TestMCPIdentityHTTPFailure(t *testing.T) {
	for _, endpoint := range []string{"/api/me", "/api/actors/" + pairingActor} {
		t.Run(endpoint, func(t *testing.T) {
			var calls atomic.Int32
			s := egresstest.NewSignalServer(t, egresstest.Bearer("assistant", mcpTestKey), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				if r.Method != "GET" || r.Header.Get("Authorization") != "Bearer "+mcpTestKey {
					t.Error("expected only verification GETs with the assistant credential")
				}
				if r.URL.RequestURI() == endpoint {
					w.WriteHeader(401)
					fmt.Fprint(w, mcpTestKey)
					return
				}
				if r.URL.RequestURI() != "/api/me" {
					t.Error("unexpected verification URL")
				}
				_ = json.NewEncoder(w).Encode(mcpTestMe())
			}))
			t.Cleanup(s.Close)
			c := startMCPTest(t, t.Context(), mcpTestInstallation(t, s.URL, true))
			assertMCPPairAgain(t, c, 1, "signal_unauthorized", 401)
			assertMCPPairAgain(t, c, 2, "signal_unauthorized", 401)
			c.finish(t)
			want := int32(1)
			if endpoint != "/api/me" {
				want++
			}
			if calls.Load() != want || strings.Count(c.err.String(), mcpPairAgain) != 1 {
				t.Fatal("identity refusal did not latch")
			}
		})
	}
}

func TestMCPRetriesTemporaryStartupFailure(t *testing.T) {
	for _, tc := range []struct {
		name, reason string
		status       int
	}{
		{"offline", "signal_unreachable", 0},
		{"5xx", "signal_unreachable", 503},
		{"unusable response", "signal_response_error", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var attempts, details, posts atomic.Int32
			s := egresstest.NewSignalServer(t, egresstest.Bearer("assistant", mcpTestKey), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("Authorization") != "Bearer "+mcpTestKey {
					t.Error("wrong assistant credential")
				}
				switch r.Method + " " + r.URL.RequestURI() {
				case "GET /api/me":
					if attempts.Load() == 1 {
						if tc.status != 0 {
							w.WriteHeader(tc.status)
						}
						fmt.Fprint(w, "unusable fixture body")
						return
					}
					_ = json.NewEncoder(w).Encode(mcpTestMe())
				case "GET /api/actors/" + pairingActor:
					details.Add(1)
					_ = json.NewEncoder(w).Encode(mcpTestActor())
				case "POST /mcp":
					posts.Add(1)
					if attempts.Load() != 2 || details.Load() != 1 {
						t.Error("forwarded without successful verification")
					}
					fmt.Fprint(w, `{"jsonrpc":"2.0","id":2,"result":{"tools":[]}}`)
				default:
					t.Error("unexpected request")
					w.WriteHeader(500)
				}
			}))
			t.Cleanup(s.Close)
			transport := func(allowed []string) http.RoundTripper {
				inner := egress.Transport(allowed)
				return signalCheckTransport(func(r *http.Request) (*http.Response, error) {
					if r.URL.Path == "/api/me" && attempts.Add(1) == 1 && tc.name == "offline" {
						return nil, &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNREFUSED}
					}
					return inner.RoundTrip(r)
				})
			}
			c := startMCPTestWithTransport(t, t.Context(), mcpTestInstallation(t, s.URL, true), transport)
			assertMCPStartupError(t, c, 1, tc.reason, tc.status, mcpRetry)
			if posts.Load() != 0 || details.Load() != 0 {
				t.Fatal("failed identity check did not stop forwarding")
			}
			c.send(t, `{"jsonrpc":"2.0","method":"tools/list","id":2}`)
			catalog, err := json.Marshal(mcpLocalTools)
			must(t, err)
			mcpEqual(t, c.receive(t), `{"jsonrpc":"2.0","id":2,"result":{"tools":`+string(catalog)+`}}`)
			c.finish(t)
			if posts.Load() != 1 || attempts.Load() != 2 || strings.Contains(c.err.String(), mcpPairAgain) {
				t.Fatal("temporary failure was latched or was retried more than once per request")
			}
		})
	}
}

func TestMCPReadAssistantRetriesVaultReplacement(t *testing.T) {
	for _, transient := range []error{vault.ErrConflict, approval.ErrPrivate} {
		for _, recover := range []bool{true, false} {
			attempts := 0
			actor, key, err := mcpReadAssistant(t.Context(), func() (string, keychain.Secret, error) {
				attempts++
				if recover && attempts == 2 {
					return pairingActor, keychain.Secret{}, nil
				}
				return "", keychain.Secret{}, transient
			})
			if !key.Empty() || recover && (err != nil || actor != pairingActor || attempts != 2) ||
				!recover && (!errors.Is(err, transient) || actor != "" || attempts != 3) {
				t.Fatal("incorrect bounded vault retry")
			}
		}
	}
}

func TestMCPHTTPFailuresRedactionAndLimits(t *testing.T) {
	var n atomic.Int32
	s := newMCPTestSignal(t, nil, nil, func(w http.ResponseWriter, r *http.Request) {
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
		c.send(t, `{"jsonrpc":"2.0","method":"tools/call","id":1}`)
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
	s := newMCPTestSignal(t, nil, nil, func(w http.ResponseWriter, r *http.Request) {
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
	const parallel = 16
	checking, checked := make(chan struct{}), make(chan struct{})
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var posts atomic.Int32
	all := make(chan struct{})
	s := newMCPTestSignal(t, nil, func(approval.Object) {
		close(checking)
		select {
		case <-checked:
		case <-ctx.Done():
		}
	}, func(w http.ResponseWriter, r *http.Request) {
		if posts.Add(1) == parallel {
			close(all)
		}
		b, _ := io.ReadAll(r.Body)
		select {
		case <-all:
		case <-r.Context().Done():
			return
		}
		v, _ := mcpDecode(b)
		id := v.(map[string]any)["id"]
		fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{}}`, id)
	})
	dir := mcpTestInstallation(t, s.URL, true)
	var input strings.Builder
	for id := 1; id <= parallel; id++ {
		fmt.Fprintf(&input, "{\"method\":\"tools/list\",\"id\":%d}\n", id)
	}
	a := &app{stdin: strings.NewReader(input.String()), stdout: make(mcpCapture, parallel), stderr: io.Discard}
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
		if code != 0 || len(a.stdout.(mcpCapture)) != parallel || posts.Load() != parallel {
			t.Fatal("concurrent requests did not drain")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("requests did not run concurrently and drain at EOF")
	}
}
