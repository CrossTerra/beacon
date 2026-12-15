package main

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/CrossTerra/beacon/internal/actionexec"
	"github.com/CrossTerra/beacon/internal/actsocket"
	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/egress/egresstest"
	"github.com/CrossTerra/beacon/internal/localstate"
)

func sessionMachineFixture(t *testing.T) *actionexec.RunSettings {
	t.Helper()
	dir := t.TempDir()
	return &actionexec.RunSettings{
		Opencode: "/fixture/opencode", Models: []string{"fixture/model"},
		Checkouts: []actionexec.Checkout{{Name: "fixture", Path: dir, Worktrees: dir + "-worktrees"}},
	}
}

const sessionInit = `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","clientInfo":{"name":"Fixture Client"}}}`
const sessionInitReply = `{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-06-18","capabilities":{"tools":{}},"serverInfo":{"name":"Signal","version":"fixture"}}}`
const sessionCall = `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"start_session","arguments":{"client":"claim","shell":false,"tools":["gh","acli"]}}}`

func sessionToolReply(t *testing.T, c mcpTestClient) (approval.Object, string) {
	t.Helper()
	reply, err := approval.ParseObject([]byte(c.receive(t)))
	must(t, err)
	result := reply["result"].(approval.Object)
	text := result["content"].([]any)[0].(approval.Object)["text"].(string)
	answer, err := approval.ParseObject([]byte(text))
	must(t, err)
	return answer, text
}

func sessionTestSocket(t *testing.T, dir string, opts actsocket.Options) *approval.Journal {
	t.Helper()
	origin, err := localstate.Load(dir)
	must(t, err)
	opts.Origin = origin
	opts.Now = func() time.Time { return signalSetupTime }
	journal, err := approval.OpenJournal(dir, opts.Now(), "")
	must(t, err)
	t.Cleanup(func() { must(t, journal.Close()) })
	socket, err := actsocket.Listen(dir, journal, opts)
	must(t, err)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- socket.Serve(ctx) }()
	t.Cleanup(func() { cancel(); must(t, <-done) })
	return journal
}

func hasSessionStartInstruction(line string) bool {
	return strings.Contains(line, `"instructions":`+strings.TrimSuffix(strconv.Quote(mcpStartInstruction), `"`))
}

func sessionFixtureReply(name string) string {
	switch name {
	case "get_playbook":
		return sessionJSON(sessionFixturePlaybook("# Released core\n", nil))
	case "get_routine":
		return sessionJSON(sessionFixtureRoutine("Read your asks.", false))
	case "get_instructions":
		return `{"person":{"handle":"fixture"},"instructions":[{"category":"voice","text":"Be concise"}],"proposals":[{"text":"omit this"}]}`
	case "search":
		return `{"data":[{"event":{"id":"evt_fixture","body_preview":"omit this"},"thread":{"title":"Review"}}]}`
	case "get_queue":
		return `{"data":[{"thread":{"id":"thr_fixture"},"triage":{"priority":"P1","draft":"omit this","sealed":{"metadata":{"text":"omit this"}}}}]}`
	case "get_project":
		return `{"data":[{"slug":"project-a","title":"Review launch notes","status":"active","next_action":"omit this","ball":"them"},{"slug":"project-b","status":"done"}]}`
	default:
		return ""
	}
}

func TestMCPStartSession(t *testing.T) {
	settings := sessionMachineFixture(t)
	wantTools := egresstest.SignalSessionTools(t, "fixture")
	gotCalls := make(chan string, 16)
	s := newMCPTestSignal(t, nil, nil, func(w http.ResponseWriter, r *http.Request) {
		var request struct {
			ID     any
			Method string
			Params struct {
				Name      string
				Arguments map[string]any
			}
		}
		if json.NewDecoder(r.Body).Decode(&request) != nil {
			t.Error("bad fixture request")
			return
		}
		if request.Method == "initialize" {
			fmt.Fprint(w, sessionInitReply)
			return
		}
		name, args := request.Params.Name, request.Params.Arguments
		gotCalls <- name
		if request.Method != "tools/call" || r.Header.Get("MCP-Protocol-Version") != "2025-06-18" || args["client"] != nil {
			t.Error("wrong forwarded call")
		}
		wantArgs := wantTools[name]
		if name == "get_routine" {
			if args["name"] != "find-work" {
				sessionWriteReply(w, request.ID, `{"status":404,"error":{"code":"not_found"}}`, true)
				return
			}
			wantArgs = map[string]any{"name": "find-work", "release": float64(1)}
		}
		if wantArgs == nil || !reflect.DeepEqual(args, wantArgs) || sessionFixtureReply(name) == "" {
			t.Errorf("unexpected read: %s %v", name, args)
		}
		sessionWriteReply(w, request.ID, sessionFixtureReply(name), false)
	}, "start_session", "get_routine")
	dir := mcpTestInstallation(t, s.URL, true)
	sessionTestSocket(t, dir, actsocket.Options{Enabled: []approval.Action{approval.Run, approval.Rules, approval.GmailSend, approval.PRCreate}})
	b, err := json.Marshal(settings)
	must(t, err)
	must(t, os.WriteFile(filepath.Join(dir, "agent-runs.json"), b, 0600))
	c := startMCPTest(t, t.Context(), dir)
	c.send(t, sessionInit)
	if line := c.receive(t); !hasSessionStartInstruction(line) {
		t.Fatalf("missing personal guidance: %s", line)
	}
	c.send(t, sessionCall)
	answer, text := sessionToolReply(t, c)
	for _, want := range []string{"Released core", fixtureOrgManifest, "Find work", "Be concise", "evt_fixture", "thr_fixture", "Review launch notes", "Fixture Client", "fixture/model", `"tools":["gh","acli"]`, `"shell":false`, `"reported_client":"claim"`, `"worktrees":`} {
		if !strings.Contains(text, want) {
			t.Errorf("missing %q: %s", want, text)
		}
	}
	for _, excluded := range []string{"omit this", "project-b", "symlink", "/fixture/opencode"} {
		if strings.Contains(text, excluded) {
			t.Errorf("unexpected %q in summary", excluded)
		}
	}
	machine := answer["machine"].(approval.Object)
	if runs := answer["now"].(approval.Object)["runs"]; !reflect.DeepEqual(runs, approval.Object{"items": []any{}}) {
		t.Fatalf("runs did not come from the empty local journal: %v", runs)
	}
	if len(gotCalls) != len(wantTools) || !reflect.DeepEqual(machine["handler_types"], []any{"agent.run", "beacon.rules", "gmail.send", "github.pr.create"}) {
		t.Fatal("missing Signal reads or live handler inventory")
	}
	seen := map[string]bool{}
	for range len(wantTools) {
		name := <-gotCalls
		if seen[name] || wantTools[name] == nil {
			t.Fatalf("unexpected or duplicate start_session read: %s", name)
		}
		seen[name] = true
	}
	assertSessionProvenance(t, answer["playbook"].(approval.Object), "signal", fixtureOrgManifest)
	c.send(t, `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"get_routine","arguments":{"name":"find-work"}}}`)
	routine, _ := sessionToolReply(t, c)
	if routine["manifest_sha256"] != fixtureOrgManifest || !strings.Contains(routine["text"].(string), "Read your asks.") {
		t.Fatalf("wrong routine: %v", routine)
	}
	for _, name := range []string{"../core", `/core`, `nested\file`, "symlink", "unknown"} {
		c.send(t, fmt.Sprintf(`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"get_routine","arguments":{"name":%q}}}`, name))
		routine, _ := sessionToolReply(t, c)
		want := "invalid_routine_name"
		if name == "symlink" || name == "unknown" {
			want = "routine_unavailable"
		}
		if routine["error"] != want {
			t.Errorf("%s: %v", name, routine)
		}
	}
	c.finish(t)
}

func TestMCPStartSessionOffline(t *testing.T) {
	dir, _, _ := mcpActFixture(t, actsocket.Options{})
	c := startMCPTestWithTransport(t, t.Context(), dir, func([]string) http.RoundTripper {
		t.Error("unpaired session unexpectedly configured a Signal transport")
		return nil
	})
	c.send(t, sessionInit)
	_ = c.receive(t)
	c.send(t, sessionCall)
	out, text := sessionToolReply(t, c)
	if out["playbook"].(approval.Object)["status"] != "playbook_unavailable" {
		t.Fatalf("missing offline markers: %s", text)
	}
	for _, key := range []string{"playbook_fyis", "beacon", "open_asks", "queue", "projects"} {
		section := out["now"].(approval.Object)[key].(approval.Object)
		if section["status"] != "unavailable" || section["reason"] != "not_paired" {
			t.Errorf("%s did not report missing pairing: %v", key, section)
		}
	}
	if runs := out["now"].(approval.Object)["runs"]; !reflect.DeepEqual(runs, approval.Object{"items": []any{}}) {
		t.Errorf("local runs need no pairing: %v", runs)
	}
	c.send(t, mcpRulesRequest(t, mcpGetRoutine, approval.Object{"name": "find-work"}))
	if result, _ := sessionToolReply(t, c); result["error"] != "playbook_unavailable" {
		t.Fatalf("missing playbook error: %v", result)
	}
	c.send(t, mcpRulesRequest(t, mcpStartSession, approval.Object{"shell": "no"}))
	if result, _ := sessionToolReply(t, c); result["error"] != "invalid" {
		t.Fatalf("accepted invalid capability report: %v", result)
	}
	c.finish(t)
}

func TestMCPStartSessionPreservesWithdrawnAssistantCapability(t *testing.T) {
	s := newMCPTestSignal(t, nil, nil, func(w http.ResponseWriter, r *http.Request) {
		var req struct{ Method string }
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Method != "initialize" {
			t.Error("a session read escaped after withdrawal")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		fmt.Fprint(w, sessionInitReply)
	})
	dir := mcpTestInstallation(t, s.URL, true)
	sessionTestSocket(t, dir, actsocket.Options{})
	c := startMCPTest(t, t.Context(), dir)
	c.send(t, sessionInit)
	_ = c.receive(t) // warm the verified assistant connection before withdrawal
	if s.posts.Load() != 1 || s.details.Load() != 1 {
		t.Fatal("fixture did not warm the connection")
	}
	build := approval.NewBeaconBuild("dev", "")
	caps := approval.SignalCapabilities{
		Status: approval.SignalCapabilitiesKnown, Signal: &approval.ServerBuild{Version: "1.0.0"},
		Contracts: &approval.PeerContracts{Formats: []int{build.Format}},
		Names:     []string{"playbook.release_read", "playbook.routines", "session.personal_reads"},
	}
	caps.Contracts.Beacon.Commit = "0123456789abcde"
	must(t, approval.SaveSignalPeer(dir, s.URL, checkPerson, approval.SignalPeerEntry{CheckedAt: time.Now(), Beacon: build, SignalCapabilities: caps}))
	c.send(t, sessionCall)
	out, text := sessionToolReply(t, c)
	want := capabilityUnavailable("assistant.mcp")
	for _, name := range []string{"person", "playbook"} {
		if !reflect.DeepEqual(out[name], want) {
			t.Fatalf("%s lost the diagnostic: %s", name, text)
		}
	}
	now := out["now"].(approval.Object)
	for _, name := range []string{"open_asks", "queue", "projects"} {
		if !reflect.DeepEqual(now[name], want) {
			t.Fatalf("%s lost the diagnostic: %s", name, text)
		}
	}
	if !reflect.DeepEqual(now["runs"], approval.Object{"items": []any{}}) {
		t.Fatalf("local runs depended on Signal: %s", text)
	}
	if s.posts.Load() != 1 {
		t.Fatal("withdrawn capability still made a request")
	}
	c.finish(t)
}

func TestMCPStartSessionReportsMissingSectionsWithoutHidingSupportedPlaybook(t *testing.T) {
	s := newMCPTestSignal(t, nil, nil, func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID     any
			Params struct{ Name string }
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Params.Name != "get_playbook" {
			t.Error("session made a request for a missing capability")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		sessionWriteReply(w, req.ID, sessionFixtureReply("get_playbook"), false)
	}, "start_session")
	dir := mcpTestInstallation(t, s.URL, true)
	sessionTestSocket(t, dir, actsocket.Options{})
	build := approval.NewBeaconBuild("dev", "")
	caps := approval.SignalCapabilities{
		Status: approval.SignalCapabilitiesKnown, Signal: &approval.ServerBuild{Version: "1.0.0"},
		Contracts: &approval.PeerContracts{Formats: []int{build.Format}},
		Names:     []string{"assistant.mcp", "playbook.release_read"},
	}
	caps.Contracts.Beacon.Commit = "0123456789abcde"
	must(t, approval.SaveSignalPeer(dir, s.URL, checkPerson, approval.SignalPeerEntry{CheckedAt: time.Now(), Beacon: build, SignalCapabilities: caps}))
	c := startMCPTest(t, t.Context(), dir)
	c.send(t, sessionCall)
	out, text := sessionToolReply(t, c)
	if !strings.Contains(text, "Released core") || s.posts.Load() != 1 || s.details.Load() != 1 {
		t.Fatalf("supported playbook was lost: %s", text)
	}
	want := capabilityUnavailable("session.personal_reads")
	if !reflect.DeepEqual(out["person"], want) {
		t.Fatalf("person lost the diagnostic: %s", text)
	}
	now := out["now"].(approval.Object)
	for _, key := range []string{"open_asks", "queue", "projects"} {
		if !reflect.DeepEqual(now[key], want) {
			t.Fatalf("%s lost the diagnostic: %s", key, text)
		}
	}
	if !reflect.DeepEqual(now["playbook_fyis"], capabilityUnavailable("playbook.owner_queue")) {
		t.Fatalf("FYIs lost the diagnostic: %s", text)
	}
	c.finish(t)
}

func TestMCPStartSessionWithoutPersonalScope(t *testing.T) {
	for _, mode := range []string{"supervised", "unverified", "failing", "slow"} {
		t.Run(mode, func(t *testing.T) {
			s := newMCPTestSignal(t, nil, nil, func(w http.ResponseWriter, r *http.Request) {
				var req map[string]any
				_ = json.NewDecoder(r.Body).Decode(&req)
				if req["method"] == "tools/call" && req["params"].(map[string]any)["name"] == "get_playbook" {
					sessionWriteReply(w, req["id"], sessionFixtureReply("get_playbook"), false)
					return
				}
				if req["method"] != "initialize" {
					t.Error("playbook-only session read Signal work")
					w.WriteHeader(400)
					return
				}
				fmt.Fprint(w, sessionInitReply)
			})
			dir := mcpTestInstallation(t, s.URL, true)
			b, err := json.Marshal(sessionMachineFixture(t))
			must(t, err)
			must(t, os.WriteFile(filepath.Join(dir, "agent-runs.json"), b, 0600))
			var wantTypes any = approval.Object{"status": "unavailable"}
			switch mode {
			case "supervised":
				sessionTestSocket(t, dir, actsocket.Options{Enabled: []approval.Action{approval.Run, approval.Rules, approval.GmailSend, approval.PRCreate},
					Attribute: func(int) (string, error) { return mcpTestRun, nil }})
				wantTypes = []any{"agent.run", "github.pr.create"}
			case "failing":
				fakeSessionSocket(t, dir, 0, `{"error":"unavailable"}`)
			case "slow":
				fakeSessionSocket(t, dir, sessionScopeTimeout+500*time.Millisecond, `{"types":[],"supervised":false}`)
			}
			c := startMCPTest(t, t.Context(), dir)
			c.send(t, sessionInit)
			if line := c.receive(t); strings.Contains(line, "start_session") || !strings.Contains(line, mcpActionHelp) {
				t.Fatalf("wrong initialize instructions: %s", line)
			}
			c.send(t, sessionCall)
			out, text := sessionToolReply(t, c)
			if !strings.Contains(text, "Released core") || !strings.Contains(text, fixtureOrgManifest) || !reflect.DeepEqual(out["handler_types"], wantTypes) {
				t.Fatalf("wrong playbook-only response: %s", text)
			}
			for _, personal := range []string{"fixture/model", "Be concise", "Fixture Client", "service_running"} {
				if strings.Contains(text, personal) {
					t.Fatalf("withheld digest leaked %q: %s", personal, text)
				}
			}
			if mode == "supervised" {
				if len(out) != 2 {
					t.Fatalf("supervised run got more than the playbook and inventory: %s", text)
				}
			} else {
				scope := nowUnavailable("scope_unknown")
				if len(out) != 5 || !reflect.DeepEqual(out["person"], scope) || !reflect.DeepEqual(out["machine"], scope) || !reflect.DeepEqual(out["now"], scope) {
					t.Fatalf("unknown scope did not say why the digest is missing: %s", text)
				}
			}
			c.finish(t)
		})
	}
}

// fakeSessionSocket answers action-types after delay and refuses every other
// operation, so only the caller-scope probe can succeed.
func fakeSessionSocket(t *testing.T, dir string, delay time.Duration, types string) {
	t.Helper()
	run := filepath.Join(dir, "run")
	must(t, os.MkdirAll(run, 0o700))
	path := filepath.Join(run, "act.sock")
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	must(t, err)
	must(t, os.Chmod(path, 0o600))
	done := make(chan struct{})
	var conns sync.WaitGroup
	t.Cleanup(func() { close(done); _ = l.Close(); conns.Wait() })
	go func() {
		for {
			c, err := l.AcceptUnix()
			if err != nil {
				return
			}
			conns.Add(1)
			go func() {
				defer conns.Done()
				defer c.Close()
				line, err := bufio.NewReader(c).ReadBytes('\n')
				if err != nil {
					return
				}
				reply := `{"error":"unavailable"}`
				if strings.Contains(string(line), `"op":"action-types"`) {
					select {
					case <-time.After(delay):
					case <-done:
						return
					}
					reply = types
				}
				_, _ = io.WriteString(c, reply+"\n")
			}()
		}
	}()
}

func TestMCPStartSessionSlowScopeWithinDeadline(t *testing.T) {
	s := newMCPTestSignal(t, nil, nil, func(w http.ResponseWriter, r *http.Request) {
		var req map[string]any
		_ = json.NewDecoder(r.Body).Decode(&req)
		name, _ := req["params"].(map[string]any)["name"].(string)
		sessionWriteReply(w, req["id"], sessionFixtureReply(name), false)
	}, "start_session")
	dir := mcpTestInstallation(t, s.URL, true)
	fakeSessionSocket(t, dir, 1500*time.Millisecond, `{"types":[{"type":"agent.run"}],"supervised":false}`)
	c := startMCPTest(t, t.Context(), dir)
	c.send(t, sessionCall)
	out, text := sessionToolReply(t, c)
	person, _ := out["person"].(approval.Object)
	machine, _ := out["machine"].(approval.Object)
	now, _ := out["now"].(approval.Object)
	if person["status"] != nil || machine["status"] != nil || now["status"] != nil || !strings.Contains(text, "Be concise") ||
		!reflect.DeepEqual(machine["handler_types"], []any{"agent.run"}) || !reflect.DeepEqual(now["runs"], nowUnavailable("socket_error")) {
		t.Fatalf("a scope reply within two seconds did not give the full digest: %s", text)
	}
	c.finish(t)
}

func sessionWriteReply(w http.ResponseWriter, id any, text string, isError bool) {
	_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": id, "result": map[string]any{
		"isError": isError, "content": []any{map[string]any{"type": "text", "text": text}},
	}})
}

func TestMCPStartSessionPartialFailures(t *testing.T) {
	playbookCanceled := make(chan struct{}, 1)
	s := newMCPTestSignal(t, nil, nil, func(w http.ResponseWriter, r *http.Request) {
		var request map[string]any
		_ = json.NewDecoder(r.Body).Decode(&request)
		if request["method"] == "initialize" {
			fmt.Fprint(w, sessionInitReply)
			return
		}
		name := request["params"].(map[string]any)["name"]
		switch name {
		case "get_playbook":
			<-r.Context().Done() // a stalled playbook read must share the session deadline
			playbookCanceled <- struct{}{}
		case "get_instructions":
			w.Header().Set("Content-Type", "text/event-stream")
			b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": request["id"], "result": map[string]any{
				"content": []any{map[string]any{"type": "text", "text": sessionFixtureReply("get_instructions")}},
			}})
			fmt.Fprintf(w, "data: %s\n\n", b)
		case "search":
			w.WriteHeader(503)
		case "get_queue":
			sessionWriteReply(w, request["id"], "secret fixture error", true)
		case "get_project":
			sessionWriteReply(w, "wrong ID", sessionFixtureReply("get_project"), false)
		}
	})
	dir := mcpTestInstallation(t, s.URL, true)
	sessionTestSocket(t, dir, actsocket.Options{})
	c := startMCPTest(t, t.Context(), dir)
	c.send(t, sessionInit)
	_ = c.receive(t)
	c.send(t, sessionCall)
	out, text := sessionToolReply(t, c)
	if !strings.Contains(text, "Be concise") || strings.Contains(text, "secret fixture error") || out["playbook"].(approval.Object)["status"] != "playbook_unavailable" {
		t.Fatalf("wrong partial result: %s", text)
	}
	for key, reason := range map[string]string{"open_asks": "signal_unreachable", "queue": "invalid_reply", "projects": "invalid_reply"} {
		if got := out["now"].(approval.Object)[key]; !reflect.DeepEqual(got, nowUnavailable(reason)) {
			t.Errorf("%s: got %v, want %s", key, got, reason)
		}
	}
	select {
	case <-playbookCanceled:
	case <-time.After(5 * time.Second):
		t.Fatal("Signal did not see cancellation of the stalled playbook read")
	}
	c.finish(t)
}

func TestMCPStartSessionInstructionFailurePreservesOtherReads(t *testing.T) {
	reader := func(_ context.Context, name string, _ map[string]any) (map[string]any, mcpFailure) {
		if name == "get_instructions" {
			return nil, mcpFailure{reason: mcpResponseError, status: 403}
		}
		if name == "search" {
			t.Error("search ran without a confirmed person handle")
		}
		v, _ := mcpDecode([]byte(sessionFixtureReply(name)))
		return v.(map[string]any), mcpFailure{}
	}
	out := assembleSession(t.Context(), sessionRequest{signal: reader}, approval.Object{}, nil, nil, func() bool { return false })
	now := out["now"].(sessionNow)
	if out["person"].(approval.Object)["status"] != "unavailable" || !reflect.DeepEqual(now.OpenAsks, nowUnavailable("refused")) {
		t.Fatal("instruction and open ask reads should be unavailable")
	}
	for _, list := range []approval.Object{now.Queue, now.Projects} {
		if len(list["items"].([]approval.Object)) != 1 {
			t.Errorf("lost successful digest read: %v", list)
		}
	}
}

func TestMCPStartSessionLongVoiceInstruction(t *testing.T) {
	voice := strings.Repeat("Use plain language and keep replies concise. ", 30)
	out := sessionPerson(map[string]any{
		"person": map[string]any{"id": "act_fixture", "handle": "fixture", "name": "Fixture Person"},
		"instructions": []any{
			map[string]any{"category": "voice", "text": voice, "id": "evt_fixture"},
			map[string]any{"category": "workflow", "text": "Load the queue before prioritizing."},
		},
	}, sessionPersonBudget)
	if size := sessionSize(out); size > sessionPersonBudget || out["instructions_truncated"] != true {
		t.Fatalf("long voice instruction should be marked truncated within budget: %d bytes, %v", size, out)
	}
	items := out["instructions"].([]approval.Object)
	if len(items) != 2 || items[1]["text"] != "Load the queue before prioritizing." {
		t.Fatalf("long voice instruction crowded out a short one: %v", items)
	}
	prefix, _ := items[0]["text"].(string)
	if items[0]["category"] != "voice" || len(prefix) < 120 || prefix == voice || !strings.HasPrefix(voice, prefix) {
		t.Fatalf("voice instruction lost its useful prefix: %v", items[0])
	}
}

func TestMCPStartSessionCap(t *testing.T) {
	settings := sessionMachineFixture(t)
	playbook := fixturePlaybookReader(strings.Repeat("<🦉\n", 5000), nil, strings.Repeat("<🦉\n", 5000))
	for i := range 64 {
		settings.Models = append(settings.Models, fmt.Sprintf("fixture/model-%d#high", i))
		settings.Checkouts = append(settings.Checkouts, actionexec.Checkout{Name: fmt.Sprint(i), Path: strings.Repeat("a", 4000)})
	}
	escaped := strings.Repeat("<>&\x00\"\\\u2028", 200)
	reader := func(_ context.Context, name string, _ map[string]any) (map[string]any, mcpFailure) {
		switch name {
		case "search", "get_queue", "get_project":
			rows := make([]any, 30)
			key := "data"
			for i := range rows {
				id := fmt.Sprintf("fixture-reference-%02d", i)
				switch name {
				case "search":
					rows[i] = map[string]any{"event": map[string]any{"id": id, "title": escaped}}
				case "get_queue":
					rows[i] = map[string]any{"thread": map[string]any{"id": id, "title": escaped}}
				case "get_project":
					rows[i] = map[string]any{"slug": id, "status": "active", "title": escaped}
				}
			}
			return map[string]any{key: rows}, mcpFailure{}
		}
		v, _ := mcpDecode([]byte(sessionFixtureReply(name)))
		obj := v.(map[string]any)
		if name == "get_instructions" {
			obj["person"] = map[string]any{"id": escaped, "name": escaped, "handle": "fixture"}
			obj["instructions"] = []any{map[string]any{"text": escaped, "category": "voice", "id": escaped, "event_id": escaped,
				"scope": escaped, "said_at": escaped, "set_at": escaped}}
		}
		return obj, mcpFailure{}
	}
	machine, ok := sessionReported(approval.Object{"client": strings.Repeat("<", 120), "shell": false, "tools": []any{strings.Repeat("<", 120)}}, strings.Repeat("<", 120))
	if !ok {
		t.Fatal("valid capability report rejected")
	}
	health := fixtureCappedHealth(signalSetupTime)
	if sessionSize(health) > sessionHealthBudget || health["sources_truncated"] != true || health["stale"] != true || health["behind"] != true {
		t.Fatalf("capped health lost its aggregate facts or exceeded its budget: %v", health)
	}
	health["system"] = compactSystemStatus(signalObservation{version: strings.Repeat("v", 40), commit: strings.Repeat("a", 64),
		formats: []int{900, 901, 902, 903, 904, 905, 906, 907, 908, 909, 910, 911, 912, 913, 914, 915}, checkedAt: signalSetupTime})
	// The largest delivery and hold-queue reports also come out of the queue and project previews.
	health["record_delivery"] = approval.Object{"blocked": true, "type": "app.action." + strings.Repeat("x", 32),
		"action": string(approval.PRCreate), "since": signalSetupTime.Format(time.RFC3339)}
	held := approval.Object{"items": 999999}
	var heldRows []approval.Object
	for i := range 64 {
		heldRows = append(heldRows, approval.Object{"source": fmt.Sprintf("%s%02d", strings.Repeat("s", 62), i), "reason": "prefix_unconfirmed", "items": 99999})
	}
	sessionPutList(held, "by", heldRows, sessionHeldBudget, false)
	health["held"] = held
	health["approvals"] = approval.Object{"approval_window": approval.Object{"open": true, "not_after": signalSetupTime.Format(time.RFC3339)},
		"waiting_on_passkey": int64(999), "oldest_age_seconds": int64(86400)}
	var fyis = approval.Object{"review_url": approval.LocalOrigin + approval.ReleaseFYIPath}
	var rows []approval.Object
	for i := range 50 {
		rows = append(rows, approval.Object{"id": fmt.Sprintf("evt_01m6a6ft00e81840g2081040%02d", i), "title": fmt.Sprintf("org release %d", i+1)})
	}
	sessionPutList(fyis, "items", rows, sessionFYIBudget, true)
	runs := func(context.Context) approval.Object {
		// The longest checkout and model IDs the run schema accepts.
		rows := sessionRunFixtureRows(strings.Repeat("p", 80) + "/" + strings.Repeat("m", 120) + "#" + strings.Repeat("v", 32))
		for _, row := range rows {
			row["checkout"] = strings.Repeat("c", 64)
		}
		return approval.Object{"items": rows, "items_truncated": true}
	}
	loops := func(context.Context) approval.Object {
		rows := make([]approval.Object, sessionLoopsLimit)
		for i := range rows {
			rows[i] = approval.Object{"id": fmt.Sprintf("apr_01m6a6ft00e81840g2081040%02d", i), "pr": int64(1<<31 - 1), "phase": "merge_wait",
				"round": int64(20), "needs_you": true}
		}
		return approval.Object{"items": rows, "items_truncated": true}
	}
	result := assembleSession(t.Context(), sessionRequest{signal: reader, playbook: playbook, runs: runs, loops: loops,
		fyis: func(context.Context) approval.Object { return fyis }, health: func(context.Context) approval.Object { return health }}, machine, settings,
		[]string{"agent.run", "github.merge"}, func() bool { return false })
	b, err := json.Marshal(result)
	must(t, err)
	if len(b) > sessionLimit || !strings.Contains(string(b), `"core_truncated":true`) || !strings.Contains(string(b), `"instructions_truncated":true`) || !strings.Contains(string(b), `"handler_types":["agent.run","github.merge"]`) {
		t.Fatalf("bad capped response: %d bytes", len(b))
	}
	person := result["person"].(approval.Object)
	items := person["instructions"].([]approval.Object)
	if size := sessionSize(person); size > sessionPersonWideBudget || person["person_truncated"] != true || len(items) != 1 {
		t.Fatalf("escape-heavy person section did not fit: %d bytes, %v", size, person)
	}
	if prefix, _ := items[0]["text"].(string); len(prefix) < 16 || prefix == escaped || !strings.HasPrefix(escaped, prefix) {
		t.Fatalf("escape-heavy instruction lost its prefix: %v", items[0])
	}
	now := result["now"].(sessionNow)
	if now.Beacon["system"] == nil || now.Beacon["record_delivery"] == nil || now.Beacon["held"].(approval.Object)["by_truncated"] != true {
		t.Fatal("full Now lost compact system status, record delivery or held counts")
	}
	if nowBudget := 4*sessionNowBudget + 90; sessionSize(now) > nowBudget {
		t.Fatalf("Now exceeded %d bytes: %d", nowBudget, sessionSize(now))
	}
	asks := now.OpenAsks
	if len(asks["items"].([]approval.Object)) != 10 || asks["items_truncated"] != true {
		t.Fatalf("ask cap: %v", asks)
	}
	if now.Loops["items_truncated"] != true || sessionSize(now.ReleaseFYIs)+sessionSize(now.Runs)+sessionSize(now.Loops) > sessionNowBudget {
		t.Fatalf("loops did not stay inside the runs slot: %v", now.Loops)
	}
	for _, list := range []approval.Object{now.Queue, now.Projects, now.Runs} {
		if len(list["items"].([]approval.Object)) == 0 || list["items_truncated"] != true {
			t.Fatalf("full list lost its rows or truncation marker: %v", list)
		}
	}
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	defer cancel()
	routine := sessionRoutine(ctx, playbook, "find-work")
	if len(routine["text"].(string)) == 0 || sessionSize(routine) > routineLimit || routine["text_truncated"] != true {
		t.Fatal("routine was not usefully bounded")
	}
}

func TestMCPStartSessionTenRealisticRows(t *testing.T) {
	routines := make([]playbookDocument, 8)
	for i := range routines {
		routines[i] = playbookDocument{fmt.Sprintf("check-release-%02d", i), "Release check", "Compare the signed release notes with the recorded release checks.", "org"}
	}
	settings := sessionMachineFixture(t)
	playbookReader := fixturePlaybookReader(strings.Repeat("Follow the released review steps.\n", 114), routines, "")
	reader := func(_ context.Context, name string, _ map[string]any) (map[string]any, mcpFailure) {
		if name == "get_instructions" {
			obj, _ := mcpDecode([]byte(sessionFixtureReply(name)))
			return obj.(map[string]any), mcpFailure{}
		}
		rows := make([]any, sessionPage)
		for i := range rows {
			title := fmt.Sprintf("Maintain release checks for the runner handoff (part %d)", i+1)
			thread := map[string]any{"id": fmt.Sprintf("thr_01m6a6ft00e81840g2081040%02d", i), "title": title,
				"subject": fmt.Sprintf("github:pr:example/beacon#%d", i+112), "last_activity_at": "2026-12-02T22:20:01Z"}
			switch name {
			case "search":
				rows[i] = map[string]any{"thread": thread, "event": map[string]any{"id": fmt.Sprintf("evt_01m6a6ft00e81840g2081040%02d", i),
					"title": "Review requested: " + title, "type": "github.review_requested", "occurred_at": "2026-12-02T21:20:01Z"}}
			case "get_queue":
				rows[i] = map[string]any{"thread": thread, "triage": map[string]any{"priority": "P1", "status": "open", "ball": "them",
					"next_action": "Compare the test run to the reviewer's notes, check the head, and draft a summary.", "due": "2026-12-03"}}
			case "get_project":
				rows[i] = map[string]any{"thread": thread, "slug": fmt.Sprintf("beacon-runner-handoff-%d", i), "title": title, "status": "active",
					"ball": "them", "next_action": "Collect final checks before handing this off."}
			}
		}
		return map[string]any{"data": rows}, mcpFailure{}
	}
	runs := func(context.Context) approval.Object {
		return approval.Object{"items": sessionRunFixtureRows("fixture/reasoning-model#high")}
	}
	out := assembleSession(t.Context(), sessionRequest{signal: reader, playbook: playbookReader, runs: runs,
		fyis: func(context.Context) approval.Object { return approval.Object{"items": []approval.Object{}} },
	}, approval.Object{}, settings, []string{"agent.run"}, func() bool { return false })
	if size := sessionSize(out); size > sessionLimit {
		t.Fatalf("session was %d bytes, want at most %d", size, sessionLimit)
	}
	playbook := out["playbook"].(approval.Object)
	if size := sessionSize(playbook); size < 5000 || playbook["core_truncated"] != nil || playbook["routines_truncated"] != nil {
		t.Fatalf("expected an intact playbook near its budget, got %d bytes", size)
	}
	now := out["now"].(sessionNow)
	// Run rows carry two IDs and two times, so the same list budget holds fewer
	// of them; the rest are marked, never cut mid-row.
	runRows := now.Runs["items"].([]approval.Object)
	if len(runRows) < 3 || now.Runs["items_truncated"] != true {
		t.Errorf("expected at least 3 complete run rows and a truncation marker, got %v", now.Runs)
	}
	for _, row := range runRows {
		if len(row) != 7 || row["model"] != "fixture/reasoning-model#high" {
			t.Errorf("lost run fields: %v", row)
		}
	}
	for _, list := range []approval.Object{now.OpenAsks, now.Queue, now.Projects} {
		items := list["items"].([]approval.Object)
		if len(items) != 10 || list["items_truncated"] != nil {
			t.Errorf("expected 10 complete rows, got %v", list)
		}
		for _, item := range items {
			title, _ := item["title"].(string)
			if len(item) != 3 || item["ref"] == "" || item["status"] == "" || len(title) < 18 || !strings.HasPrefix(title, "Maintain release ") {
				t.Errorf("lost row reference, useful title, or status: %v", item)
			}
		}
	}
}

func launchSessionRun(t *testing.T, j *approval.Journal, checkout string, at time.Time) approval.Proposal {
	t.Helper()
	p, err := j.Add(approval.Request{Type: approval.Run, Agent: "fixture", Reason: "private reason", Params: approval.Object{
		"checkout": checkout, "model": "fixture/model#high", "prompt": "private prompt",
	}}, approval.PeerLabel{}, at)
	must(t, err)
	f, err := approval.Freeze(p, approval.Binding{Account: "linux:user:fixture", Destination: approval.Object{"checkout_id": "vol:1/inode:2", "branch": "main"}}, "")
	must(t, err)
	must(t, j.ApproveAll([]approval.Frozen{f}, []byte("fixture"), nil, at))
	_, err = j.StartAsserted(p.ID, at)
	must(t, err)
	_, err = j.ClaimRunDispatch(p.ID, 42, at)
	must(t, err)
	must(t, j.SetResult(p.ID, approval.Result{ConfirmedBy: "reply"}, at))
	return p
}

func TestMCPStartSessionRunsFromJournal(t *testing.T) {
	s := newMCPTestSignal(t, nil, nil, func(w http.ResponseWriter, r *http.Request) {
		var req map[string]any
		_ = json.NewDecoder(r.Body).Decode(&req)
		name, _ := req["params"].(map[string]any)["name"].(string)
		if name == "get_runners" {
			t.Error("start_session read Signal's runners")
		}
		sessionWriteReply(w, req["id"], sessionFixtureReply(name), false)
	}, "start_session")
	dir := mcpTestInstallation(t, s.URL, true)
	j := sessionTestSocket(t, dir, actsocket.Options{Enabled: []approval.Action{approval.Run}})
	at := signalSetupTime
	old := launchSessionRun(t, j, "old", at.Add(-50*time.Hour))
	must(t, j.RecordRunner(old.ID, approval.RunnerEvent{Kind: approval.RunnerFinished, Text: "private report"}, at.Add(-48*time.Hour)))
	recent := launchSessionRun(t, j, "recent", at.Add(-2*time.Hour))
	must(t, j.RecordRunner(recent.ID, approval.RunnerEvent{Kind: approval.RunnerFinished, Text: "private report"}, at.Add(-time.Hour)))
	running := launchSessionRun(t, j, "busy", at.Add(-30*time.Minute))
	must(t, j.RecordRunner(running.ID, approval.RunnerEvent{Kind: approval.RunnerWorking}, at.Add(-20*time.Minute)))
	c := startMCPTest(t, t.Context(), dir)
	c.send(t, sessionCall)
	out, text := sessionToolReply(t, c)
	stamp := func(t time.Time) string { return t.UTC().Format(time.RFC3339) }
	want := approval.Object{"items": []any{
		approval.Object{"runner_id": running.RunnerID, "proposal_id": running.ID, "checkout": "busy", "model": "fixture/model#high",
			"state": "running", "started_at": stamp(at.Add(-30 * time.Minute))},
		approval.Object{"runner_id": recent.RunnerID, "proposal_id": recent.ID, "checkout": "recent", "model": "fixture/model#high",
			"state": "finished", "started_at": stamp(at.Add(-2 * time.Hour)), "ended_at": stamp(at.Add(-time.Hour))},
	}}
	if got := out["now"].(approval.Object)["runs"]; !reflect.DeepEqual(got, want) {
		t.Fatalf("wrong runs digest: %v", got)
	}
	for _, private := range []string{"private", old.RunnerID, "vol:1"} {
		if strings.Contains(text, private) {
			t.Errorf("runs digest exposed %q", private)
		}
	}
	c.finish(t)
}

func sessionRunFixtureRows(model string) []approval.Object {
	rows := make([]approval.Object, sessionPage)
	for i := range rows {
		rows[i] = approval.Object{"runner_id": fmt.Sprintf("run_01m6a6ft00e81840g2081040%02d", i), "proposal_id": fmt.Sprintf("apr_01m6a6ft00e81840g2081040%02d", i),
			"checkout": "beacon", "model": model, "state": "finished", "started_at": "2026-12-02T21:20:01Z", "ended_at": "2026-12-02T22:20:01Z"}
	}
	return rows
}

func TestMCPStartPrompt(t *testing.T) {
	for _, merged := range []bool{false, true} {
		t.Run(fmt.Sprint(merged), func(t *testing.T) {
			s := newMCPTestSignal(t, nil, nil, func(w http.ResponseWriter, r *http.Request) {
				b, _ := io.ReadAll(r.Body)
				switch {
				case strings.Contains(string(b), `"initialize"`):
					fmt.Fprint(w, sessionInitReply)
				case strings.Contains(string(b), `"prompts/list"`) && merged:
					fmt.Fprint(w, `{"jsonrpc":"2.0","id":2,"result":{"nextCursor":"next","prompts":[{"name":"start","title":"Signal start"},{"name":"start_signal","title":"collision"}]}}`)
				case strings.Contains(string(b), `"prompts/get"`) && strings.Contains(string(b), `"name":"start"`) && merged:
					fmt.Fprint(w, `{"jsonrpc":"2.0","id":4,"result":{"description":"Signal start","messages":[]}}`)
				case strings.Contains(string(b), `"prompts/list"`):
					fmt.Fprint(w, `{"jsonrpc":"2.0","id":2,"error":{"code":-32601,"message":"not implemented"}}`)
				default:
					t.Error("local prompt sent to Signal")
				}
			})
			dir := mcpTestInstallation(t, s.URL, true)
			sessionTestSocket(t, dir, actsocket.Options{})
			c := startMCPTest(t, t.Context(), dir)
			c.send(t, sessionInit)
			if line := c.receive(t); !strings.Contains(line, `"prompts":{}`) || !hasSessionStartInstruction(line) {
				t.Fatalf("wrong handshake: %s", line)
			}
			c.send(t, `{"jsonrpc":"2.0","id":2,"method":"prompts/list"}`)
			line := c.receive(t)
			if !strings.Contains(line, `"title":"Start Signal"`) || strings.Contains(line, "collision") ||
				merged != strings.Contains(line, `"name":"start"`) || merged != strings.Contains(line, `"nextCursor":"next"`) {
				t.Fatalf("wrong prompt catalog: %s", line)
			}
			c.send(t, `{"jsonrpc":"2.0","id":3,"method":"prompts/get","params":{"name":"start_signal"}}`)
			if line := c.receive(t); !strings.Contains(line, `"role":"user"`) || !strings.Contains(line, "Call start_session first.") || !strings.Contains(line, "follow the playbook") {
				t.Fatalf("wrong start prompt: %s", line)
			}
			if merged {
				c.send(t, `{"jsonrpc":"2.0","id":4,"method":"prompts/get","params":{"name":"start"}}`)
				if line := c.receive(t); !strings.Contains(line, `"description":"Signal start"`) {
					t.Fatalf("Signal's start prompt was not forwarded: %s", line)
				}
			}
			c.finish(t)
		})
	}
}

// now.loops lists at most five loops from the local journal with IDs, a PR number, a fixed phase, a
// round and needs_you; any other field, or more rows, makes the section unavailable.
func TestMCPStartSessionNowLoops(t *testing.T) {
	reply := func(body string) sessionSocket {
		return func(_ context.Context, _ string, request approval.Object, _ time.Duration) ([]byte, error) {
			if request["op"] != "recent-loops" {
				t.Errorf("op %v", request["op"])
			}
			return []byte(body), nil
		}
	}
	got := sessionLoops(t.Context(), t.TempDir(), reply(`{"loops":[{"id":"apr_01m6a6ft00e81840g2081040g2","pr":42,"phase":"prepare","round":0,"needs_you":false},`+
		`{"id":"apr_01m6a6ft00e81840g2081040g3","pr":null,"phase":null,"round":0,"needs_you":true}],"more":true}`))
	want := approval.Object{"items_truncated": true, "items": []approval.Object{
		{"id": "apr_01m6a6ft00e81840g2081040g2", "pr": int64(42), "phase": "prepare", "round": int64(0), "needs_you": false},
		{"id": "apr_01m6a6ft00e81840g2081040g3", "pr": nil, "phase": nil, "round": int64(0), "needs_you": true}}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("loops: %v", got)
	}
	for _, bad := range []string{
		`{"loops":[{"id":"apr_01m6a6ft00e81840g2081040g2","pr":42,"phase":"prepare","round":0,"needs_you":false,"prompt":"x"}],"more":false}`,
		`{"loops":[{"id":"apr_01m6a6ft00e81840g2081040g2","pr":42,"phase":"deploy","round":0,"needs_you":false}],"more":false}`,
		`{"loops":[{"id":"apr_01m6a6ft00e81840g2081040g2","pr":"/tmp/x","phase":"prepare","round":0,"needs_you":false}],"more":false}`,
		`{"loops":[],"more":"no"}`,
	} {
		if got := sessionLoops(t.Context(), t.TempDir(), reply(bad)); !reflect.DeepEqual(got, nowUnavailable("socket_error")) {
			t.Errorf("accepted %s: %v", bad, got)
		}
	}
	if got := sessionLoops(t.Context(), t.TempDir(), reply(`{"error":"forbidden"}`)); !reflect.DeepEqual(got, nowUnavailable("refused")) {
		t.Fatalf("supervised: %v", got)
	}
}
