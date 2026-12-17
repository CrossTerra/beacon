package approvalserve

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/CrossTerra/beacon/internal/actionexec"
	"github.com/CrossTerra/beacon/internal/actsocket"
	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/egress/egresstest"
	"github.com/CrossTerra/beacon/internal/keychain"
	"github.com/CrossTerra/beacon/internal/supervisor"
	"github.com/CrossTerra/beacon/internal/vault"
	"golang.org/x/sys/unix"
)

func TestMain(m *testing.M) {
	if len(os.Args) == 4 && os.Args[1] == "serve" && os.Args[2] == "--reaper" {
		path := filepath.Join(os.Args[3], "fixture-reaper-pid")
		if _, err := os.Stat(path); err == nil {
			if os.WriteFile(path, []byte(strconv.Itoa(os.Getpid())), 0o600) != nil {
				os.Exit(1)
			}
		}
	}
	if code, helper := supervisor.HelperExit(os.Args[1:]); helper {
		os.Exit(code)
	}
	if len(os.Args) > 1 && os.Args[1] == "--run-fixture-descendant" {
		signal.Ignore(unix.SIGTERM)
		if os.WriteFile("descendant", []byte(strconv.Itoa(os.Getpid())), 0o600) != nil {
			os.Exit(1)
		}
		time.Sleep(30 * time.Second) // watchdog; the reaper should kill it
		os.Exit(0)
	}
	if len(os.Args) > 1 && os.Args[1] == "run" {
		if err := fakeOpenCode(); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

// Bounds for waitStopped: how long the kernel may take to report the reaper
// stopped, and how often to ask.
const (
	reaperStopWait = 5 * time.Second
	reaperStopPoll = time.Millisecond
)

func TestServeSurvivesSlowReaperReply(t *testing.T) {
	t.Parallel()
	// The production attribution wait. Once the reaper is stopped, the first
	// call cannot be answered within any wait; the later calls get a healthy
	// reaper's full allowance.
	opts, a, _ := runOptions(t)
	path := filepath.Join(opts.StateDir, "fixture-reaper-pid")
	must(t, os.WriteFile(path, nil, 0o600))
	connected := make(chan *supervisor.Supervisor, 1)
	opts.ConnectJobs = func(s *supervisor.Supervisor) error { connected <- s; return nil }
	logs := new(bytes.Buffer)
	opts.Diagnostics = logs
	key, prf := registerFixturePasskey(t, opts.StateDir)
	web, stop := signInBrowser(t, opts)
	sup := <-connected
	p := proposeRun(t, opts.StateDir, "a", "survive slow attribution")
	web.runCSRF(p)
	page := web.freezeRun(p, "", 200)
	web.request(http.MethodPost, "/approve", web.form(key, prf, page), 200)
	call := waitInvocation(t, a)
	b, err := os.ReadFile(path)
	must(t, err)
	pid, err := strconv.Atoi(string(b))
	must(t, err)
	if pid <= 1 || pid == os.Getpid() {
		t.Fatal("invalid fixture reaper pid")
	}
	func() {
		must(t, unix.Kill(pid, unix.SIGSTOP))
		defer func() { must(t, unix.Kill(pid, unix.SIGCONT)) }()
		// kill returns before every reaper thread has stopped; one still running
		// could answer the call below. Wait for the kernel's stop report.
		waitStopped(t, pid)
		if _, err := sup.Attribute(os.Getpid()); !errors.Is(err, supervisor.ErrTimeout) {
			t.Fatalf("want an attribution timeout, got %v", err)
		}
		if !sup.Ready() {
			t.Fatal("one slow reply ended supervision")
		}
	}()
	web.waitFor(p.ID, "Stop run")
	if runID, err := sup.Attribute(call.PID); err != nil || runID != p.Runner {
		t.Fatalf("fresh call did not get its own reply: %q, %v", runID, err)
	}
	// Both listeners and the already-started run still work.
	proposeRun(t, opts.StateDir, "b", "service is still accepting work")
	must(t, os.WriteFile(filepath.Join(a, "finish"), nil, 0o600))
	web.waitFor(p.ID, "runner_closed")
	_, page = web.request(http.MethodGet, "/p/"+p.ID, nil, 200)
	if !strings.Contains(page, "Done in the approved checkout.") || strings.Contains(page, "stopped_at_quit") {
		t.Fatal("run did not report its successful result after the timeout")
	}
	stop()
	if !strings.Contains(logs.String(), "reaper_timeout op=attribute\n") || strings.Contains(logs.String(), "reaper_exit") {
		t.Fatalf("wrong reaper diagnostics: %s", logs)
	}
}

func TestWindowExpiryKeepsCoveredRunsWorkingAndReporting(t *testing.T) {
	t.Parallel()
	opts, a, b := runOptions(t)
	var elapsed atomic.Int64
	now := func() time.Time { return proposedAt.Add(time.Duration(elapsed.Load())) }
	var sup *supervisor.Supervisor
	j, err := approval.OpenJournalBeforeReplay(opts.StateDir, now(), "", func(lock *approval.InstanceLock) (func() error, error) {
		var err error
		sup, err = supervisor.Open(t.Context(), opts.StateDir, lock, *opts.Supervision)
		if err != nil {
			return nil, err
		}
		return sup.Close, nil
	})
	must(t, err)
	defer j.Close()
	j.SetWindowClock(now)
	settings, err := actionexec.LoadRunSettings(opts.StateDir)
	must(t, err)
	h, err := actionexec.NewRunHandler(t.Context(), *settings, opts.StateDir, j, sup, now)
	must(t, err)
	defer func() { must(t, errors.Join(sup.Close(), h.Join())) }()
	ctx, cancel := context.WithCancel(t.Context())
	sock, err := actsocket.Listen(opts.StateDir, j, actsocket.Options{Origin: opts.Origin, Attribute: sup.Attribute,
		Enabled: []approval.Action{approval.Run}, Now: now, RunModels: settings.Models})
	must(t, err)
	socketDone := make(chan error, 1)
	go func() { socketDone <- sock.Serve(ctx) }()
	defer func() { cancel(); must(t, <-socketDone) }()
	const vault = "fixture vault"
	must(t, approval.EnrollPasskey(opts.StateDir, 0, now(), []byte(vault), func([]byte) error { return nil }, func() error { return nil }))
	grant := approval.NewWindowGrant(now().Add(time.Minute - approval.WindowLifetime))
	must(t, j.ApproveWindow(nil, []byte("cred"), make([]byte, 32), now(), grant, nil,
		approval.WindowGuard{VaultHash: sha256.Sum256([]byte(vault)), Changed: func() approval.WindowEnd { return "" }}))
	w, err := j.Window(now())
	must(t, err)
	peer := approval.PeerLabel{Window: &approval.WindowPeer{Sequence: w.Sequence, PID: 15, PIDVersion: 7, UniqueID: 8,
		AuditSession: 100001, ServiceSession: 100001, Coalitions: [2]uint64{3, 4}, ServiceCoalitions: [2]uint64{1, 2}, HoldsConnection: true}}
	d := newDispatcher(ctx, j, now, map[approval.Action]actionexec.Handler{approval.Run: h})
	launch := func(checkout string) approval.Proposal {
		p, err := j.Add(approval.Request{Type: approval.Run, Agent: "fixture", Reason: "fixture",
			Params: approval.Object{"checkout": checkout, "model": "test/one", "prompt": "finish normally"}}, peer, now())
		must(t, err)
		must(t, d.windowDispatch(p.ID))
		return p
	}
	first, second := launch("a"), launch("b")
	firstCall, secondCall := waitInvocation(t, a), waitInvocation(t, b)
	elapsed.Store(int64(time.Minute))
	must(t, j.Expire(now()))
	if end, ok := j.LastWindowEnd(now()); !ok || end.End != approval.WindowExpired {
		t.Fatalf("did not expire the window: %+v", end)
	}
	for i, p := range []approval.Proposal{first, second} {
		v, _, err := j.Get(p.ID, now())
		must(t, err)
		if v.RunnerState != approval.RunnerWorking || unix.Kill([]invocation{firstCall, secondCall}[i].PID, 0) != nil {
			t.Fatalf("window expiry interrupted a working run: %+v", v.RunOutcome)
		}
	}
	for i, p := range []approval.Proposal{first, second} {
		must(t, os.WriteFile(filepath.Join([]string{a, b}[i], "finish"), nil, 0o600))
		deadline := time.NewTimer(8 * time.Second)
		defer deadline.Stop()
		for {
			v, changed, err := j.Get(p.ID, now())
			must(t, err)
			if v.RunnerState == approval.RunnerClosed {
				if v.RunOutcome.Kind != approval.RunnerFinished || v.RunOutcome.Text != "Done in the approved checkout." {
					t.Fatalf("run did not report after window expiry: %+v", v.RunOutcome)
				}
				break
			}
			select {
			case <-changed:
			case <-deadline.C:
				t.Fatal("run did not close")
			}
		}
	}
}

type invocation struct {
	Args                []string
	Cwd, Prompt, PWD    string
	OLDPWD, ServiceOnly string
	Path                string
	NestedProposal      string
	PID                 int
}

const (
	fixtureOpenCodeSession = "ses_dcb1a19a1ffeabcdefghijklmn"
	earlySessionPrompt     = "early session"
)

// The only executable used by these runs is the test binary. It acts immediately on the socket,
// then stays live until the test lets it finish. The watchdog is only for a broken test.
func fakeOpenCode() error {
	signal.Ignore(unix.SIGTERM)
	cwd, err := os.Getwd()
	if err != nil {
		return err
	}
	state, err := os.ReadFile("state")
	if err != nil || os.Getenv("BEACON_SUPERVISOR") == "" {
		return errors.New("run did not enter the fixture checkout through the reaper")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	b, err := actsocket.Call(ctx, string(state), approval.Object{"op": "propose", "type": "agent.run", "reason": "fixture",
		"agent": approval.Object{"name": "opencode-fixture"}, "params": approval.Object{"checkout": "a", "model": "test/one", "prompt": "child proposal"}}, 0)
	if err != nil {
		return err
	}
	var nested struct{ ID string }
	if json.Unmarshal(b, &nested) != nil || !approval.ValidID(nested.ID, "apr") {
		return errors.New("fixture child could not propose")
	}
	info, err := os.Stdin.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return errors.New("run did not get an already staged prompt descriptor")
	}
	prompt, err := io.ReadAll(os.Stdin)
	if err != nil {
		return err
	}
	if strings.HasPrefix(string(prompt), earlySessionPrompt) {
		// A session the shutdown cleanup can capture before the run finishes.
		fmt.Println(`{"type":"step_start","sessionID":"` + fixtureOpenCodeSession + `"}`)
	}
	if string(prompt) == "leave fixture descendant" {
		child := exec.Command(os.Args[0], "--run-fixture-descendant")
		if err := child.Start(); err != nil {
			return err
		}
		for until := time.Now().Add(5 * time.Second); ; {
			if _, err := os.Stat("descendant"); err == nil {
				break
			}
			if time.Now().After(until) {
				return errors.New("descendant did not come up")
			}
			time.Sleep(5 * time.Millisecond)
		}
	}
	inv, err := json.Marshal(invocation{Args: os.Args[1:], Cwd: cwd, Prompt: string(prompt),
		PWD: os.Getenv("PWD"), OLDPWD: os.Getenv("OLDPWD"), ServiceOnly: os.Getenv("FIXTURE_SERVICE_ONLY"),
		Path: os.Getenv("PATH"), NestedProposal: nested.ID, PID: os.Getpid()})
	if err != nil {
		return err
	}
	if err := os.WriteFile("invocation.tmp", inv, 0o600); err != nil {
		return err
	}
	if err := os.Rename("invocation.tmp", "invocation"); err != nil {
		return err
	}
	for deadline := time.Now().Add(45 * time.Second); time.Now().Before(deadline); {
		if _, err := os.Stat("finish"); err == nil {
			fmt.Println(`{"type":"text","sessionID":"` + fixtureOpenCodeSession + `","part":{"id":"p1","messageID":"m1","text":"Thinking."}}`)
			fmt.Println(`{"type":"text","part":{"id":"p2","messageID":"m2","text":"Done in"}}`)
			fmt.Println(`{"type":"text","part":{"id":"prt_m2_text-0","messageID":"m2","text":" the approved checkout."}}`)
			fmt.Println(`{"type":"step_finish","part":{"id":"step-1","cost":0.125}}`)
			return nil
		}
		time.Sleep(10 * time.Millisecond)
	}
	return errors.New("fixture watchdog")
}

type runProposal struct {
	ID     string `json:"id"`
	Runner string `json:"runner_id"`
}

func submitRun(t *testing.T, dir, checkout, prompt, model string) []byte {
	t.Helper()
	b, err := actsocket.Call(t.Context(), dir, approval.Object{"op": "propose", "type": "agent.run", "reason": "fixture",
		"agent": approval.Object{"name": "bosun-fixture", "session": "ses_fixture"}, "params": approval.Object{
			"checkout": checkout, "prompt": prompt, "model": model,
		}}, 0)
	must(t, err)
	return b
}

func proposeRun(t *testing.T, dir, checkout, prompt string) runProposal {
	t.Helper()
	return proposeRunModel(t, dir, checkout, prompt, "test/one")
}

func proposeRunModel(t *testing.T, dir, checkout, prompt, model string) runProposal {
	t.Helper()
	var p runProposal
	must(t, json.Unmarshal(submitRun(t, dir, checkout, prompt, model), &p))
	if !approval.ValidID(p.ID, "apr") || !approval.ValidID(p.Runner, "run") {
		t.Fatal("run proposal refused")
	}
	return p
}

func proposeContinuation(t *testing.T, dir, checkout, worktree, prior string) runProposal {
	t.Helper()
	b := submitContinuation(t, dir, checkout, worktree, prior)
	var p runProposal
	must(t, json.Unmarshal(b, &p))
	if !approval.ValidID(p.ID, "apr") || !approval.ValidID(p.Runner, "run") {
		t.Fatalf("continuation proposal refused: %s", b)
	}
	return p
}

func submitContinuation(t *testing.T, dir, checkout, worktree, prior string) []byte {
	t.Helper()
	params := approval.Object{"checkout": checkout, "prompt": "follow-up fixture", "model": "test/two#high", "continue": prior}
	if worktree != "" {
		params["worktree"] = worktree
	}
	b, err := actsocket.Call(t.Context(), dir, approval.Object{"op": "propose", "type": "agent.run", "reason": "fixture",
		"agent": approval.Object{"name": "bosun-fixture"}, "params": params}, 0)
	must(t, err)
	return b
}

func runOptions(t *testing.T) (Options, string, string) {
	t.Helper()
	opts := options(t)
	opts.Supervision = &supervisor.Options{Grace: 200 * time.Millisecond, KillWait: 2 * time.Second}
	self, err := os.Executable()
	must(t, err)
	// The Go test binary is normally under a shared, writable temporary root.
	// Stage the fixture in the checkout for the same path vetting as production.
	cwd, err := os.Getwd()
	must(t, err)
	cwd, err = filepath.EvalSymlinks(cwd)
	must(t, err)
	fixture, err := os.MkdirTemp(cwd, ".opencode-fixture-")
	must(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(fixture) })
	program := filepath.Join(fixture, "opencode")
	if os.Link(self, program) != nil {
		binary, err := os.ReadFile(self)
		must(t, err)
		must(t, os.WriteFile(program, binary, 0o700))
	}
	root, err := filepath.EvalSymlinks(t.TempDir())
	must(t, err)
	a, b := filepath.Join(root, "checkout a"), filepath.Join(root, "checkout b")
	for _, path := range []string{a, b} {
		must(t, os.MkdirAll(filepath.Join(path, ".git"), 0o700))
		must(t, os.WriteFile(filepath.Join(path, ".git", "HEAD"), []byte("ref: refs/heads/fixture\n"), 0o600))
		must(t, os.WriteFile(filepath.Join(path, "state"), []byte(opts.StateDir), 0o600))
	}
	s, err := json.Marshal(actionexec.RunSettings{Opencode: program, Models: []string{"test/one", "test/two#low", "test/two#high"},
		Checkouts: []actionexec.Checkout{{Name: "a", Path: a}, {Name: "alias", Path: a}, {Name: "b", Path: b}}})
	must(t, err)
	must(t, os.WriteFile(filepath.Join(opts.StateDir, "agent-runs.json"), s, 0o600))
	return opts, a, b
}

func enableRunContinuation(t *testing.T, dir string) {
	t.Helper()
	settings, err := actionexec.LoadRunSettings(dir)
	must(t, err)
	settings.Continue = true
	b, err := json.Marshal(settings)
	must(t, err)
	must(t, os.WriteFile(filepath.Join(dir, "agent-runs.json"), b, 0o600))
}

func TestServeAgentRunContinuationRequiresOptIn(t *testing.T) {
	t.Parallel()
	opts, _, _ := runOptions(t)
	opts.RequireHandlers = true
	dir := opts.StateDir
	const prior = "run_01m7x1v080ec1r60r30c1g60r3"
	_, stop := signInBrowser(t, opts)
	checkAdvertised := func(want bool) {
		t.Helper()
		wire, err := actsocket.Call(t.Context(), dir, approval.Object{"op": "types"}, 0)
		must(t, err)
		if bytes.Contains(wire, []byte(`"continue"`)) != want || !bytes.Contains(wire, []byte(`"agent.run"`)) {
			t.Fatalf("unexpected advertised schema: %s", wire)
		}
	}
	checkAdvertised(false)
	path := filepath.Join(dir, "journal.log")
	before, err := os.ReadFile(path)
	must(t, err)
	if wire := submitContinuation(t, dir, "a", "", prior); string(wire) != `{"error":"continue_disabled"}` {
		t.Fatalf("expected continue_disabled, got %s", wire)
	}
	after, err := os.ReadFile(path)
	must(t, err)
	if !bytes.Equal(before, after) {
		t.Fatal("refused continuation changed the journal")
	}
	proposeRun(t, dir, "a", "ordinary run")
	stop()
	enableRunContinuation(t, dir)
	signInBrowser(t, opts)
	checkAdvertised(true)
	// An earlier run this journal never recorded can never become continuable: intake refuses it.
	before, err = os.ReadFile(path)
	must(t, err)
	if wire := submitContinuation(t, dir, "a", "", prior); string(wire) != `{"error":"continue_unknown"}` {
		t.Fatalf("expected continue_unknown, got %s", wire)
	}
	after, err = os.ReadFile(path)
	must(t, err)
	if !bytes.Equal(before, after) {
		t.Fatal("refused continuation changed the journal")
	}
}

func TestServeAdvertisesAgentRunOnlyWithInstalledRunSettings(t *testing.T) {
	t.Parallel()
	opts, _, _ := runOptions(t)
	opts.RequireHandlers = true // installed service, not the review-only fixture mode
	path := filepath.Join(opts.StateDir, "agent-runs.json")
	settings, err := os.ReadFile(path)
	must(t, err)
	must(t, os.Remove(path))
	checkTypes := func(want ...approval.Action) {
		t.Helper()
		_, stop := signInBrowser(t, opts)
		defer stop()
		data, err := actsocket.Call(t.Context(), opts.StateDir, approval.Object{"op": "types"}, 0)
		must(t, err)
		var answer struct {
			Types []struct{ Type approval.Action }
		}
		must(t, json.Unmarshal(data, &answer))
		var kinds []approval.Action
		for _, info := range answer.Types {
			kinds = append(kinds, info.Type)
		}
		if !slices.Equal(kinds, want) {
			t.Fatalf("advertised types %v, want %v", kinds, want)
		}
	}
	checkTypes()
	must(t, os.WriteFile(path, settings, 0o600))
	checkTypes(approval.Run)
	var configured actionexec.RunSettings
	must(t, json.Unmarshal(settings, &configured))
	must(t, os.Chmod(filepath.Dir(configured.Opencode), 0o702))
	checkTypes() // OpenCode failing the safety check must not stop the service.
	must(t, os.Chmod(filepath.Dir(configured.Opencode), 0o700))
	must(t, os.Remove(configured.Opencode))
	checkTypes() // Missing OpenCode must not stop the service either.
}

func TestServeAgentRunModelAllowlistAtProposal(t *testing.T) {
	t.Parallel()
	opts, _, _ := runOptions(t)
	opts.RequireHandlers = true
	_, stop := signInBrowser(t, opts)
	defer stop()
	for _, tc := range []struct {
		model, code, field string
	}{
		{"test/one#high", "model_unavailable", ""}, // a listed bare ID does not allow a variant
		{"test/two", "model_unavailable", ""},      // a listed variant does not allow a bare ID
		{"test/two#medium", "model_unavailable", ""},
		{"test/two#", "invalid", "/params/model"},
		{"test/two#High", "invalid", "/params/model"},
		{"test/two#" + strings.Repeat("x", 33), "invalid", "/params/model"},
		{"test/two#high#low", "invalid", "/params/model"},
		{"test/two#hi gh", "invalid", "/params/model"},
		{"test/two#high\n", "invalid", "/params/model"},
	} {
		b := submitRun(t, opts.StateDir, "a", "fixture", tc.model)
		var got struct{ Error, Field, ID string }
		must(t, json.Unmarshal(b, &got))
		if got.Error != tc.code || got.Field != tc.field || got.ID != "" {
			t.Errorf("model %q: got %s, want refusal %s %s", tc.model, b, tc.code, tc.field)
		}
	}
	proposeRunModel(t, opts.StateDir, "a", "fixture", "test/two#high")
	proposeRun(t, opts.StateDir, "a", "fixture")
}

func TestServeLegacyRunModelChoice(t *testing.T) {
	t.Parallel()
	const unlisted, listed = "test/unlisted", "test/two#high"
	opts, _, _ := runOptions(t)
	opts.RequireHandlers = true
	registerFixturePasskey(t, opts.StateDir)
	j, err := approval.OpenJournal(opts.StateDir, opts.Now(), "")
	must(t, err)
	// Seed a request that predates the socket allowlist check, then replay it in the service.
	p, err := j.Add(approval.Request{Type: approval.Run, Agent: "fixture", Reason: "fixture",
		Params: approval.Object{"checkout": "a", "model": unlisted, "prompt": "fixture"}}, approval.PeerLabel{}, opts.Now())
	must(t, errors.Join(err, j.Close()))
	web, stop := signInBrowser(t, opts)
	defer stop()
	run := runProposal{ID: p.ID, Runner: p.RunnerID}
	page := web.runCSRF(run)
	if !strings.Contains(page, `<option value="`+unlisted+`" selected>`+unlisted+`</option>`) ||
		!strings.Contains(page, `<option value="`+listed+`">`+listed+`</option>`) {
		t.Fatal("legacy request did not keep its original model and offer a listed replacement")
	}
	web.freezeRun(run, unlisted, 409)
	page = web.freezeRun(run, listed, 200)
	if !strings.Contains(page, "Originally proposed model") || !strings.Contains(page, unlisted) || !strings.Contains(page, listed) {
		t.Fatal("review did not show the listed replacement and the original model")
	}
}

func submitWorktreeRun(t *testing.T, dir, checkout string) []byte {
	t.Helper()
	b, err := actsocket.Call(t.Context(), dir, approval.Object{"op": "propose", "type": "agent.run", "reason": "fixture",
		"agent": approval.Object{"name": "bosun-fixture"}, "params": approval.Object{
			"checkout": checkout, "worktree": "feature", "prompt": "worktree fixture", "model": "test/one",
		}}, 0)
	must(t, err)
	return b
}

func TestServeUnconfiguredWorktreeNeverEntersOrderedDelivery(t *testing.T) {
	t.Parallel()
	opts, _, _ := runOptions(t)
	posts := make(chan approval.Object, 2)
	opts.ConnectRecords = func(context.Context) (approval.SignalIdentity, approval.RecordTransport, error) {
		return approval.SignalIdentity{Person: "act_01m6a6ft00e40r2081040g2081", Handle: "fixture"}, recordsFunc(func(_ context.Context, body []byte) approval.RecordAnswer {
			record, err := approval.ParseObject(body)
			if err != nil {
				t.Error(err)
				return approval.RecordAnswer{Stopped: "invalid"}
			}
			posts <- record
			return approval.RecordAnswer{EventID: "evt_01m6a6ft00e81840g2084"}
		}), nil
	}
	_, stop := signInBrowser(t, opts)
	if b := submitWorktreeRun(t, opts.StateDir, "a"); string(b) != `{"error":"worktree_root_unconfigured"}` {
		t.Fatalf("unconfigured worktree proposal: %s", b)
	}
	p := proposeRun(t, opts.StateDir, "a", "ordinary run")
	select {
	case record := <-posts:
		if record["type"] != "app.action.proposed" || record["metadata"].(approval.Object)["proposal"] != p.ID {
			t.Fatal("an unconfigured worktree reached ordered delivery")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the subsequent ordinary run did not reach ordered delivery")
	}
	stop()
	j, err := approval.OpenJournal(opts.StateDir, opts.Now(), "")
	must(t, err)
	defer j.Close()
	pending, err := j.Pending(opts.Now())
	must(t, err)
	if len(pending) != 1 || pending[0].ID != p.ID {
		t.Fatal("an unconfigured worktree entered the journal")
	}
}

func (b browser) freezeRun(p runProposal, model string, status int) string {
	b.t.Helper()
	v := url.Values{"csrf": {b.csrf}, "id": {p.ID}}
	if model != "" {
		v.Set("model", model)
	}
	_, page := b.request(http.MethodPost, "/freeze", v, status)
	return page
}

func (b *browser) runCSRF(p runProposal) string {
	b.t.Helper()
	_, page := b.request(http.MethodGet, "/p/"+p.ID, nil, 200)
	b.csrf = capture(b.t, page, `name="csrf" value="([a-zA-Z0-9_-]+)"`)
	return page
}

func waitInvocation(t *testing.T, path string) invocation {
	t.Helper()
	for until := time.Now().Add(6 * time.Second); time.Now().Before(until); {
		b, err := os.ReadFile(filepath.Join(path, "invocation"))
		if err == nil {
			var i invocation
			must(t, json.Unmarshal(b, &i))
			return i
		}
		if !errors.Is(err, os.ErrNotExist) {
			t.Fatal(err)
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("fake opencode did not launch")
	return invocation{}
}

func TestServeAgentRunsUseSeparateAssertionsAndPinnedCheckouts(t *testing.T) {
	t.Setenv("FIXTURE_SERVICE_ONLY", "not-for-opencode")
	t.Setenv("OLDPWD", "/not-the-checkout")
	const proposedModel, approvedModel = "test/two#low", "test/two#high"
	const duration = 3 * time.Second
	opts, a, b := runOptions(t)
	opts.RequireHandlers = true
	var finishing atomic.Bool
	opts.Now = func() time.Time {
		if finishing.Load() {
			return proposedAt.Add(duration)
		}
		return proposedAt
	}
	key, prf := registerFixturePasskey(t, opts.StateDir)
	web, stop := signInBrowser(t, opts)
	prompt := "  keep \"quotes\", --flags and 👍\n\n" + strings.Repeat("👍", 24_000) // larger than a pipe buffer
	first := proposeRunModel(t, opts.StateDir, "a", prompt, proposedModel)
	second := proposeRun(t, opts.StateDir, "b", "different run")
	alias := proposeRun(t, opts.StateDir, "alias", "must not overlap")
	page := web.runCSRF(first)
	if !strings.Contains(page, `<option value="`+proposedModel+`" selected>`+proposedModel+`</option>`) ||
		!strings.Contains(page, `<option value="`+approvedModel+`">`+approvedModel+`</option>`) {
		t.Fatal("model picker did not show full variants or select the proposed model")
	}
	web.request(http.MethodPost, "/freeze", url.Values{"csrf": {web.csrf}, "id": {first.ID, second.ID}}, 400)
	previous := web.form(key, prf, web.freezeRun(first, "", 200))
	web.freezeRun(first, "test/unavailable", 409)
	web.request(http.MethodPost, "/approve", previous, 409)
	previous = web.form(key, prf, web.freezeRun(first, "", 200))
	page = web.freezeRun(first, approvedModel, 200)
	if !strings.Contains(page, "Originally proposed model") || !strings.Contains(page, proposedModel) || !strings.Contains(page, approvedModel) ||
		!strings.Contains(page, a) || !strings.Contains(page, "vol:") || !strings.Contains(page, "--auto") {
		t.Fatal("frozen page did not show the changed model, pinned checkout and permission warning")
	}
	web.request(http.MethodPost, "/approve", previous, 409)
	// Even with the current nonce, an assertion for the old variant's challenge cannot approve.
	assertion := web.form(key, prf, page)
	previous.Set("nonce", assertion.Get("nonce"))
	web.request(http.MethodPost, "/approve", previous, 401)
	page = web.freezeRun(first, approvedModel, 200)
	assertion = web.form(key, prf, page)
	assertion.Set("signature", "AA")
	web.request(http.MethodPost, "/approve", assertion, 401)
	page = web.freezeRun(first, approvedModel, 200)
	web.request(http.MethodPost, "/approve", web.form(key, make([]byte, 32), page), 401)
	if _, err := os.Stat(filepath.Join(opts.StateDir, "runs")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("a refused assertion prepared a run")
	}
	page = web.freezeRun(first, approvedModel, 200)
	assertion = web.form(key, prf, page)
	assertion.Set("model", proposedModel) // an extra form field cannot change a frozen parameter
	web.request(http.MethodPost, "/approve", assertion, 200)
	web.request(http.MethodPost, "/approve", assertion, 409)
	firstCall := waitInvocation(t, a)
	if _, err := os.Lstat(filepath.Join(opts.StateDir, "runs", first.Runner, "prompt")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("frozen stdin had a pathname while the run was active")
	}
	// A checkout in use no longer refuses review: approving queues the run until the checkout is free.
	if page := web.freezeRun(alias, "", 200); !strings.Contains(page, "Checkout in use by "+first.Runner) {
		t.Fatalf("review of a run on a busy checkout did not say it would queue: %s", page)
	}
	page = web.freezeRun(second, "", 200)
	web.request(http.MethodPost, "/approve", web.form(key, prf, page), 200)
	secondCall := waitInvocation(t, b)
	for i, tc := range []struct {
		path, prompt, model string
		call                invocation
	}{{a, prompt, approvedModel, firstCall}, {b, "different run", "test/one", secondCall}} {
		want := []string{"run", "--standalone", "--format", "json", "--auto", "--model", tc.model}
		if tc.call.Cwd != tc.path || tc.call.PWD != tc.path || !reflect.DeepEqual(want, tc.call.Args) || tc.call.Prompt != tc.prompt ||
			tc.call.OLDPWD != "" || tc.call.ServiceOnly != "" {
			t.Fatalf("run %d did not use the frozen invocation and clean environment: %+v", i, tc.call)
		}
		answer, err := actsocket.Call(t.Context(), opts.StateDir, approval.Object{"op": "get", "id": tc.call.NestedProposal}, 0)
		must(t, err)
		if string(answer) != `{"error":"not_found"}` {
			t.Fatal("the child's first proposal was not attributed to its run")
		}
	}
	if firstCall.PID == secondCall.PID || unix.Kill(firstCall.PID, 0) != nil || unix.Kill(secondCall.PID, 0) != nil {
		t.Fatal("the two checkouts were not active at the same time")
	}
	finishing.Store(true)
	must(t, os.WriteFile(filepath.Join(a, "finish"), nil, 0o600))
	web.waitFor(first.ID, "runner_closed")
	_, page = web.request(http.MethodGet, "/p/"+first.ID, nil, 200)
	if !strings.Contains(page, "Done in the approved checkout.") {
		t.Fatal("the final report was not shown")
	}
	web.freezeRun(alias, "", 200) // closed releases the inode claim
	stop()                        // the second run is still ignoring TERM
	if !errors.Is(unix.Kill(secondCall.PID, 0), unix.ESRCH) {
		t.Fatal("service stop returned with a live supervised leader")
	}
	j, err := approval.OpenJournal(opts.StateDir, opts.Now(), "")
	must(t, err)
	defer j.Close()
	feed, err := j.Incoming(opts.Now())
	must(t, err)
	i := slices.IndexFunc(feed.Items, func(item approval.IncomingItem) bool { return item.ID == first.ID })
	if i < 0 || feed.Items[i].Run == nil {
		t.Fatal("Incoming is missing the finished run")
	}
	run := feed.Items[i].Run
	if run.State != string(approval.RunnerFinished) || run.Model != approvedModel || !run.LaunchedAt.Equal(proposedAt) ||
		run.At.Sub(run.LaunchedAt) != duration || run.SpendUSD != 0.125 {
		t.Fatalf("wrong Incoming run summary: %+v", run)
	}
	for _, p := range []runProposal{first, second} {
		v, _, err := j.Get(p.ID, opts.Now())
		must(t, err)
		if p == first && (v.Params["model"] != proposedModel || v.Frozen.Params["model"] != approvedModel || v.Frozen.OriginalModel != proposedModel) {
			t.Fatal("journal did not preserve the proposed and approved model variants")
		}
		if v.Status != "executed" || v.RunPGID <= 1 || v.RunnerState != approval.RunnerClosed ||
			(p == second && v.RunOutcome.Error != "stopped_at_quit") {
			t.Fatalf("wrong recorded lifecycle: %s, %s, %+v", v.Status, v.RunnerState, v.RunOutcome)
		}
		if (p == first && v.RunPGID != firstCall.PID) || (p == second && v.RunPGID != secondCall.PID) {
			t.Fatal("durable launch permit did not record the runner's group")
		}
		dir := filepath.Join(opts.StateDir, "runs", p.Runner)
		_, err = approval.CheckPrivate(dir, os.ModeDir|0o700)
		must(t, err)
		_, err = approval.CheckPrivate(filepath.Join(dir, "output"), 0o600)
		must(t, err)
		if _, err := os.Lstat(filepath.Join(dir, "prompt")); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("the duplicate prompt was kept")
		}
	}
}

func TestServeShutdownPreservesLeaderReportWhileDescendantDrains(t *testing.T) {
	t.Parallel()
	opts, dir, _ := runOptions(t)
	// Keep the TERM-ignoring descendant around for a distinct cleanup phase.
	opts.Supervision.Grace = 2 * time.Second
	key, prf := registerFixturePasskey(t, opts.StateDir)
	web, stop := signInBrowser(t, opts)
	p := proposeRun(t, opts.StateDir, "a", "leave fixture descendant")
	alias := proposeRun(t, opts.StateDir, "alias", "wait for entire tree")
	web.runCSRF(p)
	page := web.freezeRun(p, "", 200)
	web.request(http.MethodPost, "/approve", web.form(key, prf, page), 200)
	waitInvocation(t, dir)
	must(t, os.WriteFile(filepath.Join(dir, "finish"), nil, 0o600))
	web.waitFor(p.ID, "<code>runner_finished</code>")
	// A successful leader with a live checkout claim still holds the checkout.
	if page := web.freezeRun(alias, "", 200); !strings.Contains(page, "Checkout in use by "+p.Runner) {
		t.Fatalf("review did not say the checkout is still in use: %s", page)
	}
	stop()
	j, err := approval.OpenJournal(opts.StateDir, opts.Now(), "")
	must(t, err)
	defer j.Close()
	v, _, err := j.Get(p.ID, opts.Now())
	must(t, err)
	if v.RunnerState != approval.RunnerClosed || v.RunOutcome.Kind != approval.RunnerFinished ||
		v.RunOutcome.Text != "Done in the approved checkout." {
		t.Fatalf("shutdown lost the leader's successful report: %s %+v", v.RunnerState, v.RunOutcome)
	}
}

func TestServeStopsAnActiveRunWithoutStartingAnything(t *testing.T) {
	t.Parallel()
	opts, a, _ := runOptions(t)
	enableRunContinuation(t, opts.StateDir)
	key, prf := registerFixturePasskey(t, opts.StateDir)
	web, _ := signInBrowser(t, opts)
	p := proposeRun(t, opts.StateDir, "a", "stop fixture")
	web.runCSRF(p)
	page := web.freezeRun(p, "", 200)
	web.request(http.MethodPost, "/approve", web.form(key, prf, page), 200)
	call := waitInvocation(t, a)
	web.waitFor(p.ID, "Stop run")
	web.request(http.MethodPost, "/stop-run", url.Values{"id": {p.ID}}, 403)
	web.request(http.MethodPost, "/stop-run", url.Values{"id": {p.ID}, "csrf": {web.csrf}}, 303)
	web.waitFor(p.ID, "runner_closed")
	if !errors.Is(unix.Kill(call.PID, 0), unix.ESRCH) {
		t.Fatal("run closed without reaping its leader")
	}
	_, page = web.request(http.MethodGet, "/p/"+p.ID, nil, 200)
	if !strings.Contains(page, "<code>stopped</code>") {
		t.Fatal("manual stop reason not recorded")
	}
	// A closed run without an OpenCode session can never be continued: intake refuses it.
	if wire := submitContinuation(t, opts.StateDir, "a", "", p.Runner); string(wire) != `{"error":"continue_no_session"}` {
		t.Fatalf("a closed run without an OpenCode session was not refused: %s", wire)
	}
}

func TestServeContinuesClosedRunAfterRestart(t *testing.T) {
	t.Parallel()
	opts, a, _ := runOptions(t)
	enableRunContinuation(t, opts.StateDir)
	end := opts.Now().Add(3 * time.Second)
	originalNow := opts.Now
	var finished atomic.Bool
	opts.Now = func() time.Time {
		if finished.Load() {
			return end
		}
		return originalNow()
	}
	key, prf := registerFixturePasskey(t, opts.StateDir)
	web, stop := signInBrowser(t, opts)
	first := proposeRun(t, opts.StateDir, "a", "first fixture")
	web.runCSRF(first)
	page := web.freezeRun(first, "", 200)
	web.request(http.MethodPost, "/approve", web.form(key, prf, page), 200)
	waitInvocation(t, a)
	next := proposeContinuation(t, opts.StateDir, "a", "", first.Runner)
	checkRefusal := func(p runProposal, code string) {
		t.Helper()
		web.runCSRF(p)
		if page := web.freezeRun(p, "", 409); !strings.Contains(page, code) {
			t.Fatalf("expected %s, got %s", code, page)
		}
	}
	checkRefusal(next, "continue_running") // the earlier run can still close: the request stays pending
	if _, page := web.request(http.MethodGet, "/p/"+next.ID, nil, 200); !strings.Contains(page, "Review and approve") && !strings.Contains(page, "Resolve and review") {
		t.Fatal("a continuation waiting for its earlier run lost its review control")
	}
	refusedAtIntake := func(checkout, prior, code string) {
		t.Helper()
		if wire := submitContinuation(t, opts.StateDir, checkout, "", prior); string(wire) != `{"error":"`+code+`"}` {
			t.Fatalf("expected %s at intake, got %s", code, wire)
		}
	}
	refusedAtIntake("a", "run_01m7x1v080ec1r60r30c1g60r3", "continue_unknown")
	refusedAtIntake("b", first.Runner, "continue_other_target") // even while the earlier run is still running
	finished.Store(true)
	must(t, os.WriteFile(filepath.Join(a, "finish"), nil, 0o600))
	web.waitFor(first.ID, "runner_closed")
	refusedAtIntake("b", first.Runner, "continue_other_target")
	stop()
	for _, name := range []string{"finish", "invocation"} {
		must(t, os.Remove(filepath.Join(a, name)))
	}
	// The follow-up must find the ID by replay alone, without reading the old output.
	must(t, os.Remove(filepath.Join(opts.StateDir, "runs", first.Runner, "output")))
	web, _ = signInBrowser(t, opts)
	web.runCSRF(next)
	page = web.freezeRun(next, "", 200)
	wantFact := "continues " + first.Runner + " · test/one · ended " + end.UTC().Format(time.RFC3339Nano)
	if !strings.Contains(page, wantFact) || !strings.Contains(page, "test/two#high") || strings.Contains(page, fixtureOpenCodeSession) {
		t.Fatalf("review did not show prior run facts and the new model without the OpenCode ID: %s", page)
	}
	web.request(http.MethodPost, "/approve", web.form(key, prf, page), 200)
	call := waitInvocation(t, a)
	want := []string{"run", "--standalone", "--format", "json", "--auto", "--model", "test/two#high", "--session", fixtureOpenCodeSession}
	if !slices.Equal(call.Args, want) || call.Prompt != "follow-up fixture" || call.Cwd != a {
		t.Fatalf("unexpected continuation: %+v", call)
	}
	must(t, os.WriteFile(filepath.Join(a, "finish"), nil, 0o600))
	web.waitFor(next.ID, "runner_closed")
}

func TestRunRechecksContinuationBeforePreparingChild(t *testing.T) {
	t.Parallel()
	opts, _, _ := runOptions(t)
	var sup *supervisor.Supervisor
	j, err := approval.OpenJournalBeforeReplay(opts.StateDir, opts.Now(), "", func(lock *approval.InstanceLock) (func() error, error) {
		var err error
		sup, err = supervisor.Open(t.Context(), opts.StateDir, lock, *opts.Supervision)
		if err != nil {
			return nil, err
		}
		return sup.Close, nil
	})
	must(t, err)
	defer j.Close()
	defer sup.Close()
	cfg, err := actionexec.LoadRunSettings(opts.StateDir)
	must(t, err)
	h, err := actionexec.NewRunHandler(t.Context(), *cfg, opts.StateDir, j, sup, opts.Now)
	must(t, err)
	p, err := j.Add(approval.Request{Type: approval.Run, Agent: "fixture", Reason: "fixture", Params: approval.Object{
		"checkout": "a", "model": "test/one", "prompt": "must not run", "continue": "run_01m7x1v080ec1r60r30c1g60r3",
	}}, approval.PeerLabel{}, opts.Now())
	must(t, err)
	// Simulate an already frozen approval without trusting that preflight checked the reference.
	without := p
	without.Params = approval.Object{"checkout": "a", "model": "test/one", "prompt": "must not run"}
	r, err := h.Resolve(t.Context(), without)
	must(t, err)
	defer r.Pin.Close()
	f, err := r.Freeze(p, "")
	must(t, err)
	release, err := h.Reserve(&f, r.Pin.(*supervisor.Directory))
	must(t, err)
	defer release()
	must(t, j.ApproveAll([]approval.Frozen{f}, []byte("fixture-assertion"), nil, opts.Now()))
	v, err := j.StartAsserted(p.ID, opts.Now())
	must(t, err)
	must(t, h.Run(t.Context(), j, v, keychain.Secret{}))
	v, _, err = j.Get(p.ID, opts.Now())
	must(t, err)
	if v.Status != "failed" || v.Outcome == nil || v.Outcome.Error != "continue_unknown" {
		t.Fatalf("final pre-launch check did not refuse the unknown run: %v", v.Outcome)
	}
	if _, err := os.Stat(filepath.Join(opts.StateDir, "runs")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("a continuation with an unknown reference prepared a child")
	}
}

func TestServeAgentRunRefusesReplacementCheckout(t *testing.T) {
	t.Parallel()
	opts, a, _ := runOptions(t)
	key, prf := registerFixturePasskey(t, opts.StateDir)
	web, _ := signInBrowser(t, opts)
	p := proposeRun(t, opts.StateDir, "a", "never run outside the approved checkout")
	web.runCSRF(p)
	page := web.freezeRun(p, "", 200)
	must(t, os.Rename(a, a+"-old"))
	must(t, os.Mkdir(a, 0o700))
	must(t, os.WriteFile(filepath.Join(a, "state"), []byte(opts.StateDir), 0o600))
	web.request(http.MethodPost, "/approve", web.form(key, prf, page), 200)
	web.waitFor(p.ID, "checkout_changed")
	if _, err := os.Stat(filepath.Join(opts.StateDir, "runs")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("a swapped checkout prepared an execution")
	}
}

func TestServeAgentRunReviewsAndLaunchesLinkedWorktree(t *testing.T) {
	t.Setenv("FIXTURE_SERVICE_ONLY", "not-for-opencode")
	opts, a, _ := runOptions(t)
	root, tools := filepath.Join(filepath.Dir(a), "worktrees"), filepath.Join(filepath.Dir(a), "tools")
	worktree := filepath.Join(root, "feature")
	gitdir := filepath.Join(a, ".git", "worktrees", "feature")
	for _, dir := range []string{worktree, gitdir, tools} {
		must(t, os.MkdirAll(dir, 0o700))
	}
	for path, content := range map[string]string{
		filepath.Join(worktree, ".git"):    "gitdir: " + gitdir + "\n",
		filepath.Join(worktree, "state"):   opts.StateDir,
		filepath.Join(gitdir, "HEAD"):      "ref: refs/heads/feature-branch\n",
		filepath.Join(gitdir, "commondir"): "../..\n",
		filepath.Join(gitdir, "gitdir"):    filepath.Join(worktree, ".git") + "\n",
	} {
		must(t, os.WriteFile(path, []byte(content), 0o600))
	}
	settings, err := actionexec.LoadRunSettings(opts.StateDir)
	must(t, err)
	settings.Checkouts[0].Worktrees = root
	settings.Checkouts[1].Path = worktree // a distinct setting still refers to the same inode
	settings.Path = []string{tools}
	settings.Continue = true
	b, err := json.Marshal(settings)
	must(t, err)
	must(t, os.WriteFile(filepath.Join(opts.StateDir, "agent-runs.json"), b, 0o600))
	key, prf := registerFixturePasskey(t, opts.StateDir)
	web, _ := signInBrowser(t, opts)
	for _, checkout := range []string{"b", "unknown"} {
		if b := submitWorktreeRun(t, opts.StateDir, checkout); string(b) != `{"error":"worktree_root_unconfigured"}` {
			t.Fatalf("worktree proposal for %s: %s", checkout, b)
		}
	}
	var p runProposal
	must(t, json.Unmarshal(submitWorktreeRun(t, opts.StateDir, "a"), &p))
	web.runCSRF(p)
	page := web.freezeRun(p, "", 200)
	for _, want := range []string{"worktree of a", "feature-branch", "<dt>Checkout</dt><dd><pre><bdi>" + a,
		"<dt>Worktree</dt><dd><pre><bdi>" + worktree} {
		if !strings.Contains(page, want) {
			t.Fatalf("frozen review did not show %q", want)
		}
	}
	// Remove the back-link after freeze. The assertion must not authorize a launch.
	backlink := filepath.Join(gitdir, "gitdir")
	must(t, os.Remove(backlink))
	_, page = web.request(http.MethodPost, "/approve", web.form(key, prf, page), 409)
	if !strings.Contains(page, "worktree_backlink_invalid") {
		t.Fatal("approval did not identify the invalid back-link")
	}
	must(t, os.WriteFile(backlink, []byte(filepath.Join(worktree, ".git")+"\n"), 0o600))
	page = web.freezeRun(p, "", 200)
	// Keep the pinned tree's Git binding and branch valid after moving it. The
	// path now names a replacement, so neither directory may be launched.
	moved := worktree + "-old"
	must(t, os.Rename(worktree, moved))
	must(t, os.Mkdir(worktree, 0o700))
	must(t, os.WriteFile(backlink, []byte(filepath.Join(moved, ".git")+"\n"), 0o600))
	_, page = web.request(http.MethodPost, "/approve", web.form(key, prf, page), 409)
	if !strings.Contains(page, "checkout_changed") {
		t.Fatal("approval did not detect the replaced worktree path")
	}
	if _, err := os.Stat(filepath.Join(opts.StateDir, "runs")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("a replaced worktree prepared a run")
	}
	must(t, os.Remove(worktree))
	must(t, os.Rename(moved, worktree))
	must(t, os.WriteFile(backlink, []byte(filepath.Join(worktree, ".git")+"\n"), 0o600))
	page = web.freezeRun(p, "", 200)
	web.request(http.MethodPost, "/approve", web.form(key, prf, page), 200)
	call := waitInvocation(t, worktree)
	if call.Cwd != worktree || call.PWD != worktree || !strings.HasPrefix(call.Path, tools+":") || call.ServiceOnly != "" {
		t.Fatalf("unexpected worktree invocation: %+v", call)
	}
	alias := proposeRun(t, opts.StateDir, "alias", "same directory")
	if page := web.freezeRun(alias, "", 200); !strings.Contains(page, "Checkout in use by "+p.Runner) {
		t.Fatalf("a checkout alias did not share the busy claim: %s", page)
	}
	main := proposeRun(t, opts.StateDir, "a", "primary directory")
	web.freezeRun(main, "", 200) // same repository, different directory
	must(t, os.WriteFile(filepath.Join(worktree, "finish"), nil, 0o600))
	web.waitFor(p.ID, "runner_closed")
	// Another checkout or worktree name, even an alias of the same directory, never matches: intake refuses it.
	for _, checkout := range []string{"a", "alias"} {
		if wire := submitContinuation(t, opts.StateDir, checkout, "", p.Runner); string(wire) != `{"error":"continue_other_target"}` {
			t.Fatalf("intake allowed continuation from a different target or through a checkout alias: %s", wire)
		}
	}
	next := proposeContinuation(t, opts.StateDir, "a", "feature", p.Runner)
	web.runCSRF(next)
	page = web.freezeRun(next, "", 200)
	must(t, os.Remove(filepath.Join(worktree, "invocation")))
	web.request(http.MethodPost, "/approve", web.form(key, prf, page), 200)
	if call := waitInvocation(t, worktree); !slices.Equal(call.Args[len(call.Args)-2:], []string{"--session", fixtureOpenCodeSession}) {
		t.Fatalf("worktree continuation did not reuse the session: %+v", call)
	}
	web.waitFor(next.ID, "runner_closed")
}

func TestServeAgentRunDeliversReportToSignal(t *testing.T) {
	t.Parallel()
	const proposedModel, approvedModel = "test/two#low", "test/two#high"
	opts, dir, _ := runOptions(t)
	key, prf := registerFixturePasskey(t, opts.StateDir)
	const person = "act_01m6a6ft00e40r2081040g2081"
	const actor = "act_01m6a6ft00e40r2081040g2082"
	const token = "sig_fixture_record_key"
	posts := make(chan approval.Object, 32)
	caps := egresstest.CapabilitiesReply(t)
	server := egresstest.NewSignalServer(t, egresstest.Bearer("approval_app", token), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.RequestURI() == approval.SignalCapabilitiesPath && r.Header.Get("Authorization") == "Bearer "+token {
			io.WriteString(w, caps)
			return
		}
		if r.Method == http.MethodGet && r.URL.RequestURI() == "/api/questions" && r.Header.Get("Authorization") == "Bearer "+token {
			io.WriteString(w, `{"questions":[]}`)
			return
		}
		if r.Method == http.MethodGet && r.URL.RequestURI() == "/api/queue?limit=1&text=false&person="+person && r.Header.Get("Authorization") == "Bearer "+token {
			http.NotFound(w, r) // this fixture serves records and questions only
			return
		}
		if r.Method != http.MethodPost || r.URL.Path != "/api/app-records" || r.Header.Get("Authorization") != "Bearer "+token {
			t.Error("wrong record endpoint or credential")
			w.WriteHeader(400)
			return
		}
		b, err := io.ReadAll(r.Body)
		o, parseErr := approval.ParseObject(b)
		if err != nil || parseErr != nil {
			t.Error("invalid record body")
			w.WriteHeader(400)
			return
		}
		if strings.Contains(string(b), fixtureOpenCodeSession) || strings.Contains(string(b), `"session_id"`) {
			t.Error("Signal received the local OpenCode session ID")
		}
		select {
		case posts <- o:
		default:
			t.Error("too many record attempts")
		}
		w.WriteHeader(201)
		io.WriteString(w, `{"event_id":"evt_01m6a6ft00e81840g2081040g2","replayed":false}`)
	}))
	t.Cleanup(server.Close)
	settings, err := json.Marshal(actionexec.Settings{Signal: &actionexec.SignalSettings{Origin: server.URL, Actor: actor, Person: person, Handle: "fixture"}})
	must(t, err)
	must(t, os.WriteFile(filepath.Join(opts.StateDir, "action-providers.json"), settings, 0o600))
	seedFastVault(t, opts.StateDir)
	must(t, vault.Put(opts.StateDir, vault.Binding{Service: "signal", Origin: server.URL, Account: actor, Use: "records"}, token))
	web, _ := signInBrowser(t, opts)
	p := proposeRunModel(t, opts.StateDir, "a", "report fixture", proposedModel)
	web.runCSRF(p)
	page := web.freezeRun(p, approvedModel, 200)
	web.request(http.MethodPost, "/approve", web.form(key, prf, page), 200)
	waitInvocation(t, dir)
	must(t, os.WriteFile(filepath.Join(dir, "finish"), nil, 0o600))
	var seen []string
	timer := time.NewTimer(8 * time.Second)
	defer timer.Stop()
	for {
		select {
		case <-timer.C:
			t.Fatalf("did not deliver ordered run records: %v", seen)
		case o := <-posts:
			m := o["metadata"].(approval.Object)
			if m["proposal"] != p.ID {
				continue // includes the child's first proposal
			}
			kind := o["type"].(string)
			seen = append(seen, kind)
			if o["subject"] != "agent-run:fixture:"+strings.TrimPrefix(p.Runner, "run_") || m["person"] != person {
				t.Fatal("wrong Signal run subject")
			}
			if kind == "app.action.proposed" || kind == "app.action.approved" {
				sealed := o["sealed"].(approval.Object)["metadata"].(approval.Object)
				model := sealed["params"].(approval.Object)["model"]
				if (kind == "app.action.proposed" && model != proposedModel) ||
					(kind == "app.action.approved" && (model != approvedModel || sealed["original_model"] != proposedModel)) {
					t.Fatalf("%s did not carry the full model variants", kind)
				}
			}
			if kind == "app.runner.finished" {
				s := o["sealed"].(approval.Object)
				text := s["metadata"].(approval.Object)["report"]
				if m["report"] != nil || m["from"] != "runner" || m["runner_id"] != p.Runner ||
					s["level"] != "owner+agents" || text != "Done in the approved checkout." {
					t.Fatal("the final report was not sent sealed and attributed")
				}
			}
			if kind == "app.runner.closed" {
				want := []string{"app.action.proposed", "app.action.approved", "app.action.started", "app.action.executed",
					"app.runner.working", "app.runner.finished", "app.runner.closed"}
				if !reflect.DeepEqual(seen, want) {
					t.Fatalf("runner outbox order: %v", seen)
				}
				return
			}
		}
	}
}
