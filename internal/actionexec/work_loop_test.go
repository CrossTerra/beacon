package actionexec

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/keychain"
	"github.com/CrossTerra/beacon/internal/opencodeserver"
	"github.com/CrossTerra/beacon/internal/supervisor"
)

const fakeSession = "ses_fakeworkloop01"

// fakeOpenCodeServe stands in for `opencode serve`: the test binary, launched by the real supervisor,
// answers the API calls the work loop makes and logs them to fake-opencode.log in its directory.
func fakeOpenCodeServe(args []string) int {
	port := ""
	for i, a := range args {
		if a == "--port" && i+1 < len(args) {
			port = args[i+1]
		}
	}
	password := os.Getenv("OPENCODE_SERVER_PASSWORD")
	logf, err := os.OpenFile("fake-opencode.log", os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
	if err != nil || port == "" || password == "" {
		return 2
	}
	var mu sync.Mutex
	logLine := func(format string, a ...any) {
		mu.Lock()
		defer mu.Unlock()
		fmt.Fprintf(logf, format+"\n", a...)
	}
	logLine("env OPENCODE_CONFIG=%t BEACON_STATE_DIR=%t BEACON_BIN=%t", os.Getenv("OPENCODE_CONFIG") != "",
		os.Getenv("BEACON_STATE_DIR") != "", os.Getenv("BEACON_BIN") != "")
	var subscribers []chan string // every subscriber gets every event, as OpenCode's stream does
	emit := func(typ, data string) {
		e := fmt.Sprintf(`{"type":%q,"created":%d,"data":{"sessionID":%q%s}}`, typ, time.Now().UnixMilli(), fakeSession, data)
		mu.Lock()
		defer mu.Unlock()
		for _, c := range subscribers {
			c <- e
		}
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if u, p, ok := r.BasicAuth(); !ok || u != "opencode" || p != password {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		body, _ := io.ReadAll(r.Body)
		logLine("%s %s %s", r.Method, r.URL.Path, bytes.TrimSpace(body))
		switch {
		case r.URL.Path == "/api/info":
			fmt.Fprint(w, `{"version":"2.2.6"}`)
		case r.Method == "POST" && r.URL.Path == "/api/session":
			fmt.Fprintf(w, `{"data":{"id":%q}}`, fakeSession)
		case r.Method == "PUT":
			w.WriteHeader(http.StatusNoContent)
		case strings.HasSuffix(r.URL.Path, "/prompt"):
			var m struct{ Text string }
			_ = json.Unmarshal(body, &m)
			fmt.Fprint(w, `{"data":{"id":"msg_fake1"}}`)
			go func() {
				emit("session.inbox.delivered", `,"inboxID":"msg_fake1"`)
				emit("session.execution.started", "")
				emit("session.text.ended", fmt.Sprintf(`,"text":%q`, "fake reply to: "+m.Text))
				emit("session.usage.updated", `,"cost":0.25`)
				emit("session.execution.succeeded", "")
			}()
		case strings.HasSuffix(r.URL.Path, "/interrupt"):
			fmt.Fprint(w, `{"data":true}`)
		case r.URL.Path == "/api/event":
			events := make(chan string, 64)
			mu.Lock()
			subscribers = append(subscribers, events)
			mu.Unlock()
			w.Header().Set("Content-Type", "text/event-stream")
			flusher := w.(http.Flusher)
			fmt.Fprint(w, ": connected\n\n")
			flusher.Flush()
			for {
				select {
				case e := <-events:
					fmt.Fprintf(w, "data: %s\n\n", e)
					flusher.Flush()
				case <-r.Context().Done():
					return
				}
			}
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})
	if err := http.ListenAndServe("127.0.0.1:"+port, mux); err != nil {
		return 1
	}
	return 0
}

func TestWorkLoopStartsServesAndStops(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("the supervisor refuses root")
	}
	exe, err := os.Executable()
	checkWorktreeFixture(t, err)
	opencode, err := VetOpenCode(exe)
	if err != nil {
		t.Skipf("the test binary cannot stand in for OpenCode here: %v", err)
	}
	root := t.TempDir()
	state := filepath.Join(root, "state")
	checkout := filepath.Join(root, "playbook")
	checkWorktreeFixture(t, approval.PrivateDir(state))
	checkWorktreeFixture(t, os.Mkdir(checkout, 0o700))
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	now := time.Now
	var sup *supervisor.Supervisor
	j, err := approval.OpenJournalBeforeReplay(state, now(), "", func(lock *approval.InstanceLock) (func() error, error) {
		var err error
		sup, err = supervisor.Open(ctx, state, lock, supervisor.Options{})
		return nil, err
	})
	checkWorktreeFixture(t, err)
	t.Cleanup(func() { sup.Close(); j.Close() })
	settings := RunSettings{Opencode: opencode, OpenCodeExplicit: true, Models: []string{"fixture/model#high"},
		Checkouts: []Checkout{{Name: "playbook", Path: checkout}},
		WorkLoop:  &WorkLoopSettings{Checkout: "playbook", Model: "fixture/model#high", Agent: "work-loop"}}
	runs, err := NewRunHandler(ctx, settings, state, j, sup, now)
	checkWorktreeFixture(t, err)
	if NewWorkLoopHandler(runs, state, "", now) != nil {
		t.Fatal("a work loop without a Beacon executable")
	}
	h := NewWorkLoopHandler(runs, state, "/usr/bin/true", now)
	if h.wakeEvery != DefaultWakeMinutes*time.Minute {
		t.Fatalf("wake interval %v", h.wakeEvery)
	}
	workLoopWakePoll, h.wakeEvery = 50*time.Millisecond, 0 // no interval wake-ups until the test asks
	t.Cleanup(func() { workLoopWakePoll = 10 * time.Second })
	p, err := h.Propose(j)
	checkWorktreeFixture(t, err)
	if p.Agent != approval.WorkLoopAgent || p.Params["agent"] != "work-loop" || p.WindowEligible() || p.BatchEligible() || !p.SignalLocalOnly {
		t.Fatalf("proposal %+v", p)
	}
	resolved, err := h.Resolve(ctx, p)
	checkWorktreeFixture(t, err)
	f, err := resolved.Freeze(p, "")
	checkWorktreeFixture(t, err)
	if _, err := h.Unlock(&f, make([]byte, 32)); err == nil {
		t.Fatal("the work loop accepted a vault key")
	}
	checkWorktreeFixture(t, j.ApproveAll([]approval.Frozen{f}, []byte("fixture credential"), nil, now()))
	v, err := j.StartAsserted(p.ID, now())
	checkWorktreeFixture(t, err)
	checkWorktreeFixture(t, h.Run(ctx, j, v, keychain.Secret{}))
	v, _, err = j.Get(p.ID, now())
	if err != nil || v.Status != "executed" {
		t.Fatalf("after Run: %s %v", v.Status, err)
	}
	if _, err := h.Propose(j); err == nil {
		t.Fatal("proposed a second loop while one runs")
	}
	waitFor := func(what string, ok func(WorkLoopStatus) bool) WorkLoopStatus {
		t.Helper()
		deadline := time.Now().Add(20 * time.Second)
		for {
			s := h.Status()
			if ok(s) {
				return s
			}
			if time.Now().After(deadline) {
				t.Fatalf("waiting for %s: %+v", what, s)
			}
			time.Sleep(50 * time.Millisecond)
		}
	}
	s := waitFor("the opening reply", func(s WorkLoopStatus) bool {
		for _, e := range s.Entries {
			if e.Text == "fake reply to: "+WorkLoopOpening {
				return s.State == "idle"
			}
		}
		return false
	})
	time.Sleep(200 * time.Millisecond) // a second subscription would deliver its copies by now
	replies := 0
	for _, e := range h.Status().Entries {
		if e.Text == "fake reply to: "+WorkLoopOpening {
			replies++
		}
	}
	if replies != 1 {
		t.Fatalf("the reply is in the transcript %d times", replies)
	}
	if s.Cost != 0.25 || s.Session != fakeSession || s.Proposal != p.ID {
		t.Fatalf("status %+v", s)
	}
	// A message the person confirmed reaches the session; one for another session does not.
	if err := h.Send("ses_other01", "hello", opencodeserver.Queue); err == nil {
		t.Fatal("sent to another session")
	}
	checkWorktreeFixture(t, h.Send(fakeSession, "Work on the flaky test first.", opencodeserver.Steer))
	waitFor("the message's reply", func(s WorkLoopStatus) bool {
		for _, e := range s.Entries {
			if e.Text == "fake reply to: Work on the flaky test first." {
				return true
			}
		}
		return false
	})
	// A proposal the loop made that ends wakes it with Beacon's own facts; one from elsewhere does not.
	h.mu.Lock()
	job := h.loop.job
	h.mu.Unlock()
	post := approval.Request{Type: approval.Post, Agent: "loop", Reason: "r", Params: approval.Object{"workspace": "T1", "channel": "C1", "thread_ts": nil, "text": "hi"}}
	mine, err := j.Add(post, approval.PeerLabel{RunID: job}, now())
	checkWorktreeFixture(t, err)
	other, err := j.Add(post, approval.PeerLabel{}, now())
	checkWorktreeFixture(t, err)
	if mine.BatchEligible() {
		t.Fatal("a proposal from the work loop can join a batch")
	}
	checkWorktreeFixture(t, j.Decline(other.ID, "", now()))
	checkWorktreeFixture(t, j.Decline(mine.ID, "Not now.", now()))
	wakeText := "Beacon: proposals you made have ended: " + mine.ID + " (slack.post) declined. Check them with beacon_action_status and carry on."
	waitFor("the wake-up", func(s WorkLoopStatus) bool {
		for _, e := range s.Entries {
			if e.Text == "fake reply to: "+wakeText {
				return true
			}
		}
		return false
	})
	for _, e := range h.Status().Entries {
		if strings.Contains(e.Text, other.ID) || strings.Contains(e.Text, "Not now.") {
			t.Fatal("a wake-up named another proposal or copied the note")
		}
	}
	// A question the loop asked wakes it when it is answered; another job's question does not (DEC-126).
	const asked, othersQuestion = "evt_01ma0wx349f00tps57vdj7v1bb", "evt_01ma0wx349f00tps57vdj7v1bc"
	h.QuestionAsked(job, asked)
	h.QuestionAsked("run_01m6a6ft00e81840g2081040g9", othersQuestion)
	h.QuestionEnded(othersQuestion)
	h.QuestionEnded(asked)
	h.QuestionEnded(asked) // heard twice, said once
	answerText := "Beacon: questions you asked were answered or withdrawn: " + asked + ". Read them with get_answer and carry on."
	waitFor("the answer wake-up", func(s WorkLoopStatus) bool {
		for _, e := range s.Entries {
			if e.Text == "fake reply to: "+answerText {
				return true
			}
		}
		return false
	})
	for _, e := range h.Status().Entries {
		if strings.Contains(e.Text, othersQuestion) {
			t.Fatal("a wake-up named another job's question")
		}
	}
	// The transcript says what Beacon posted and who wrote it.
	sent := map[string]string{}
	for _, e := range h.Status().Entries {
		if e.Kind == opencodeserver.Sent {
			sent[e.Text] = e.Status
		}
	}
	if sent[WorkLoopOpening] != "beacon" || sent["Work on the flaky test first."] != "person" || sent[wakeText] != "beacon" ||
		sent[answerText] != "beacon" || len(sent) != 4 {
		t.Fatalf("sent entries %v", sent)
	}
	h.mu.Lock()
	h.wakeEvery = 100 * time.Millisecond
	h.mu.Unlock()
	waitFor("the interval wake-up", func(s WorkLoopStatus) bool {
		for _, e := range s.Entries {
			if strings.HasPrefix(e.Text, "fake reply to: Beacon: ") && strings.HasSuffix(e.Text, "passed with nothing new. Look for work.") {
				return true
			}
		}
		return false
	})
	log, err := os.ReadFile(filepath.Join(checkout, "fake-opencode.log"))
	checkWorktreeFixture(t, err)
	for _, want := range []string{
		"env OPENCODE_CONFIG=true BEACON_STATE_DIR=true BEACON_BIN=true",
		`POST /api/session {"agent":"work-loop","location":{"directory":"` + checkout,
		`"model":{"id":"model","providerID":"fixture","variant":"high"}`,
		"PUT /api/experimental/session/" + fakeSession + "/instructions/entries/beacon",
		`POST /api/session/` + fakeSession + `/prompt {"delivery":"queue","text":"Start your work loop."}`,
	} {
		if !strings.Contains(string(log), want) {
			t.Fatalf("fake server log lacks %q:\n%s", want, log)
		}
	}
	config, err := os.ReadFile(filepath.Join(state, OpenCodeConfigDir, "opencode.json"))
	checkWorktreeFixture(t, err)
	if !strings.Contains(string(config), filepath.Join(state, OpenCodeConfigDir, "gate")) || !strings.Contains(string(config), `"mcp"`) {
		t.Fatalf("config %s", config)
	}
	if _, err := os.Stat(filepath.Join(state, OpenCodeConfigDir, "gate", "index.js")); err != nil {
		t.Fatal(err)
	}
	checkWorktreeFixture(t, h.Stop())
	waitFor("the loop to stop", func(s WorkLoopStatus) bool { return s.State == "stopped" })
	transcripts, _ := filepath.Glob(filepath.Join(state, workLoopDir, "run_*", "transcript.jsonl"))
	if len(transcripts) != 1 {
		t.Fatalf("transcripts %v", transcripts)
	}
	if b, _ := os.ReadFile(transcripts[0]); !bytes.Contains(b, []byte("fake reply to:")) {
		t.Fatalf("transcript %s", b)
	}
	// The checkout is free again, and a new loop can be proposed.
	if _, err := h.Propose(j); err != nil {
		t.Fatalf("propose after stop: %v", err)
	}
}

func TestWorkLoopSettings(t *testing.T) {
	dir := t.TempDir()
	checkout := filepath.Join(dir, "playbook")
	checkWorktreeFixture(t, os.Mkdir(checkout, 0o700))
	write := func(workLoop string) (*RunSettings, error) {
		t.Helper()
		body := fmt.Sprintf(`{"opencode":"/usr/bin/true","models":["a/b"],"checkouts":[{"name":"playbook","path":%q}]%s}`, checkout, workLoop)
		checkWorktreeFixture(t, os.WriteFile(filepath.Join(dir, runSettingsName), []byte(body), 0o600))
		return ReadRunSettings(dir)
	}
	s, err := write(`,"work_loop":{"checkout":"playbook","model":"a/b","agent":"work-loop","wake_minutes":15}`)
	if err != nil || s.WorkLoop == nil || s.WorkLoop.Wake() != 15*time.Minute || s.WorkLoop.Params()["agent"] != "work-loop" {
		t.Fatalf("settings %+v %v", s, err)
	}
	if s, err := write(`,"work_loop":{"checkout":"playbook","model":"a/b"}`); err != nil || s.WorkLoop.Wake() != DefaultWakeMinutes*time.Minute {
		t.Fatalf("default wake: %+v %v", s, err)
	}
	for _, bad := range []string{
		`,"work_loop":{"checkout":"other","model":"a/b"}`,
		`,"work_loop":{"checkout":"playbook","model":"c/d"}`,
		`,"work_loop":{"checkout":"playbook","model":"a/b","agent":"Bad Agent"}`,
		`,"work_loop":{"checkout":"playbook","model":"a/b","wake_minutes":-1}`,
		`,"work_loop":{"checkout":"playbook","model":"a/b","extra":true}`,
	} {
		if _, err := write(bad); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
}

func TestSplitModel(t *testing.T) {
	for in, want := range map[string][3]string{
		"anthropic/claude-x":         {"anthropic", "claude-x", ""},
		"openai/gpt-6#high":          {"openai", "gpt-6", "high"},
		"openrouter/anthropic/x#low": {"openrouter", "anthropic/x", "low"},
	} {
		p, n, v := splitModel(in)
		if [3]string{p, n, v} != want {
			t.Errorf("splitModel(%q) = %q %q %q", in, p, n, v)
		}
	}
}

func TestRunsGetBeaconsOpenCodeConfig(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, "state")
	checkWorktreeFixture(t, approval.PrivateDir(state))
	executable, err := VetOpenCode("/usr/bin/true")
	checkWorktreeFixture(t, err)
	h, err := NewRunHandler(context.Background(), RunSettings{Opencode: executable, OpenCodeExplicit: true, Models: []string{"a/b"},
		Checkouts: []Checkout{{Name: "c", Path: dir}}}, state, nil, nil, nil)
	checkWorktreeFixture(t, err)
	has := func(env []string, name string) bool {
		for _, e := range env {
			if strings.HasPrefix(e, name+"=") {
				return true
			}
		}
		return false
	}
	cmd, err := h.prepare("run_01m6a6ft00e81840g2081040g3", "brief", "a/b", "main", "", nil)
	checkWorktreeFixture(t, err)
	cmd.Output.Close()
	if has(cmd.Env, "OPENCODE_CONFIG") {
		t.Fatal("a run got Beacon's config before the service set it up")
	}
	h.UseBeaconConfig(state, "/usr/bin/true")
	cmd, err = h.prepare("run_01m6a6ft00e81840g2081040g4", "brief", "a/b", "main", "", nil)
	checkWorktreeFixture(t, err)
	cmd.Output.Close()
	for _, name := range []string{"OPENCODE_CONFIG", "BEACON_BIN", "BEACON_STATE_DIR"} {
		if !has(cmd.Env, name) {
			t.Fatalf("run environment lacks %s: %v", name, cmd.Env)
		}
	}
	if has(h.env, "OPENCODE_CONFIG") {
		t.Fatal("prepare changed the handler's base environment")
	}
}

// Beacon's instruction entry names the configured checkouts, their worktree roots and the models (DEC-127).
func TestWorkLoopInstructionsNameCheckoutsAndModels(t *testing.T) {
	text := workLoopInstructions(RunSettings{Models: []string{"a/b", "c/d#high"}, Checkouts: []Checkout{
		{Name: "monorepo", Path: "/Users/me/Repos/monorepo", Worktrees: "/Users/me/Repos/.worktrees/monorepo"},
		{Name: "playbook", Path: "/Users/me/Repos/playbook"},
	}})
	for _, want := range []string{WorkLoopInstructions,
		"- monorepo: /Users/me/Repos/monorepo (worktree root /Users/me/Repos/.worktrees/monorepo)",
		"- playbook: /Users/me/Repos/playbook (no worktrees)", "Configured models: a/b, c/d#high."} {
		if !strings.Contains(text, want) {
			t.Fatalf("instructions lack %q:\n%s", want, text)
		}
	}
}
