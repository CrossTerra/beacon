package main

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/CrossTerra/beacon/internal/actsocket"
	"github.com/CrossTerra/beacon/internal/approval"
)

type actCLIResult struct {
	code int
	out  map[string]any
	raw  string
}

// execActCLI runs the command without failing the test, so it can run on another goroutine.
func execActCLI(t *testing.T, dir string, args ...string) actCLIResult {
	a, stdout, stderr := previewCLI()
	code := a.main(t.Context(), append([]string{"act", "--state-dir", dir}, args...))
	return actCLIResult{code: code, raw: strings.TrimSpace(stdout.String() + stderr.String())}
}

func (r actCLIResult) parse(t *testing.T) actCLIResult {
	t.Helper()
	if r.raw != "" {
		if err := json.Unmarshal([]byte(r.raw), &r.out); err != nil {
			t.Fatalf("printed %q: %v", r.raw, err)
		}
	}
	return r
}

func runActCLI(t *testing.T, dir string, args ...string) actCLIResult {
	t.Helper()
	return execActCLI(t, dir, args...).parse(t)
}

// asJSON compares documents as printed, so int64 and float64 numbers agree.
func asJSON(t *testing.T, v any) any {
	t.Helper()
	b, err := json.Marshal(v)
	must(t, err)
	var out any
	must(t, json.Unmarshal(b, &out))
	return out
}

func waitEntries(t *testing.T, r actCLIResult) []map[string]any {
	t.Helper()
	raw, ok := r.out["proposals"].([]any)
	if !ok {
		t.Fatalf("no proposals in %s", r.raw)
	}
	out := make([]map[string]any, len(raw))
	for i, e := range raw {
		out[i] = e.(map[string]any)
	}
	return out
}

func TestActWaitParsesIDsAndFlags(t *testing.T) {
	const a, b = "apr_01m6a6ft00e81840g2081040a1", "apr_01m6a6ft00e81840g2081040b2"
	app, _, _ := previewCLI()
	many := make([]string, actsocket.MaxStatusBatch+1)
	for i := range many {
		many[i] = fmt.Sprintf("apr_01m6a6ft00e81840g2081040%02d", i)
	}
	for _, tc := range []struct {
		args    []string
		targets []actWaitTarget
		ended   bool
		timeout time.Duration
	}{
		{[]string{a}, []actWaitTarget{{a, 0}}, false, actsocket.MaxWait * time.Second},
		{[]string{a, "--after", "4", "--timeout", "9"}, []actWaitTarget{{a, 4}}, false, 9 * time.Second},
		{[]string{a + "@3", b, "--until", "ended", "--timeout", "86400"}, []actWaitTarget{{a, 3}, {b, 0}}, true, 24 * time.Hour},
		{[]string{"--until=ended", a, b + "@0"}, []actWaitTarget{{a, 0}, {b, 0}}, true, actsocket.MaxWait * time.Second},
		{[]string{a, "--until", "changed", b + "@12"}, []actWaitTarget{{a, 0}, {b, 12}}, false, actsocket.MaxWait * time.Second},
		{many[:actsocket.MaxStatusBatch], func() []actWaitTarget {
			out := make([]actWaitTarget, actsocket.MaxStatusBatch)
			for i := range out {
				out[i] = actWaitTarget{many[i], 0}
			}
			return out
		}(), false, actsocket.MaxWait * time.Second},
	} {
		targets, ended, timeout, ok, err := app.parseActWait(tc.args)
		if err != nil || !ok || !reflect.DeepEqual(targets, tc.targets) || ended != tc.ended || timeout != tc.timeout {
			t.Errorf("%v: got %v %v %v %v %v", tc.args, targets, ended, timeout, ok, err)
		}
	}
	for name, args := range map[string][]string{
		"no ids":             {},
		"21 ids":             many,
		"duplicate":          {a, a + "@2"},
		"bad id":             {"apr_wrong"},
		"empty version":      {a + "@"},
		"signed version":     {a + "@+1"},
		"negative version":   {a + "@-1"},
		"two versions":       {a + "@1@2"},
		"overflow version":   {a + "@99999999999999999999"},
		"after with many":    {a, b, "--after", "1"},
		"after with version": {a + "@1", "--after", "1"},
		"negative after":     {a, "--after", "-1"},
		"unknown until":      {a, "--until", "finished"},
		"zero timeout":       {a, "--timeout", "0"},
		"changed over 300":   {a, "--timeout", "301"},
		"ended over 24h":     {a, "--until", "ended", "--timeout", "86401"},
	} {
		if _, _, _, ok, err := app.parseActWait(args); ok && err == nil {
			t.Errorf("%s: accepted %v", name, args)
		}
	}
}

func TestActGetReturnsWhatActionStatusReturns(t *testing.T) {
	dir, j, _ := mcpActFixture(t, actsocket.Options{Enabled: []approval.Action{approval.Run}})
	own, foreign := addMCPRun(t, j, ""), addMCPRun(t, j, mcpTestRun)
	got := runActCLI(t, dir, "get", own.ID)
	single := callMCPAction(t.Context(), dir, mcpActionStatus, "fixture", approval.Object{"proposal_id": own.ID})
	if got.code != 0 || !reflect.DeepEqual(asJSON(t, got.out), asJSON(t, single)) || got.out["runner_id"] != own.RunnerID {
		t.Fatalf("get: exit %d %s\nwant %v", got.code, got.raw, single)
	}
	if got := runActCLI(t, dir, "get", foreign.ID); got.code != 1 || got.out["error"] != "not_found" {
		t.Fatalf("another run's proposal: exit %d %s", got.code, got.raw)
	}
}

func TestActWaitChecksOwnershipPerID(t *testing.T) {
	dir, j, _ := mcpActFixture(t, actsocket.Options{Enabled: []approval.Action{approval.Run}})
	own, foreign := addMCPRun(t, j, ""), addMCPRun(t, j, mcpTestRun)
	got := runActCLI(t, dir, "wait", foreign.ID, own.ID+"@1", "--timeout", "1")
	entries := waitEntries(t, got)
	single := callMCPAction(t.Context(), dir, mcpActionStatus, "fixture", approval.Object{"proposal_id": own.ID})
	single["ended"] = false
	if got.code != actWaitTimedOut || got.out["result"] != "timeout" || len(entries) != 2 ||
		entries[0]["proposal_id"] != foreign.ID || entries[0]["error"] != "not_found" || entries[0]["status"] != nil ||
		!reflect.DeepEqual(asJSON(t, entries[1]), asJSON(t, single)) {
		t.Fatalf("exit %d %s", got.code, got.raw)
	}
	// With no readable ID nothing can end the wait, so it does not start.
	start := time.Now()
	if got := runActCLI(t, dir, "wait", foreign.ID, "--until", "ended", "--timeout", "60"); got.code != 1 || got.out["result"] != "refused" || time.Since(start) > 10*time.Second {
		t.Fatalf("all refused: exit %d %s", got.code, got.raw)
	}
}

func TestActWaitKeepsSupervisedScope(t *testing.T) {
	dir, j, _ := mcpActFixture(t, actsocket.Options{Enabled: []approval.Action{approval.Run, approval.Rules},
		Attribute: func(int) (string, error) { return mcpTestRun, nil }})
	rules, err := j.Add(approval.Request{Type: approval.Rules, Agent: "fixture", Reason: "fixture", Params: approval.Object{
		"base": strings.Repeat("a", 64), "rules": "rules: []\n", "private": "{}",
	}}, approval.PeerLabel{RunID: mcpTestRun}, signalSetupTime)
	must(t, err)
	own, shared := addMCPRun(t, j, mcpTestRun), addMCPRun(t, j, "")
	got := runActCLI(t, dir, "wait", rules.ID, shared.ID, own.ID, "--until", "ended", "--timeout", "1")
	entries := waitEntries(t, got)
	if got.code != actWaitTimedOut || entries[0]["error"] != "forbidden" || entries[0]["proposal_id"] != rules.ID ||
		entries[1]["error"] != "not_found" || entries[1]["proposal_id"] != shared.ID || entries[2]["proposal_id"] != own.ID || entries[2]["status"] != "pending" {
		t.Fatalf("exit %d %s", got.code, got.raw)
	}
	if got := runActCLI(t, dir, "get", rules.ID); got.code != 1 || got.out["error"] != "forbidden" {
		t.Fatalf("get: exit %d %s", got.code, got.raw)
	}
}

func TestActWaitUntilEndedOutlastsTheRunsStart(t *testing.T) {
	dir, j, _ := mcpActFixture(t, actsocket.Options{Enabled: []approval.Action{approval.Run}})
	at := signalSetupTime
	other, run := addMCPRun(t, j, ""), addMCPRun(t, j, "")
	done := make(chan actCLIResult, 1)
	go func() {
		done <- execActCLI(t, dir, "wait", other.ID+"@1", run.ID+"@1", "--until", "ended", "--timeout", "120")
	}()
	stillWaiting := func(step string) {
		t.Helper()
		select {
		case got := <-done:
			t.Fatalf("%s ended the wait: exit %d %s", step, got.code, got.raw)
		case <-time.After(time.Second):
		}
	}
	stillWaiting("a pending run")
	f, err := approval.Freeze(run, approval.Binding{Account: "linux:user:fixture", Destination: approval.Object{"checkout_id": "vol:1/inode:2", "branch": "main"}}, "")
	must(t, err)
	must(t, j.ApproveAll([]approval.Frozen{f}, []byte("fixture"), nil, at))
	_, err = j.StartAsserted(run.ID, at)
	must(t, err)
	_, err = j.ClaimRunDispatch(run.ID, 42, at)
	must(t, err)
	must(t, j.SetResult(run.ID, approval.Result{ConfirmedBy: "reply"}, at))
	must(t, j.RecordRunner(run.ID, approval.RunnerEvent{Kind: approval.RunnerWorking}, at))
	stillWaiting("the run's launch")
	if launched := runActCLI(t, dir, "wait", run.ID+"@1", "--timeout", "5"); launched.code != 0 || waitEntries(t, launched)[0]["status"] != "executed" {
		t.Fatalf("--until changed did not return at launch: exit %d %s", launched.code, launched.raw)
	}
	must(t, j.RecordRunner(run.ID, approval.RunnerEvent{Kind: approval.RunnerFinished, Text: "private report"}, at))
	select {
	case got := <-done:
		got = got.parse(t)
		entries := waitEntries(t, got)
		if got.code != 0 || got.out["until"] != "ended" || got.out["result"] != "met" || len(entries) != 2 ||
			entries[0]["proposal_id"] != run.ID || entries[0]["ended"] != true || entries[0]["runner_event"] != "app.runner.finished" ||
			entries[0]["runner_id"] != run.RunnerID || entries[1]["proposal_id"] != other.ID || entries[1]["ended"] != false ||
			strings.Contains(got.raw, "private report") {
			t.Fatalf("exit %d %s", got.code, got.raw)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("the run's finish did not end the wait")
	}
}

func TestActWaitUntilEndedForActionsWithoutARun(t *testing.T) {
	dir, j, _ := mcpActFixture(t, actsocket.Options{Enabled: []approval.Action{approval.PRCreate, approval.Run}})
	at := signalSetupTime
	p, err := j.Add(approval.Request{Type: approval.PRCreate, Agent: "fixture", Reason: "fixture", Params: approval.Object{
		"repo": "acme/project", "head": "topic", "head_sha": strings.Repeat("a", 40), "base": "main", "title": "draft title", "body": "draft body", "draft": true,
	}}, approval.PeerLabel{}, at)
	must(t, err)
	pending := addMCPRun(t, j, "")
	if got := runActCLI(t, dir, "wait", p.ID, pending.ID, "--until", "ended", "--timeout", "1"); got.code != actWaitTimedOut || got.out["result"] != "timeout" {
		t.Fatalf("a pending PR ended the wait: exit %d %s", got.code, got.raw)
	}
	f, err := approval.Freeze(p, approval.Binding{Origin: "https://api.github.com", Account: "github:user:1",
		Destination: approval.Object{"repository_id": int64(1), "base": "main", "head": "topic"}}, "")
	must(t, err)
	must(t, j.ApproveAll([]approval.Frozen{f}, []byte("fixture"), nil, at))
	_, err = j.StartAsserted(p.ID, at)
	must(t, err)
	must(t, j.SetResult(p.ID, approval.Result{ConfirmedBy: "reply", Native: "github:pr:acme/project#7", Text: approval.PRCreated}, at))
	got := runActCLI(t, dir, "wait", pending.ID, p.ID, "--until", "ended", "--timeout", "60")
	entries := waitEntries(t, got)
	if got.code != 0 || entries[0]["proposal_id"] != p.ID || entries[0]["status"] != "executed" || entries[0]["ended"] != true ||
		entries[0]["pr_url"] != "https://github.com/acme/project/pull/7" || entries[1]["ended"] != false {
		t.Fatalf("exit %d %s", got.code, got.raw)
	}
	_, err = j.Withdraw(pending.ID, "", at)
	must(t, err)
	if got := runActCLI(t, dir, "wait", pending.ID, "--until", "ended", "--timeout", "60"); got.code != 0 || waitEntries(t, got)[0]["status"] != "withdrawn" {
		t.Fatalf("a withdrawn run did not end the wait: exit %d %s", got.code, got.raw)
	}
}

func TestActWaitTimesOutWithItsOwnExitStatus(t *testing.T) {
	dir, j, _ := mcpActFixture(t, actsocket.Options{Enabled: []approval.Action{approval.Run}})
	p := addMCPRun(t, j, "")
	for _, until := range []string{"changed", "ended"} {
		start := time.Now()
		got := runActCLI(t, dir, "wait", p.ID+"@1", "--until", until, "--timeout", "2")
		if elapsed := time.Since(start); got.code != actWaitTimedOut || got.out["until"] != until || got.out["result"] != "timeout" ||
			elapsed < 2*time.Second || elapsed > 15*time.Second || waitEntries(t, got)[0]["version"] != float64(1) {
			t.Fatalf("%s: exit %d after %v: %s", until, got.code, elapsed, got.raw)
		}
	}
	if got := runActCLI(t, dir, "wait", p.ID, "--timeout", "1"); got.code != 0 || got.out["result"] != "met" {
		t.Fatalf("a version past 0 did not meet --until changed: exit %d %s", got.code, got.raw)
	}
}
