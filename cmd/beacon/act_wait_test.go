package main

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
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
		// Flags before, between and after the IDs, in any combination.
		{[]string{"--until", "ended", a, b, "--timeout", "60"}, []actWaitTarget{{a, 0}, {b, 0}}, true, time.Minute},
		{[]string{a, "--until", "ended", b + "@2", "--timeout", "60"}, []actWaitTarget{{a, 0}, {b, 2}}, true, time.Minute},
		{[]string{"--timeout=60", a, "--until=ended", b, "--timeout", "90"}, []actWaitTarget{{a, 0}, {b, 0}}, true, 90 * time.Second},
		{[]string{"--timeout", "60", a, "--after", "3"}, []actWaitTarget{{a, 3}}, false, time.Minute},
		// "--" ends option parsing; only IDs follow it.
		{[]string{a, "--", b}, []actWaitTarget{{a, 0}, {b, 0}}, false, actsocket.MaxWait * time.Second},
		{[]string{"--until", "ended", a, "--timeout", "60", "--", b + "@1"}, []actWaitTarget{{a, 0}, {b, 1}}, true, time.Minute},
		{many[:actsocket.MaxStatusBatch], func() []actWaitTarget {
			out := make([]actWaitTarget, actsocket.MaxStatusBatch)
			for i := range out {
				out[i] = actWaitTarget{many[i], 0}
			}
			return out
		}(), false, actsocket.MaxWait * time.Second},
	} {
		targets, ended, timeout, ok := app.parseActWait(tc.args)
		if !ok || !reflect.DeepEqual(targets, tc.targets) || ended != tc.ended || timeout != tc.timeout {
			t.Errorf("%v: got %v %v %v %v", tc.args, targets, ended, timeout, ok)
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
		"unknown flag":       {a, "--bogus"},
		"text timeout":       {a, "--timeout", "soon"},
		"text after":         {a, "--after", "latest"},
		"flag without value": {a, "--timeout"},
		"help":               {a, "-h"},
		"unknown flag later": {"--until", "ended", a, b, "--bogus"},
		"bad value later":    {"--until", "ended", a, "--timeout", "soon", b},
		"after split away":   {"--after", "1", a, b},
		"lone dash":          {a, "-"},
		"dash after end":     {a, "--", "-"},
		"flag after end":     {a, "--", "--timeout", "1"},
		"flags after end":    {"--until", "ended", a, "--", b, "--timeout", "1"},
		"until after end":    {a, "--", "--until=ended"},
		"end as a value":     {a, "--until", "--", b},
	} {
		if _, _, _, ok := app.parseActWait(args); ok {
			t.Errorf("%s: accepted %v", name, args)
		}
		// Usage errors exit 2 before the state directory is read.
		if got := execActCLI(t, previewTemp(t), append([]string{"wait"}, args...)...); got.code != 2 {
			t.Errorf("%s: exit %d, want 2: %s", name, got.code, got.raw)
		}
	}
	for _, args := range [][]string{{"--bogus", "get", a}, {"get"}, {"get", a, b}, {"frobnicate"}} {
		if got := execActCLI(t, previewTemp(t), args...); got.code != 2 {
			t.Errorf("%v: exit %d, want 2: %s", args, got.code, got.raw)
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
	// A refusal is the same JSON the MCP tool returns, with its message, in get and in a wait entry.
	refusal := callMCPAction(t.Context(), dir, mcpActionStatus, "fixture", approval.Object{"proposal_id": foreign.ID})
	got = runActCLI(t, dir, "get", foreign.ID)
	if got.code != 1 || got.out["error"] != "not_found" || got.out["message"] == nil || !reflect.DeepEqual(asJSON(t, got.out), asJSON(t, refusal)) {
		t.Fatalf("another run's proposal: exit %d %s\nwant %v", got.code, got.raw, refusal)
	}
	entry := waitEntries(t, runActCLI(t, dir, "wait", foreign.ID, own.ID))[0]
	delete(entry, "proposal_id")
	delete(entry, "ended")
	if !reflect.DeepEqual(asJSON(t, entry), asJSON(t, refusal)) {
		t.Fatalf("wait entry %v, want %v", entry, refusal)
	}
	if got := runActCLI(t, dir, "get", "apr_wrong"); got.code != 1 || got.out["error"] != "invalid" || got.out["field"] != "/id" || got.out["message"] == nil {
		t.Fatalf("invalid id: exit %d %s", got.code, got.raw)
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
	if got := runActCLI(t, dir, "wait", "--until", "ended", p.ID+"@1", "--timeout", "1"); got.code != actWaitTimedOut || got.out["until"] != "ended" {
		t.Fatalf("flags before and after the ID: exit %d %s", got.code, got.raw)
	}
	if got := runActCLI(t, dir, "wait", p.ID, "--timeout", "1"); got.code != 0 || got.out["result"] != "met" {
		t.Fatalf("a version past 0 did not meet --until changed: exit %d %s", got.code, got.raw)
	}
}

func TestActWaitUntilEndedStopsAtABlockedMerge(t *testing.T) {
	dir, j, _ := mcpActFixture(t, actsocket.Options{Enabled: []approval.Action{approval.Merge, approval.PRCreate}})
	at := signalSetupTime
	merge := func(number int64) approval.Proposal {
		p, err := j.Add(approval.Request{Type: approval.Merge, Agent: "fixture", Reason: "fixture", Params: approval.Object{
			"repo": "fixture/repo", "number": number, "base": "main", "head": strings.Repeat("a", 40), "method": "rebase", "when_ready": true,
		}}, approval.PeerLabel{}, at)
		must(t, err)
		f, err := approval.Freeze(p, approval.Binding{Origin: "https://github.fixture.test", Account: "github:user:123",
			Destination: approval.Object{"repository_id": int64(456), "pr": number, "base": "main"}}, "")
		must(t, err)
		must(t, j.ApproveAll([]approval.Frozen{f}, []byte("fixture"), nil, at))
		return p
	}
	blocked, lapsed := merge(1), merge(2)
	done := make(chan actCLIResult, 1)
	go func() { done <- execActCLI(t, dir, "wait", blocked.ID, "--until", "ended", "--timeout", "120") }()
	select {
	case got := <-done:
		t.Fatalf("a waiting merge ended the wait: exit %d %s", got.code, got.raw)
	case <-time.After(time.Second):
	}
	v, _, err := j.Get(blocked.ID, at)
	must(t, err)
	if v.Status != "waiting" {
		t.Fatalf("fixture merge is %s, not waiting", v.Status)
	}
	must(t, j.ObserveMerge(blocked.ID, v.Frozen.Version, approval.MergeGates{}, "gates_blocked", at))
	select {
	case got := <-done:
		got = got.parse(t)
		entries := waitEntries(t, got)
		if got.code != 0 || entries[0]["status"] != "blocked" || entries[0]["ended"] != true {
			t.Fatalf("exit %d %s", got.code, got.raw)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("a blocked merge did not end the wait")
	}

	// needs_reapproval and outcome_unknown can still change, so they do not end it.
	pr, err := j.Add(approval.Request{Type: approval.PRCreate, Agent: "fixture", Reason: "fixture", Params: approval.Object{
		"repo": "acme/project", "head": "topic", "head_sha": strings.Repeat("a", 40), "base": "main", "title": "draft title", "body": "draft body", "draft": true,
	}}, approval.PeerLabel{}, at)
	must(t, err)
	f, err := approval.Freeze(pr, approval.Binding{Origin: "https://api.github.com", Account: "github:user:1",
		Destination: approval.Object{"repository_id": int64(1), "base": "main", "head": "topic"}}, "")
	must(t, err)
	must(t, j.ApproveAll([]approval.Frozen{f}, []byte("fixture"), nil, at))
	_, err = j.StartAsserted(pr.ID, at)
	must(t, err)
	must(t, j.Unknown(pr.ID, "reply_unclear", at))
	must(t, j.Shutdown(at)) // lapses the unclaimed when-ready merge
	got := runActCLI(t, dir, "wait", lapsed.ID, pr.ID, "--until", "ended", "--timeout", "1")
	entries := waitEntries(t, got)
	if got.code != actWaitTimedOut || entries[0]["status"] != "needs_reapproval" || entries[0]["ended"] != false ||
		entries[1]["status"] != "outcome_unknown" || entries[1]["ended"] != false {
		t.Fatalf("exit %d %s", got.code, got.raw)
	}
}

// fakeActSocket answers each connection's request with handle's reply after its delay. An empty reply
// closes the connection without answering, as a restarting service does.
func fakeActSocket(t *testing.T, handle func(n int, frame string) (string, time.Duration)) (string, func()) {
	t.Helper()
	dir := previewTemp(t)
	mcpReviewSettings(t, dir)
	run := filepath.Join(dir, "run")
	must(t, os.MkdirAll(run, 0o700))
	path := filepath.Join(run, "act.sock")
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	must(t, err)
	must(t, os.Chmod(path, 0o600))
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for n := 0; ; n++ {
			c, err := l.AcceptUnix()
			if err != nil {
				return
			}
			go func(n int) {
				defer c.Close()
				line, _ := bufio.NewReader(c).ReadString('\n')
				reply, delay := handle(n, strings.TrimSpace(line))
				time.Sleep(delay)
				if reply != "" {
					_, _ = c.Write([]byte(reply + "\n"))
				}
			}(n)
		}
	}()
	return dir, func() { _ = l.Close() }
}

func fakeStatusEntry(id, status string, version int) string {
	return fmt.Sprintf(`{"id":%q,"status":%q,"version":%d,"approval_window":{"open":false}}`, id, status, version)
}

func TestActWaitEndsAtItsDeadlineDespiteASlowReply(t *testing.T) {
	const id = "apr_01m6a6ft00e81840g2081040a1"
	frames := make(chan string, 8)
	dir, _ := fakeActSocket(t, func(_ int, frame string) (string, time.Duration) {
		frames <- frame
		if !strings.Contains(frame, `"timeout"`) {
			return `{"proposals":[` + fakeStatusEntry(id, "approved", 2) + `]}`, 0
		}
		// The change arrives after the deadline and must not count.
		return `{"proposals":[` + fakeStatusEntry(id, "withdrawn", 3) + `]}`, 6 * time.Second
	})
	for _, until := range []string{"changed", "ended"} {
		start := time.Now()
		got := runActCLI(t, dir, "wait", id+"@2", "--until", until, "--timeout", "2")
		elapsed := time.Since(start)
		entries := waitEntries(t, got)
		if got.code != actWaitTimedOut || got.out["result"] != "timeout" || elapsed < 2*time.Second || elapsed > 3500*time.Millisecond ||
			entries[0]["status"] != "approved" || entries[0]["version"] != float64(2) {
			t.Fatalf("%s: exit %d after %v: %s", until, got.code, elapsed, got.raw)
		}
		<-frames
		if second := <-frames; !strings.Contains(second, `"timeout":2`) {
			t.Fatalf("%s: the waiting request asked for more than the time left: %s", until, second)
		}
	}

	// Without any readable snapshot by the deadline, every ID is listed as unconfirmed.
	slow, _ := fakeActSocket(t, func(int, string) (string, time.Duration) {
		return `{"proposals":[` + fakeStatusEntry(id, "withdrawn", 3) + `]}`, 6 * time.Second
	})
	start := time.Now()
	got := runActCLI(t, slow, "wait", id, "--until", "ended", "--timeout", "1")
	if entries := waitEntries(t, got); got.code != actWaitTimedOut || got.out["result"] != "timeout" || time.Since(start) > 2500*time.Millisecond ||
		entries[0]["proposal_id"] != id || entries[0]["error"] != "unavailable" || entries[0]["ended"] != false {
		t.Fatalf("exit %d %s", got.code, got.raw)
	}
}

func TestActWaitExitsOneWhenTheServiceIsBusyOrGone(t *testing.T) {
	const id = "apr_01m6a6ft00e81840g2081040a1"
	busy, _ := fakeActSocket(t, func(int, string) (string, time.Duration) { return `{"error":"busy"}`, 0 })
	got := runActCLI(t, busy, "wait", id, "--until", "ended", "--timeout", "60")
	if got.code != 1 || got.out["error"] != "busy" || got.out["message"] == nil {
		t.Fatalf("busy: exit %d %s", got.code, got.raw)
	}
	var calls atomic.Int32
	dropped, stop := fakeActSocket(t, func(n int, _ string) (string, time.Duration) {
		calls.Add(1)
		if n == 0 {
			return `{"proposals":[` + fakeStatusEntry(id, "approved", 2) + `]}`, 0
		}
		return "", 0 // the service went away mid-wait
	})
	start := time.Now()
	if got := execActCLI(t, dropped, "wait", id+"@2", "--until", "ended", "--timeout", "60"); got.code != 1 || time.Since(start) > 15*time.Second {
		t.Fatalf("dropped connection: exit %d %s", got.code, got.raw)
	}
	if calls.Load() != 2 {
		t.Fatalf("retried after the connection dropped: %d requests", calls.Load())
	}
	stop()
	if got := execActCLI(t, dropped, "wait", id, "--timeout", "60"); got.code != 1 {
		t.Fatalf("no socket: exit %d %s", got.code, got.raw)
	}
}

// A complete reply read after the deadline is discarded: the last on-time snapshot is reported as a timeout,
// whatever the late reply says, and also when the caller's context is canceled as the deadline passes.
func TestActWaitDiscardsACompleteReplyAfterTheDeadline(t *testing.T) {
	const id = "apr_01m6a6ft00e81840g2081040a1"
	for name, late := range map[string]string{
		"newer status": `{"proposals":[` + fakeStatusEntry(id, "withdrawn", 3) + `]}`,
		"busy":         `{"error":"busy"}`,
		"all refused":  `{"proposals":[{"error":"not_found"}]}`,
	} {
		for _, cancelParent := range []bool{false, true} {
			dir, _ := fakeActSocket(t, func(_ int, frame string) (string, time.Duration) {
				if !strings.Contains(frame, `"timeout"`) {
					return `{"proposals":[` + fakeStatusEntry(id, "approved", 2) + `]}`, 0
				}
				return late, 0 // complete and immediate; the client reads it after its deadline
			})
			ctx, cancel := context.WithCancel(t.Context())
			a, stdout, stderr := previewCLI()
			calls := 0
			a.afterActWaitCall = func(call int) {
				calls++
				if call == 1 {
					if cancelParent {
						cancel() // the reply is already complete when the caller gives up
					}
					time.Sleep(1200 * time.Millisecond)
				}
			}
			code := a.main(ctx, []string{"act", "--state-dir", dir, "wait", id + "@2", "--until", "ended", "--timeout", "1"})
			cancel()
			got := actCLIResult{code: code, raw: strings.TrimSpace(stdout.String() + stderr.String())}.parse(t)
			entries := waitEntries(t, got)
			if got.code != actWaitTimedOut || got.out["result"] != "timeout" || calls != 2 || len(entries) != 1 ||
				entries[0]["status"] != "approved" || entries[0]["version"] != float64(2) || entries[0]["ended"] != false {
				t.Fatalf("%s (parent canceled %v): exit %d after %d calls: %s", name, cancelParent, got.code, calls, got.raw)
			}
		}
	}
}
